//! Non-blocking network runtime for MTProto on mio.
//!
//! A few reactor threads own every socket and session: each `(dc, kind)` connection
//! lives on exactly one thread, so the hot path has no locks. Callers on any thread send
//! [`Command`]s through a lock-free queue plus a [`mio::Waker`]; results come back
//! through an [`EventSink`] called on the reactor thread.
//!
//! Main connections (updates, user requests) run on the first thread; downloads and
//! uploads are spread over the others so decrypting a 512 KB file part never delays
//! updates.
//!
//! Nothing is persisted: auth keys come in with [`NetConfig`] and new ones leave as
//! [`NetEvent::AuthKey`].

mod conn;
mod dc;
mod keys;
mod socks;
mod worker;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;

use crossbeam_queue::SegQueue;
pub use dc::default_dcs;
pub use mt_crypto::rsa::RsaKey;
pub use mt_proto::session::InitParams;
pub use mt_proto::{Bytes, RequestId, TransportConfig};

/// Connection kinds per datacenter, as in tgnet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ConnKind {
    /// Updates and ordinary requests.
    Main = 0,
    /// File downloads (media addresses preferred).
    Download = 1,
    /// File uploads.
    Upload = 2,
}

impl ConnKind {
    pub const ALL: [ConnKind; 3] = [ConnKind::Main, ConnKind::Download, ConnKind::Upload];

    pub fn from_u8(v: u8) -> ConnKind {
        match v {
            1 => ConnKind::Download,
            2 => ConnKind::Upload,
            _ => ConnKind::Main,
        }
    }
}

/// One address of a datacenter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DcOption {
    pub id: i32,
    pub addr: SocketAddr,
    /// Only for file transfers.
    pub media_only: bool,
    /// Per-address MTProxy-style secret, if the server requires one.
    pub secret: Option<[u8; 16]>,
    /// A CDN datacenter (`dcOption.cdn`). Connections to it get their own permanent key
    /// (made with a key from [`NetConfig::rsa_keys`]), never PFS or authorization; its
    /// `initConnection` hides the device and languages, and it delivers no updates.
    pub cdn: bool,
}

/// Proxy to connect through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proxy {
    /// MTProxy: every datacenter is reached through `addr`, with the secret's transport
    /// (`dd` padded, `ee` fake-TLS, or plain obfuscated).
    MtProxy { addr: SocketAddr, transport: TransportConfig },
    /// SOCKS5 tunnel to the datacenters' own addresses.
    Socks5 { addr: SocketAddr, auth: Option<(String, String)> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ConnState {
    Connecting = 0,
    /// Creating an auth key.
    Handshaking = 1,
    Ready = 2,
    /// Waiting before the next attempt.
    Waiting = 3,
    Closed = 4,
}

/// Why a request ended without an answer from the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FailReason {
    Cancelled = 0,
    /// The client is shutting down.
    Shutdown = 1,
    /// The auth key of the datacenter was rejected (transport error -404).
    AuthKeyInvalid = 2,
    /// Unknown datacenter id.
    NoSuchDc = 3,
}

/// What the runtime reports. Called on a reactor thread: hand off quickly.
#[derive(Debug)]
pub enum NetEvent {
    Result {
        req: RequestId,
        body: Bytes,
    },
    RpcError {
        req: RequestId,
        code: i32,
        message: Bytes,
    },
    Failed {
        req: RequestId,
        reason: FailReason,
    },
    /// Updates and other messages the server sent on its own (Main connections).
    Update {
        dc: i32,
        body: Bytes,
    },
    /// A new permanent auth key: store it if the session should survive a restart.
    /// CDN datacenters get keys too; storing them is optional (they are cheap to make
    /// and the CDN may drop them at any time, which the runtime handles on its own).
    AuthKey {
        dc: i32,
        key: Box<[u8; 256]>,
    },
    /// The server started a new session: fetch the update difference.
    NewSession {
        dc: i32,
    },
    State {
        dc: i32,
        kind: ConnKind,
        state: ConnState,
    },
    /// Server time offset learned (seconds).
    TimeOffset {
        dc: i32,
        offset: i32,
    },
}

/// Receiver of [`NetEvent`]s.
pub trait EventSink: Send + Sync + 'static {
    fn on_event(&self, ev: NetEvent);
}

impl<F: Fn(NetEvent) + Send + Sync + 'static> EventSink for F {
    fn on_event(&self, ev: NetEvent) {
        self(ev)
    }
}

#[derive(Debug, Clone)]
pub struct NetConfig {
    pub init: InitParams,
    /// Datacenter addresses (defaults: [`default_dcs`]).
    pub dcs: Vec<DcOption>,
    /// Known permanent auth keys.
    pub auth_keys: Vec<(i32, Box<[u8; 256]>)>,
    pub test_servers: bool,
    pub transport: TransportConfig,
    pub proxy: Option<Proxy>,
    /// Reactor threads (at least 1). Main connections use the first one.
    pub workers: usize,
    /// Perfect forward secrecy: every connection talks over its own temporary key
    /// (24 h, renewed on the fly), bound to the permanent key with `auth.bindTempAuthKey`.
    /// The permanent key then never encrypts traffic. On by default, as in the official apps.
    pub pfs: bool,
    /// Server RSA keys besides the built-in one: the CDN keys of `help.getCdnConfig`
    /// ([`RsaKey::from_pem`] of each `public_key`). Needed to connect to CDN datacenters.
    pub rsa_keys: Vec<RsaKey>,
}

impl NetConfig {
    pub fn new(init: InitParams) -> Self {
        NetConfig {
            init,
            dcs: default_dcs(false),
            auth_keys: Vec::new(),
            test_servers: false,
            transport: TransportConfig::default(),
            proxy: None,
            workers: std::thread::available_parallelism().map_or(2, |n| n.get().clamp(1, 2)),
            pfs: true,
            rsa_keys: Vec::new(),
        }
    }
}

pub(crate) enum Command {
    Invoke {
        req: RequestId,
        dc: i32,
        kind: ConnKind,
        body: Bytes,
    },
    Cancel {
        req: RequestId,
    },
    Network {
        available: bool,
    },
    Pause,
    Resume,
    SetProxy(Option<Proxy>),
    SetDcs(Vec<DcOption>),
    SetRsaKeys(Arc<[RsaKey]>),
    /// Another thread created (or dropped) the key of a datacenter.
    KeyChanged {
        dc: i32,
    },
    /// Drop the key of a datacenter and make a new one (after -404).
    ResetKey {
        dc: i32,
    },
    Shutdown,
}

#[derive(Clone)]
pub(crate) struct WorkerHandle {
    queue: Arc<SegQueue<Command>>,
    waker: Arc<mio::Waker>,
    wake_pending: Arc<AtomicBool>,
}

impl WorkerHandle {
    fn send(&self, cmd: Command) {
        self.queue.push(cmd);
        // Coalesce wake-ups: one syscall per batch of commands.
        if !self.wake_pending.swap(true, Ordering::AcqRel) {
            let _ = self.waker.wake();
        }
    }
}

/// Handle to the runtime. Cheap to share between threads (`Arc<Runtime>`).
#[derive(Clone)]
pub struct Remote {
    workers: Vec<WorkerHandle>,
}

impl Remote {
    pub fn set_proxy(&self, proxy: Option<Proxy>) {
        for w in &self.workers {
            w.send(Command::SetProxy(proxy.clone()));
        }
    }
}

pub struct Runtime {
    workers: Vec<WorkerHandle>,
    threads: std::sync::Mutex<Vec<JoinHandle<()>>>,
    next_req: AtomicU64,
}

impl Runtime {
    pub fn start(cfg: NetConfig, sink: Arc<dyn EventSink>) -> std::io::Result<Runtime> {
        let n = cfg.workers.max(1);
        let shared = Arc::new(worker::Shared::new(&cfg, n));
        let mut workers = Vec::with_capacity(n);
        let mut threads = Vec::with_capacity(n);
        let mut pending = Vec::new();
        for i in 0..n {
            let poll = mio::Poll::new()?;
            let waker = Arc::new(mio::Waker::new(poll.registry(), worker::WAKER)?);
            let queue = Arc::new(SegQueue::new());
            let wake_pending = Arc::new(AtomicBool::new(false));
            workers.push(WorkerHandle {
                queue: queue.clone(),
                waker: waker.clone(),
                wake_pending: wake_pending.clone(),
            });
            pending.push((i, poll, queue, wake_pending));
        }
        let peers: worker::Peers =
            Arc::new(workers.iter().map(|w| (w.queue.clone(), w.waker.clone(), w.wake_pending.clone())).collect());
        for (i, poll, queue, wake_pending) in pending {
            let w =
                worker::Worker::new(i, poll, queue, wake_pending, shared.clone(), peers.clone(), sink.clone(), &cfg);
            threads.push(std::thread::Builder::new().name(format!("mtproto-{i}")).spawn(move || w.run())?);
        }
        Ok(Runtime { workers, threads: std::sync::Mutex::new(threads), next_req: AtomicU64::new(1) })
    }

    fn worker_for(&self, dc: i32, kind: ConnKind) -> &WorkerHandle {
        let n = self.workers.len();
        if kind == ConnKind::Main || n == 1 {
            return &self.workers[0];
        }
        let i = 1 + (dc.unsigned_abs() as usize * 3 + kind as usize) % (n - 1);
        &self.workers[i]
    }

    /// A fresh request id.
    #[inline]
    pub fn next_request_id(&self) -> RequestId {
        self.next_req.fetch_add(1, Ordering::Relaxed)
    }

    /// Send a TL-serialized request. Never blocks; the answer arrives as an event.
    pub fn invoke(&self, dc: i32, kind: ConnKind, body: Bytes) -> RequestId {
        let req = self.next_request_id();
        self.invoke_with_id(req, dc, kind, body);
        req
    }

    pub fn invoke_with_id(&self, req: RequestId, dc: i32, kind: ConnKind, body: Bytes) {
        self.worker_for(dc, kind).send(Command::Invoke { req, dc, kind, body });
    }

    pub fn cancel(&self, req: RequestId) {
        for w in &self.workers {
            w.send(Command::Cancel { req });
        }
    }

    /// A cheap, cloneable handle for settings changes from other threads (for example
    /// after resolving a proxy's host name). Harmless after shutdown.
    pub fn remote(&self) -> Remote {
        Remote { workers: self.workers.clone() }
    }

    fn broadcast(&self, f: impl Fn() -> Command) {
        for w in &self.workers {
            w.send(f());
        }
    }

    /// Tell the runtime whether the device has a network (closes or reopens sockets).
    pub fn set_network(&self, available: bool) {
        self.broadcast(|| Command::Network { available });
    }

    /// Close every connection until [`resume`](Self::resume) (app in background).
    pub fn pause(&self) {
        self.broadcast(|| Command::Pause);
    }

    pub fn resume(&self) {
        self.broadcast(|| Command::Resume);
    }

    pub fn set_proxy(&self, proxy: Option<Proxy>) {
        self.broadcast(|| Command::SetProxy(proxy.clone()));
    }

    pub fn set_dcs(&self, dcs: Vec<DcOption>) {
        self.broadcast(|| Command::SetDcs(dcs.clone()));
    }

    /// Replace the extra server RSA keys (see [`NetConfig::rsa_keys`]); used by key
    /// exchanges that start afterwards.
    pub fn set_rsa_keys(&self, keys: Vec<RsaKey>) {
        let keys: Arc<[RsaKey]> = keys.into();
        self.broadcast(|| Command::SetRsaKeys(keys.clone()));
    }

    /// Forget the auth key of a datacenter and create a new one on next use.
    pub fn reset_auth_key(&self, dc: i32) {
        self.workers[0].send(Command::ResetKey { dc });
    }

    /// Stop the reactor threads; pending requests fail with [`FailReason::Shutdown`].
    pub fn shutdown(&self) {
        self.broadcast(|| Command::Shutdown);
        let threads = std::mem::take(&mut *self.threads.lock().unwrap());
        let me = std::thread::current().id();
        for t in threads {
            if t.thread().id() != me {
                let _ = t.join();
            }
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.shutdown();
    }
}
