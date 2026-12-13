//! Reactor thread: owns a set of connections, runs their timers and I/O.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crossbeam_queue::SegQueue;
use mio::{Events, Poll, Registry, Token};
use mt_proto::{Clock, Event, Framing, InitParams, TransportConfig};

use crate::conn::{Conn, State};
use crate::keys::{KeyInfo, Keys};
use crate::{Command, ConnKind, DcOption, EventSink, FailReason, NetConfig, NetEvent, Proxy, RsaKey};

pub(crate) const WAKER: Token = Token(usize::MAX);

/// One address to connect to.
#[derive(Clone)]
pub struct Addr {
    pub addr: SocketAddr,
    pub transport: TransportConfig,
    pub media: bool,
}
/// Each connection owns this many tokens: its socket, then the racing connects.
const TOKENS_PER_CONN: usize = 1 + crate::conn::RACERS;

pub(crate) struct Shared {
    pub keys: Keys,
}

impl Shared {
    pub fn new(cfg: &NetConfig, _workers: usize) -> Self {
        let keys = Keys::default();
        for (dc, key) in &cfg.auth_keys {
            keys.insert(*dc, KeyInfo { key: mt_crypto::AuthKey::from_bytes(**key), salt: 0, time_offset: 0 });
        }
        Shared { keys }
    }
}

pub(crate) type Peers = Arc<Vec<(Arc<SegQueue<Command>>, Arc<mio::Waker>, Arc<AtomicBool>)>>;

/// State shared by the connections of one worker.
pub(crate) struct Ctx {
    pub registry: Registry,
    pub clock: Clock,
    pub worker: usize,
    pub shared: Arc<Shared>,
    pub init: InitParams,
    /// `init` with private fields hidden, for CDN datacenters.
    pub init_cdn: InitParams,
    pub test: bool,
    /// Extra server RSA keys (CDN).
    pub rsa_keys: Arc<[RsaKey]>,
    pub pfs: bool,
    /// Scratch space for session events (reused, never reallocated in steady state).
    pub events: Vec<Event>,
    sink: Arc<dyn EventSink>,
    peers: Peers,
    dcs: Vec<DcOption>,
    proxy: Option<Proxy>,
    transport: TransportConfig,
    network: bool,
    paused: bool,
    key_changes: Vec<i32>,
}

impl Ctx {
    #[inline]
    pub fn emit(&self, ev: NetEvent) {
        self.sink.on_event(ev);
    }

    #[inline]
    pub fn online(&self) -> bool {
        self.network && !self.paused
    }

    /// Whether `dc` is a CDN datacenter.
    pub fn is_cdn(&self, dc: i32) -> bool {
        self.dcs.iter().any(|o| o.id == dc && o.cdn)
    }

    /// SOCKS5 server to tunnel through, if one is configured.
    pub fn socks(&self) -> Option<(SocketAddr, Option<(&str, &str)>)> {
        match &self.proxy {
            Some(Proxy::Socks5 { addr, auth }) => Some((*addr, auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str())))),
            _ => None,
        }
    }

    /// Addresses to try for `dc`, in order. `media` marks media-only addresses (file
    /// transfers): such connections use `-dc` in the obfuscation header and media
    /// temporary keys. Through an MTProxy, transfers count as media.
    pub fn addresses(&self, dc: i32, kind: ConnKind) -> Vec<Addr> {
        if let Some(Proxy::MtProxy { addr, transport }) = &self.proxy {
            return vec![Addr { addr: *addr, transport: transport.clone(), media: kind != ConnKind::Main }];
        }
        let mut v: Vec<&DcOption> = self.dcs.iter().filter(|o| o.id == dc).collect();
        if kind == ConnKind::Main && v.iter().any(|o| !o.media_only) {
            v.retain(|o| !o.media_only);
        }
        // media addresses first for transfers, IPv4 before IPv6
        v.sort_by_key(|o| (kind != ConnKind::Main && !o.media_only, o.addr.is_ipv6()));
        v.into_iter()
            .map(|o| {
                let t = match o.secret {
                    Some(s) => TransportConfig {
                        framing: Framing::PaddedIntermediate,
                        obfuscated: true,
                        secret: Some(s),
                        tls_domain: None,
                    },
                    None => self.transport.clone(),
                };
                Addr { addr: o.addr, transport: t, media: o.media_only && kind != ConnKind::Main }
            })
            .collect()
    }

    /// Our key registry changed for `dc`: tell the other workers and our own connections.
    pub fn key_changed(&mut self, dc: i32) {
        self.key_changes.push(dc);
        for (i, (q, w, pending)) in self.peers.iter().enumerate() {
            if i != self.worker {
                q.push(Command::KeyChanged { dc });
                if !pending.swap(true, Ordering::AcqRel) {
                    let _ = w.wake();
                }
            }
        }
    }
}

pub(crate) struct Worker {
    poll: Poll,
    queue: Arc<SegQueue<Command>>,
    wake_pending: Arc<AtomicBool>,
    conns: Vec<Conn>,
    ctx: Ctx,
}

impl Worker {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        idx: usize,
        poll: Poll,
        queue: Arc<SegQueue<Command>>,
        wake_pending: Arc<AtomicBool>,
        shared: Arc<Shared>,
        peers: Peers,
        sink: Arc<dyn EventSink>,
        cfg: &NetConfig,
    ) -> Self {
        let registry = poll.registry().try_clone().expect("clone mio registry");
        Worker {
            poll,
            queue,
            wake_pending,
            conns: Vec::with_capacity(16),
            ctx: Ctx {
                registry,
                clock: Clock::now(),
                worker: idx,
                shared,
                init: cfg.init.clone(),
                init_cdn: cfg.init.for_cdn(),
                test: cfg.test_servers,
                rsa_keys: cfg.rsa_keys.clone().into(),
                pfs: cfg.pfs,
                events: Vec::with_capacity(64),
                sink,
                peers,
                dcs: cfg.dcs.clone(),
                proxy: cfg.proxy.clone(),
                transport: cfg.transport.clone(),
                network: true,
                paused: false,
                key_changes: Vec::new(),
            },
        }
    }

    fn conn_index(&mut self, dc: i32, kind: ConnKind) -> usize {
        if let Some(i) = self.conns.iter().position(|c| c.dc == dc && c.kind == kind) {
            return i;
        }
        let i = self.conns.len();
        self.conns.push(Conn::new(dc, kind, Token(i * TOKENS_PER_CONN)));
        i
    }

    /// Returns false on shutdown.
    fn command(&mut self, cmd: Command) -> bool {
        let ctx = &mut self.ctx;
        match cmd {
            Command::Invoke { req, dc, kind, body } => {
                let i = self.conn_index(dc, kind);
                self.conns[i].enqueue(&mut self.ctx, req, body);
            }
            Command::Cancel { req } => {
                for c in &mut self.conns {
                    if c.cancel(ctx, req) {
                        ctx.emit(NetEvent::Failed { req, reason: FailReason::Cancelled });
                        break;
                    }
                }
            }
            Command::Network { available } => {
                ctx.network = available;
                if !available {
                    self.conns.iter_mut().for_each(|c| c.close(ctx));
                }
            }
            Command::Pause => {
                ctx.paused = true;
                self.conns.iter_mut().for_each(|c| c.close(ctx));
            }
            Command::Resume => ctx.paused = false,
            Command::SetProxy(p) => {
                if ctx.proxy != p {
                    ctx.proxy = p;
                    self.conns.iter_mut().for_each(|c| c.close(ctx));
                }
            }
            Command::SetDcs(dcs) => ctx.dcs = dcs,
            Command::SetRsaKeys(keys) => ctx.rsa_keys = keys,
            Command::KeyChanged { dc } => ctx.key_changes.push(dc),
            Command::ResetKey { dc } => {
                if ctx.shared.keys.remove(dc, None) {
                    ctx.key_changed(dc);
                }
                for c in self.conns.iter_mut().filter(|c| c.dc == dc) {
                    c.fail_all(ctx, FailReason::AuthKeyInvalid);
                    c.session = None;
                    c.close(ctx);
                }
            }
            Command::Shutdown => {
                for c in &mut self.conns {
                    c.fail_all(ctx, FailReason::Shutdown);
                    c.close(ctx);
                }
                return false;
            }
        }
        true
    }

    pub fn run(mut self) {
        let mut events = Events::with_capacity(128);
        let mut next: Option<u64> = None;
        loop {
            let now = Clock::now().mono_ms;
            let timeout = next.map(|d| Duration::from_millis(d.saturating_sub(now)));
            if let Err(e) = self.poll.poll(&mut events, timeout)
                && e.kind() != std::io::ErrorKind::Interrupted
            {
                return;
            }
            self.ctx.clock = Clock::now();

            for ev in events.iter() {
                if ev.token() == WAKER {
                    continue;
                }
                let (i, slot) = (ev.token().0 / TOKENS_PER_CONN, ev.token().0 % TOKENS_PER_CONN);
                if let Some(c) = self.conns.get_mut(i) {
                    let readable = ev.is_readable() || ev.is_read_closed() || ev.is_error();
                    let writable = ev.is_writable() || ev.is_write_closed();
                    c.on_event(&mut self.ctx, slot, readable, writable);
                }
            }

            // Commands (the waker may have fired, or commands raced with I/O).
            self.wake_pending.store(false, Ordering::Release);
            while let Some(cmd) = self.queue.pop() {
                if !self.command(cmd) {
                    return;
                }
            }

            while let Some(dc) = self.ctx.key_changes.pop() {
                for c in self.conns.iter_mut().filter(|c| c.dc == dc) {
                    c.on_key_changed(&mut self.ctx);
                }
            }

            next = None;
            for c in &mut self.conns {
                if let Some(d) = c.tick(&mut self.ctx) {
                    next = Some(next.map_or(d, |n: u64| n.min(d)));
                }
            }
            // Connections still waiting for a key poll the registry once a second.
            if self.conns.iter().any(|c| c.state == State::WaitKey) {
                let d = self.ctx.clock.mono_ms + 1000;
                next = Some(next.map_or(d, |n| n.min(d)));
            }
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let reg = self.poll.registry();
        for c in &mut self.conns {
            c.registry_drop(reg);
        }
    }
}
