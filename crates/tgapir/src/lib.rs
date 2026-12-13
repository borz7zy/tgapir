//! tgapir: a non-blocking MTProto 2.0 client for the Telegram API.
//!
//! Scope: talking to the API only. The client connects, creates auth keys, encrypts,
//! sends requests and returns results and updates. It keeps no database and no caches:
//! auth keys go in through [`Config`] and come out as [`NetEvent::AuthKey`]; updates are
//! handed over as raw TL bytes; peers, files and update state belong to the host.
//!
//! Two ways to get answers:
//! - callbacks: every event goes to the [`EventSink`] given to [`Client::start`]
//!   (lock-free, on a reactor thread);
//! - futures: [`Client::call`] returns a future usable with any executor.
//!
//! CDN downloads: pass the keys of `help.getCdnConfig` ([`cdn_keys`]) to
//! [`Config::rsa_keys`] or [`Client::set_rsa_keys`] and the CDN addresses of
//! `help.getConfig` as [`DcOption`]s with `cdn: true`; then send `upload.getCdnFile` to
//! the CDN's `dc_id`. Decrypting and checking the parts (AES-256-CTR, `FileHash`) is up
//! to the host; [`mt_crypto`] has the primitives.

pub mod password;
mod rpc_error;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

pub use mt_crypto;
pub use mt_crypto::push::PushError;
pub use mt_net::{
    ConnKind, ConnState, DcOption, EventSink, FailReason, InitParams, NetConfig as Config, NetEvent, Proxy, Remote,
    RequestId, RsaKey, TransportConfig, default_dcs,
};
pub use mt_proto::transport::{Framing, parse_secret};
pub use mt_proto::{BufMut, Bytes};
pub use rpc_error::RpcError;
pub use tl_types::{self as tl, LAYER};

use rustc_hash::FxHashMap;
use tl_types::{RemoteCall, TlWrite};

/// Outcome of a request awaited with [`Client::call`].
#[derive(Debug)]
pub enum CallError {
    Rpc(RpcError),
    Failed(FailReason),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Rpc(e) => write!(f, "{e}"),
            CallError::Failed(r) => write!(f, "request failed: {r:?}"),
        }
    }
}

impl std::error::Error for CallError {}

enum Slot {
    Waiting(Option<Waker>),
    Done(Result<Bytes, CallError>),
}

/// Routes answers of awaited requests to their futures, everything else to the host.
struct Router {
    pending: Mutex<FxHashMap<RequestId, Slot>>,
    sink: Arc<dyn EventSink>,
}

impl EventSink for Router {
    fn on_event(&self, ev: NetEvent) {
        let req = match &ev {
            NetEvent::Result { req, .. } | NetEvent::RpcError { req, .. } | NetEvent::Failed { req, .. } => Some(*req),
            _ => None,
        };
        if let Some(req) = req {
            let mut p = self.pending.lock().unwrap();
            if let Some(slot) = p.get_mut(&req) {
                let res = match ev {
                    NetEvent::Result { body, .. } => Ok(body),
                    NetEvent::RpcError { code, message, .. } => Err(CallError::Rpc(RpcError::new(code, &message))),
                    NetEvent::Failed { reason, .. } => Err(CallError::Failed(reason)),
                    _ => unreachable!(),
                };
                if let Slot::Waiting(w) = std::mem::replace(slot, Slot::Done(res))
                    && let Some(w) = w
                {
                    w.wake();
                }
                return;
            }
        }
        self.sink.on_event(ev);
    }
}

/// The client. Share it as `Arc<Client>`; every method is non-blocking.
pub struct Client {
    rt: mt_net::Runtime,
    router: Arc<Router>,
}

impl Client {
    /// Start the reactor threads. Events not claimed by [`Client::call`] go to `sink`.
    pub fn start(cfg: Config, sink: Arc<dyn EventSink>) -> std::io::Result<Client> {
        let router = Arc::new(Router { pending: Mutex::new(FxHashMap::default()), sink });
        let rt = mt_net::Runtime::start(cfg, router.clone())?;
        Ok(Client { rt, router })
    }

    /// Serialize a request into a pooled buffer.
    pub fn encode<R: TlWrite + ?Sized>(req: &R) -> Bytes {
        let mut b = BufMut::with_capacity(req.size());
        req.write(&mut b);
        b.freeze()
    }

    /// Send a typed request; the answer arrives at the sink.
    pub fn invoke<R: RemoteCall>(&self, dc: i32, kind: ConnKind, req: &R) -> RequestId {
        self.rt.invoke(dc, kind, Self::encode(req))
    }

    /// Send an already serialized request.
    pub fn invoke_raw(&self, dc: i32, kind: ConnKind, body: Bytes) -> RequestId {
        self.rt.invoke(dc, kind, body)
    }

    /// Send a request and get a future of its raw answer. Decode it with
    /// [`decode`] (`R::Return`).
    pub fn call<R: RemoteCall>(&self, dc: i32, kind: ConnKind, req: &R) -> Call<'_> {
        self.call_raw(dc, kind, Self::encode(req))
    }

    pub fn call_raw(&self, dc: i32, kind: ConnKind, body: Bytes) -> Call<'_> {
        let id = self.rt.next_request_id();
        self.router.pending.lock().unwrap().insert(id, Slot::Waiting(None));
        self.rt.invoke_with_id(id, dc, kind, body);
        Call { client: self, id }
    }

    pub fn cancel(&self, req: RequestId) {
        self.rt.cancel(req);
    }
    pub fn set_network(&self, available: bool) {
        self.rt.set_network(available);
    }
    pub fn pause(&self) {
        self.rt.pause();
    }
    pub fn resume(&self) {
        self.rt.resume();
    }
    pub fn set_proxy(&self, proxy: Option<Proxy>) {
        self.rt.set_proxy(proxy);
    }
    /// Cloneable handle for changing settings from other threads.
    pub fn remote(&self) -> Remote {
        self.rt.remote()
    }
    pub fn set_dcs(&self, dcs: Vec<DcOption>) {
        self.rt.set_dcs(dcs);
    }
    /// Replace the extra server RSA keys (CDN keys, see [`cdn_keys`]).
    pub fn set_rsa_keys(&self, keys: Vec<RsaKey>) {
        self.rt.set_rsa_keys(keys);
    }
    pub fn reset_auth_key(&self, dc: i32) {
        self.rt.reset_auth_key(dc);
    }
    pub fn shutdown(&self) {
        self.rt.shutdown();
    }
}

/// Future of a request's answer (TL bytes). Dropping it cancels the request.
pub struct Call<'c> {
    client: &'c Client,
    id: RequestId,
}

impl Call<'_> {
    pub fn id(&self) -> RequestId {
        self.id
    }
}

impl Future for Call<'_> {
    type Output = Result<Bytes, CallError>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut p = self.client.router.pending.lock().unwrap();
        match p.get_mut(&self.id) {
            Some(Slot::Waiting(w)) => {
                if !w.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                    *w = Some(cx.waker().clone());
                }
                Poll::Pending
            }
            Some(Slot::Done(_)) => match p.remove(&self.id) {
                Some(Slot::Done(r)) => Poll::Ready(r),
                _ => unreachable!(),
            },
            None => Poll::Ready(Err(CallError::Failed(FailReason::Cancelled))),
        }
    }
}

impl Drop for Call<'_> {
    fn drop(&mut self) {
        let removed = self.client.router.pending.lock().unwrap().remove(&self.id);
        if matches!(removed, Some(Slot::Waiting(_))) {
            self.client.rt.cancel(self.id);
        }
    }
}

/// The keys of a `help.getCdnConfig` answer (`cdnConfig`), for [`Config::rsa_keys`]
/// or [`Client::set_rsa_keys`]. Keys that do not parse are skipped.
pub fn cdn_keys(body: &[u8]) -> Result<Vec<RsaKey>, tl_types::Error> {
    let tl::api::enums::CdnConfig::CdnConfig(c) = tl_types::Reader::new(body).read::<tl::api::enums::CdnConfig>()?;
    let mut keys = Vec::new();
    for k in c.public_keys.iter() {
        let tl::api::enums::CdnPublicKey::CdnPublicKey(k) = k?;
        if let Some(key) = k.public_key.as_str().ok().and_then(RsaKey::from_pem) {
            keys.push(key);
        }
    }
    Ok(keys)
}

/// Decrypt a push notification: `secret` is the 256-byte key given to
/// `account.registerDevice`, `p` the payload's `p` field (base64url). Returns the JSON.
pub fn decrypt_push(secret: &[u8; 256], p: &str) -> Result<Vec<u8>, PushError> {
    mt_crypto::push::decrypt_push_b64(&mt_crypto::AuthKey::from_bytes(*secret), p)
}

/// Decode an answer as the return type of `R`.
pub fn decode<'a, R: RemoteCall>(body: &'a [u8]) -> Result<R::Return<'a>, tl_types::Error> {
    tl_types::Reader::new(body).read()
}

/// A received TL object that owns its buffer: the pooled bytes are kept (no copy) and
/// typed views are decoded on demand. Name the type with `'static`:
/// `Owned<enums::Updates<'static>>`, `Owned<enums::Config<'static>>`.
pub struct Owned<T: tl::View> {
    body: Bytes,
    _t: std::marker::PhantomData<fn() -> T>,
}

impl<T: tl::View> Owned<T> {
    /// Check that `body` holds a `T` and keep it.
    pub fn new(body: Bytes) -> Result<Self, tl_types::Error> {
        tl_types::Reader::new(&body).read::<T::Of<'_>>()?;
        Ok(Owned { body, _t: std::marker::PhantomData })
    }

    /// The object, borrowing the buffer (lazy: nested objects decode on access).
    pub fn get(&self) -> T::Of<'_> {
        tl_types::Reader::new(&self.body).read().expect("checked in Owned::new")
    }

    /// The raw TL bytes.
    pub fn bytes(&self) -> &Bytes {
        &self.body
    }
}

impl<T: tl::View> Clone for Owned<T> {
    fn clone(&self) -> Self {
        Owned { body: self.body.clone(), _t: std::marker::PhantomData }
    }
}

impl<T: tl::View> std::fmt::Debug for Owned<T>
where
    for<'a> T::Of<'a>: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.get().fmt(f)
    }
}

/// Block the current thread on a future (for examples and simple tools).
pub fn block_on<F: Future>(f: F) -> F::Output {
    struct ThreadWaker(std::thread::Thread);
    impl std::task::Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut f = std::pin::pin!(f);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::park();
    }
}

#[cfg(test)]
mod owned_tests {
    use super::*;
    use tl_types::TlWrite;
    use tl_types::api::{enums, types};

    #[test]
    fn owned_keeps_buffer_and_decodes() {
        let dc = types::NearestDc { country: "RU".into(), this_dc: 2, nearest_dc: 2 };
        let body = Bytes::copy_from_slice(&enums::NearestDc::NearestDc(dc).to_vec());
        let owned: Owned<enums::NearestDc<'static>> = Owned::new(body).unwrap();
        // the owner can be stored and moved across threads; views borrow it
        let kept = std::thread::spawn(move || owned).join().unwrap();
        let enums::NearestDc::NearestDc(v) = kept.get();
        assert_eq!((v.country.as_str(), v.this_dc), (Ok("RU"), 2));
        assert!(Owned::<enums::Config<'static>>::new(kept.bytes().clone()).is_err());
    }

    #[test]
    fn cdn_keys_from_config() {
        // cdnConfig { public_keys: [cdnPublicKey { 203, <PEM> }, cdnPublicKey { 204, "junk" }] }
        const PEM: &str = "-----BEGIN RSA PUBLIC KEY-----\nMIIBCgKCAQEA6LszBcC1LGzyr992NzE0ieY+BSaOW622Aa9Bd4ZHLl+TuFQ4lo4g\n5nKaMBwK/BIb9xUfg0Q29/2mgIR6Zr9krM7HjuIcCzFvDtr+L0GQjae9H0pRB2OO\n62cECs5HKhT5DZ98K33vmWiLowc621dQuwKWSQKjWf50XYFw42h21P2KXUGyp2y/\n+aEyZ+uVgLLQbRA1dEjSDZ2iGRy12Mk5gpYc397aYp438fsJoHIgJ2lgMv5h7WY9\nt6N/byY9Nw9p21Og3AoXSL2q/2IJ1WRUhebgAdGVMlV1fkuOQoEzR7EdpqtQD9Cs\n5+bfo3Nhmcyvk5ftB0WkJ9z6bNZ7yxrP8wIDAQAB\n-----END RSA PUBLIC KEY-----\n";
        let mut b = Vec::new();
        b.extend_from_slice(&0x5725e40au32.to_le_bytes());
        b.extend_from_slice(&0x1cb5c415u32.to_le_bytes());
        b.extend_from_slice(&2i32.to_le_bytes());
        for (dc, key) in [(203i32, PEM), (204, "junk")] {
            b.extend_from_slice(&0xc982eabau32.to_le_bytes());
            b.extend_from_slice(&dc.to_le_bytes());
            tl_types::rt::write_bytes(&mut b, key.as_bytes());
        }
        let keys = cdn_keys(&b).unwrap();
        assert_eq!(keys, vec![mt_crypto::rsa::PROD_KEY.clone()]);
        assert!(cdn_keys(&b[..10]).is_err());
    }
}
