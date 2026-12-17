//! C ABI of tgapir. The declarations live in `include/tgapir.h` (C) and
//! `include/tgapir.hpp` (header-only C++ wrapper); keep them in step with this file.
//!
//! - A client is a registry id (`tgapir_client`), never a pointer: a call racing
//!   `tgapir_destroy`, or a stale id, finds nothing instead of touching freed memory.
//! - Every client function only enqueues a command and returns at once
//!   (`tgapir_srp_answer` is the exception: it runs the slow 2FA KDF in place).
//! - Events reach C through a table of function pointers, called on reactor threads.
//!   Results and updates come as `tgapir_frame` views over the packet storage: borrowed for
//!   the duration of the callback, kept without a copy by `tgapir_frame_retain`.

#![allow(clippy::missing_safety_doc)]

use std::collections::BTreeMap;
use std::ffi::{CStr, c_char, c_void};
use std::net::SocketAddr;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use tgapir::{Bytes, Client, Config, ConnKind, DcOption, EventSink, InitParams, NetEvent, Proxy, RsaKey};

/// Bumped whenever a function or struct of `tgapir.h` changes incompatibly.
pub const ABI_VERSION: u32 = 1;

/// Opaque to C: a result, update or decrypted push payload.
pub struct Frame(Bytes);

#[repr(C)]
pub struct AuthKey {
    pub dc: i32,
    pub key: [u8; 256],
}

#[repr(C)]
pub struct Params {
    pub api_id: i32,
    pub device_model: *const c_char,
    pub system_version: *const c_char,
    pub app_version: *const c_char,
    pub system_lang_code: *const c_char,
    pub lang_pack: *const c_char,
    pub lang_code: *const c_char,
    pub test_servers: bool,
    pub workers: i32,
    pub auth_keys: *const AuthKey,
    pub auth_keys_len: usize,
}

#[repr(C)]
pub struct DcOpt {
    pub id: i32,
    pub ip: *const c_char,
    pub port: u16,
    pub flags: u32,
}

const DC_MEDIA_ONLY: u32 = 1;
const DC_CDN: u32 = 2;

type Ud = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Callbacks {
    pub user_data: Ud,
    pub on_result: Option<unsafe extern "C" fn(Ud, u64, *const Frame)>,
    pub on_error: Option<unsafe extern "C" fn(Ud, u64, i32, *const c_char, usize)>,
    pub on_failed: Option<unsafe extern "C" fn(Ud, u64, i32)>,
    pub on_update: Option<unsafe extern "C" fn(Ud, i32, *const Frame)>,
    pub on_auth_key: Option<unsafe extern "C" fn(Ud, i32, *const u8)>,
    pub on_state: Option<unsafe extern "C" fn(Ud, i32, i32, i32)>,
    pub on_new_session: Option<unsafe extern "C" fn(Ud, i32)>,
    pub on_time_offset: Option<unsafe extern "C" fn(Ud, i32, i32)>,
    pub on_release: Option<unsafe extern "C" fn(Ud)>,
}

/// Forwards runtime events to the C callbacks.
struct CSink(Callbacks);

// SAFETY: the header requires `user_data` and the callbacks to be usable from any thread.
unsafe impl Send for CSink {}
unsafe impl Sync for CSink {}

impl EventSink for CSink {
    fn on_event(&self, ev: NetEvent) {
        let c = &self.0;
        let ud = c.user_data;
        unsafe {
            match ev {
                NetEvent::Result { req, body } => {
                    if let Some(f) = c.on_result {
                        f(ud, req, &Frame(body));
                    }
                }
                NetEvent::RpcError { req, code, message } => {
                    if let Some(f) = c.on_error {
                        // NUL-terminated, with no NUL inside: safe to use as a C string.
                        let mut text: Vec<u8> = message.iter().copied().filter(|&b| b != 0).collect();
                        let len = text.len();
                        text.push(0);
                        f(ud, req, code, text.as_ptr() as *const c_char, len);
                    }
                }
                NetEvent::Failed { req, reason } => {
                    if let Some(f) = c.on_failed {
                        f(ud, req, reason as u8 as i32);
                    }
                }
                NetEvent::Update { dc, body } => {
                    if let Some(f) = c.on_update {
                        f(ud, dc, &Frame(body));
                    }
                }
                NetEvent::AuthKey { dc, key } => {
                    if let Some(f) = c.on_auth_key {
                        f(ud, dc, key.as_ptr());
                    }
                }
                NetEvent::State { dc, kind, state } => {
                    if let Some(f) = c.on_state {
                        f(ud, dc, kind as u8 as i32, state as u8 as i32);
                    }
                }
                NetEvent::NewSession { dc } => {
                    if let Some(f) = c.on_new_session {
                        f(ud, dc);
                    }
                }
                NetEvent::TimeOffset { dc, offset } => {
                    if let Some(f) = c.on_time_offset {
                        f(ud, dc, offset);
                    }
                }
            }
        }
    }
}

impl Drop for CSink {
    fn drop(&mut self) {
        if let Some(f) = self.0.on_release {
            unsafe { f(self.0.user_data) };
        }
    }
}

// ----- registry -----

struct Entry {
    client: Client,
    /// Bumped on every proxy change so a slow DNS answer cannot override a newer setting.
    proxy_gen: AtomicU64,
}

static CLIENTS: RwLock<BTreeMap<u64, Arc<Entry>>> = RwLock::new(BTreeMap::new());
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

fn entry(h: u64) -> Option<Arc<Entry>> {
    CLIENTS.read().unwrap_or_else(|e| e.into_inner()).get(&h).cloned()
}

/// Run a body, turning a panic into the default value (release builds abort).
fn guard<T: Default>(f: impl FnOnce() -> T) -> T {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_default()
}

unsafe fn cstr(p: *const c_char) -> Option<String> {
    if p.is_null() { None } else { Some(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()) }
}

unsafe fn slice<'a>(p: *const u8, len: usize) -> &'a [u8] {
    if p.is_null() || len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(p, len) } }
}

// ----- lifecycle -----

#[unsafe(no_mangle)]
pub extern "C" fn tgapir_abi_version() -> u32 {
    ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn tgapir_layer() -> i32 {
    tgapir::LAYER
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgapir_create(params: *const Params, callbacks: *const Callbacks) -> u64 {
    guard(|| unsafe {
        if params.is_null() || callbacks.is_null() {
            return 0;
        }
        let p = &*params;
        // The server rejects empty device/system/app strings.
        let s = |v| cstr(v).filter(|v| !v.is_empty()).unwrap_or_else(|| "unknown".into());
        let init = InitParams {
            api_id: p.api_id,
            device_model: s(p.device_model),
            system_version: s(p.system_version),
            app_version: s(p.app_version),
            system_lang_code: s(p.system_lang_code),
            lang_pack: cstr(p.lang_pack).unwrap_or_default(),
            lang_code: s(p.lang_code),
            layer: tgapir::LAYER,
        };
        let mut cfg = Config::new(init);
        cfg.test_servers = p.test_servers;
        cfg.dcs = tgapir::default_dcs(cfg.test_servers);
        if p.workers > 0 {
            cfg.workers = p.workers as usize;
        }
        if !p.auth_keys.is_null() {
            for k in std::slice::from_raw_parts(p.auth_keys, p.auth_keys_len) {
                cfg.auth_keys.push((k.dc, Box::new(k.key)));
            }
        }
        // From here on the sink owns user_data: on_release runs even if start fails.
        let sink = Arc::new(CSink(*callbacks));
        match Client::start(cfg, sink) {
            Ok(client) => {
                let h = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
                let e = Arc::new(Entry { client, proxy_gen: AtomicU64::new(0) });
                CLIENTS.write().unwrap_or_else(|e| e.into_inner()).insert(h, e);
                h
            }
            Err(_) => 0,
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tgapir_destroy(h: u64) {
    guard(|| {
        let e = CLIENTS.write().unwrap_or_else(|e| e.into_inner()).remove(&h);
        if let Some(e) = e {
            e.client.shutdown();
        }
    })
}

// ----- requests -----

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgapir_invoke(h: u64, dc: i32, kind: i32, data: *const u8, len: usize) -> u64 {
    guard(|| unsafe {
        let Some(e) = entry(h) else { return 0 };
        let body = Bytes::copy_from_slice(slice(data, len));
        e.client.invoke_raw(dc, ConnKind::from_u8(kind as u8), body)
    })
}

/// Send a frame (e.g. a retained update re-sent as is) without copying it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgapir_invoke_frame(h: u64, dc: i32, kind: i32, frame: *const Frame) -> u64 {
    guard(|| unsafe {
        let Some(e) = entry(h) else { return 0 };
        let Some(f) = frame.as_ref() else { return 0 };
        e.client.invoke_raw(dc, ConnKind::from_u8(kind as u8), f.0.clone())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tgapir_cancel(h: u64, req: u64) {
    guard(|| entry(h).map(|e| e.client.cancel(req)));
}

#[unsafe(no_mangle)]
pub extern "C" fn tgapir_set_network(h: u64, available: bool) {
    guard(|| entry(h).map(|e| e.client.set_network(available)));
}

#[unsafe(no_mangle)]
pub extern "C" fn tgapir_pause(h: u64) {
    guard(|| entry(h).map(|e| e.client.pause()));
}

#[unsafe(no_mangle)]
pub extern "C" fn tgapir_resume(h: u64) {
    guard(|| entry(h).map(|e| e.client.resume()));
}

#[unsafe(no_mangle)]
pub extern "C" fn tgapir_reset_auth_key(h: u64, dc: i32) {
    guard(|| entry(h).map(|e| e.client.reset_auth_key(dc)));
}

// ----- proxies -----

/// Apply a proxy whose host may be a name. Until the name resolves, connections go to an
/// unroutable address (RFC 6666 discard prefix): traffic never bypasses the proxy.
fn apply_proxy(e: &Arc<Entry>, host: String, port: u16, make: impl Fn(SocketAddr) -> Proxy + Send + 'static) {
    let generation = e.proxy_gen.fetch_add(1, Ordering::SeqCst) + 1;
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        e.client.set_proxy(Some(make(SocketAddr::new(ip, port))));
        return;
    }
    let discard = std::net::Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0);
    e.client.set_proxy(Some(make(SocketAddr::new(discard.into(), port))));
    let remote = e.client.remote();
    // Weak: a pending lookup does not keep a destroyed client alive.
    let weak = Arc::downgrade(e);
    let _ = std::thread::Builder::new().name("tgapir-dns".into()).spawn(move || {
        use std::net::ToSocketAddrs;
        let Some(addr) = (host.as_str(), port).to_socket_addrs().ok().and_then(|mut a| a.next()) else { return };
        let Some(e) = weak.upgrade() else { return };
        if e.proxy_gen.load(Ordering::SeqCst) == generation {
            remote.set_proxy(Some(make(addr)));
        }
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn tgapir_clear_proxy(h: u64) {
    guard(|| {
        if let Some(e) = entry(h) {
            e.proxy_gen.fetch_add(1, Ordering::SeqCst);
            e.client.set_proxy(None);
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgapir_set_mtproxy(h: u64, host: *const c_char, port: u16, secret: *const c_char) -> bool {
    guard(|| unsafe {
        let Some(e) = entry(h) else { return false };
        let Some(host) = cstr(host) else { return false };
        let Some(transport) = cstr(secret).and_then(|s| tgapir::parse_secret(&s)) else { return false };
        apply_proxy(&e, host, port, move |addr| Proxy::MtProxy { addr, transport: transport.clone() });
        true
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgapir_set_socks5_proxy(
    h: u64,
    host: *const c_char,
    port: u16,
    user: *const c_char,
    pass: *const c_char,
) -> bool {
    guard(|| unsafe {
        let Some(e) = entry(h) else { return false };
        let Some(host) = cstr(host) else { return false };
        let auth = cstr(user).filter(|u| !u.is_empty()).map(|u| (u, cstr(pass).unwrap_or_default()));
        apply_proxy(&e, host, port, move |addr| Proxy::Socks5 { addr, auth: auth.clone() });
        true
    })
}

// ----- datacenters -----

/// Returns how many options were accepted (bad addresses are skipped).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgapir_set_dc_options(h: u64, opts: *const DcOpt, n: usize) -> usize {
    guard(|| unsafe {
        let Some(e) = entry(h) else { return 0 };
        let opts = if opts.is_null() { &[][..] } else { std::slice::from_raw_parts(opts, n) };
        let mut out = Vec::with_capacity(n);
        for o in opts {
            let Some(ip) = cstr(o.ip) else { continue };
            let Ok(ip) = ip.trim_matches(['[', ']']).parse::<std::net::IpAddr>() else { continue };
            out.push(DcOption {
                id: o.id,
                addr: SocketAddr::new(ip, o.port),
                media_only: o.flags & DC_MEDIA_ONLY != 0,
                secret: None,
                cdn: o.flags & DC_CDN != 0,
            });
        }
        let accepted = out.len();
        e.client.set_dcs(out);
        accepted
    })
}

/// Returns how many of the PEM keys were accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgapir_set_cdn_keys(h: u64, pems: *const *const c_char, n: usize) -> usize {
    guard(|| unsafe {
        let Some(e) = entry(h) else { return 0 };
        let pems = if pems.is_null() { &[][..] } else { std::slice::from_raw_parts(pems, n) };
        let keys: Vec<RsaKey> = pems.iter().filter_map(|&p| cstr(p)).filter_map(|p| RsaKey::from_pem(&p)).collect();
        let accepted = keys.len();
        e.client.set_rsa_keys(keys);
        accepted
    })
}

// ----- frames -----

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgapir_frame_data(f: *const Frame, len: *mut usize) -> *const u8 {
    let (p, n) = match unsafe { f.as_ref() } {
        Some(f) => (f.0.as_ptr(), f.0.len()),
        None => (std::ptr::null(), 0),
    };
    if !len.is_null() {
        unsafe { *len = n };
    }
    p
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgapir_frame_len(f: *const Frame) -> usize {
    unsafe { f.as_ref() }.map_or(0, |f| f.0.len())
}

/// An owned handle to the same storage (no copy). Free it with `tgapir_frame_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgapir_frame_retain(f: *const Frame) -> *mut Frame {
    match unsafe { f.as_ref() } {
        Some(f) => Box::into_raw(Box::new(Frame(f.0.clone()))),
        None => null_mut(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgapir_frame_free(f: *mut Frame) {
    if !f.is_null() {
        drop(unsafe { Box::from_raw(f) });
    }
}

// ----- stateless helpers -----

/// The UTF-8 JSON of a push payload as an owned frame, or NULL if it does not decrypt.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgapir_decrypt_push(secret: *const u8, p: *const c_char) -> *mut Frame {
    guard(|| unsafe {
        if secret.is_null() {
            return None;
        }
        let key = &*(secret as *const [u8; 256]);
        let json = tgapir::decrypt_push(key, &cstr(p)?).ok()?;
        Some(Box::into_raw(Box::new(Frame(Bytes::copy_from_slice(&json)))))
    })
    .unwrap_or(null_mut())
}

/// SRP for `auth.checkPassword`: fills `out_a` (256) and `out_m1` (32).
/// False if the server's parameters are unsafe. Blocks for the 100 000 PBKDF2 rounds.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tgapir_srp_answer(
    password: *const u8,
    password_len: usize,
    salt1: *const u8,
    salt1_len: usize,
    salt2: *const u8,
    salt2_len: usize,
    g: i32,
    p: *const u8,
    p_len: usize,
    srp_b: *const u8,
    srp_b_len: usize,
    out_a: *mut u8,
    out_m1: *mut u8,
) -> bool {
    guard(|| unsafe {
        if out_a.is_null() || out_m1.is_null() {
            return false;
        }
        let ans = tgapir::mt_crypto::srp::check_password(
            slice(password, password_len),
            slice(salt1, salt1_len),
            slice(salt2, salt2_len),
            g,
            slice(p, p_len),
            slice(srp_b, srp_b_len),
        );
        let Ok(ans) = ans else { return false };
        std::ptr::copy_nonoverlapping(ans.a.as_ptr(), out_a, 256);
        std::ptr::copy_nonoverlapping(ans.m1.as_ptr(), out_m1, 32);
        true
    })
}

#[cfg(all(test, target_pointer_width = "64"))]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    /// The values `sizeof` / `offsetof` give for `tgapir.h` on 64-bit targets.
    #[test]
    fn layout_matches_header() {
        assert_eq!(size_of::<Params>(), 80);
        assert_eq!(offset_of!(Params, test_servers), 56);
        assert_eq!(offset_of!(Params, auth_keys_len), 72);
        assert_eq!(size_of::<Callbacks>(), 80);
        assert_eq!(size_of::<DcOpt>(), 24);
        assert_eq!(offset_of!(DcOpt, flags), 20);
        assert_eq!(size_of::<AuthKey>(), 260);
    }

    #[test]
    fn stale_handles_are_harmless() {
        tgapir_destroy(12345);
        tgapir_cancel(12345, 1);
        assert_eq!(unsafe { tgapir_invoke(12345, 2, 0, [0u8; 4].as_ptr(), 4) }, 0);
        assert!(!unsafe { tgapir_set_mtproxy(12345, c"1.2.3.4".as_ptr(), 443, c"00".as_ptr()) });
    }

    #[test]
    fn frames() {
        let f = Frame(Bytes::copy_from_slice(b"abc"));
        let mut len = 0;
        unsafe {
            let r = tgapir_frame_retain(&f);
            drop(f);
            let p = tgapir_frame_data(r, &mut len);
            assert_eq!(std::slice::from_raw_parts(p, len), b"abc");
            tgapir_frame_free(r);
            assert_eq!(tgapir_frame_len(std::ptr::null()), 0);
        }
    }
}
