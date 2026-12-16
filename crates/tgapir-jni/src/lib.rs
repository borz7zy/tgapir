//! JNI bindings for `org.tgapir.NativeClient`.
//!
//! - Natives are registered in `JNI_OnLoad` (no mangled exports to look up).
//! - Every client native only enqueues a command: nothing blocks the calling Java thread
//!   (the static `nSrpAnswer` is the exception: it runs the slow 2FA KDF in place).
//! - Results and updates reach Java as direct `ByteBuffer`s over the native packet
//!   storage, with a frame handle the Java side gives back to `nRelease` when done:
//!   no copy into a `byte[]`.
//! - Reactor threads attach to the VM once (as daemons) and keep a cached `JNIEnv`.

#![allow(clippy::missing_safety_doc)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::{CStr, c_char, c_void};
use std::net::SocketAddr;
use std::ptr::null_mut;
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::{AtomicI64, AtomicPtr, Ordering};

use jni_sys::*;
use tgapir::{Bytes, Client, Config, ConnKind, DcOption, EventSink, InitParams, NetEvent, Proxy, RsaKey};

static VM: AtomicPtr<JavaVM> = AtomicPtr::new(null_mut());

const CLASS: &CStr = c"org/tgapir/NativeClient";

/// Call a JNIEnv function: `jni!(env, Name, args...)`.
macro_rules! jni {
    ($env:expr, $f:ident $(, $a:expr)*) => {
        ((**$env).$f.unwrap())($env $(, $a)*)
    };
}

// ----- attaching reactor threads -----

thread_local! {
    static ENV: Cell<*mut JNIEnv> = const { Cell::new(null_mut()) };
}

/// JNIEnv of the current (reactor) thread, attaching it on first use.
unsafe fn thread_env() -> Option<*mut JNIEnv> {
    let cached = ENV.get();
    if !cached.is_null() {
        return Some(cached);
    }
    let vm = VM.load(Ordering::Acquire);
    if vm.is_null() {
        return None;
    }
    let mut env: *mut c_void = null_mut();
    unsafe {
        let get_env = (**vm).GetEnv.unwrap();
        if get_env(vm, &mut env, JNI_VERSION_1_6) != JNI_OK {
            let mut args = JavaVMAttachArgs {
                version: JNI_VERSION_1_6,
                name: c"tgapir".as_ptr() as *mut c_char,
                group: null_mut(),
            };
            let attach = (**vm).AttachCurrentThreadAsDaemon.unwrap();
            if attach(vm, &mut env, &mut args as *mut _ as *mut c_void) != JNI_OK {
                return None;
            }
        }
    }
    let env = env as *mut JNIEnv;
    ENV.set(env);
    Some(env)
}

unsafe fn clear_exception(env: *mut JNIEnv) {
    unsafe {
        if jni!(env, ExceptionCheck) != 0 {
            jni!(env, ExceptionDescribe);
            jni!(env, ExceptionClear);
        }
    }
}

// ----- the Java callback -----

struct Methods {
    on_result: jmethodID,
    on_error: jmethodID,
    on_failed: jmethodID,
    on_update: jmethodID,
    on_auth_key: jmethodID,
    on_state: jmethodID,
    on_new_session: jmethodID,
}

/// Forwards runtime events to a Java `NativeClient.Callback`.
struct JavaSink {
    cb: jobject, // global ref
    m: Methods,
}

// SAFETY: a global ref and method ids are valid on every thread attached to the VM.
unsafe impl Send for JavaSink {}
unsafe impl Sync for JavaSink {}

impl JavaSink {
    unsafe fn new(env: *mut JNIEnv, cb: jobject) -> Option<JavaSink> {
        unsafe {
            let cls = jni!(env, GetObjectClass, cb);
            let mid = |name: &CStr, sig: &CStr| jni!(env, GetMethodID, cls, name.as_ptr(), sig.as_ptr());
            let m = Methods {
                on_result: mid(c"onResult", c"(JLjava/nio/ByteBuffer;J)V"),
                on_error: mid(c"onError", c"(JILjava/lang/String;)V"),
                on_failed: mid(c"onFailed", c"(JI)V"),
                on_update: mid(c"onUpdate", c"(ILjava/nio/ByteBuffer;J)V"),
                on_auth_key: mid(c"onAuthKey", c"(I[B)V"),
                on_state: mid(c"onState", c"(III)V"),
                on_new_session: mid(c"onNewSession", c"(I)V"),
            };
            jni!(env, DeleteLocalRef, cls);
            if jni!(env, ExceptionCheck) != 0 {
                clear_exception(env);
                return None;
            }
            let all = [m.on_result, m.on_error, m.on_failed, m.on_update, m.on_auth_key, m.on_state, m.on_new_session];
            if all.iter().any(|p| p.is_null()) {
                return None;
            }
            let cb = jni!(env, NewGlobalRef, cb);
            Some(JavaSink { cb, m })
        }
    }

    /// A direct ByteBuffer over `body` plus the handle that keeps the storage alive.
    unsafe fn frame(env: *mut JNIEnv, body: Bytes) -> (jobject, jlong) {
        let ptr = body.as_ptr() as *mut c_void;
        let len = body.len() as jlong;
        let handle = Box::into_raw(Box::new(body)) as jlong;
        let buf = unsafe { jni!(env, NewDirectByteBuffer, ptr, len) };
        (buf, handle)
    }
}

impl EventSink for JavaSink {
    fn on_event(&self, ev: NetEvent) {
        unsafe {
            let Some(env) = thread_env() else { return };
            let cb = self.cb;
            match ev {
                NetEvent::Result { req, body } => {
                    let (buf, h) = Self::frame(env, body);
                    jni!(env, CallVoidMethod, cb, self.m.on_result, req as jlong, buf, h);
                    jni!(env, DeleteLocalRef, buf);
                }
                NetEvent::RpcError { req, code, message } => {
                    // NewStringUTF takes modified UTF-8: error names are ASCII, anything else
                    // (a broken or hostile server) becomes '?' instead of aborting under CheckJNI.
                    let mut text: Vec<u8> =
                        message.iter().filter(|&&b| b != 0).map(|&b| if b.is_ascii() { b } else { b'?' }).collect();
                    text.push(0);
                    let s = jni!(env, NewStringUTF, text.as_ptr() as *const c_char);
                    jni!(env, CallVoidMethod, cb, self.m.on_error, req as jlong, code as jint, s);
                    jni!(env, DeleteLocalRef, s);
                }
                NetEvent::Failed { req, reason } => {
                    jni!(env, CallVoidMethod, cb, self.m.on_failed, req as jlong, reason as u8 as jint);
                }
                NetEvent::Update { dc, body } => {
                    let (buf, h) = Self::frame(env, body);
                    jni!(env, CallVoidMethod, cb, self.m.on_update, dc as jint, buf, h);
                    jni!(env, DeleteLocalRef, buf);
                }
                NetEvent::AuthKey { dc, key } => {
                    let arr = jni!(env, NewByteArray, 256);
                    jni!(env, SetByteArrayRegion, arr, 0, 256, key.as_ptr() as *const jbyte);
                    jni!(env, CallVoidMethod, cb, self.m.on_auth_key, dc as jint, arr);
                    jni!(env, DeleteLocalRef, arr);
                }
                NetEvent::State { dc, kind, state } => {
                    jni!(env, CallVoidMethod, cb, self.m.on_state, dc as jint, kind as u8 as jint, state as u8 as jint);
                }
                NetEvent::NewSession { dc } => {
                    jni!(env, CallVoidMethod, cb, self.m.on_new_session, dc as jint);
                }
                NetEvent::TimeOffset { .. } => {}
            }
            clear_exception(env);
        }
    }
}

impl Drop for JavaSink {
    fn drop(&mut self) {
        unsafe {
            if let Some(env) = thread_env() {
                jni!(env, DeleteGlobalRef, self.cb);
            }
        }
    }
}

// ----- helpers -----

unsafe fn jstring_to_string(env: *mut JNIEnv, s: jstring) -> Option<String> {
    if s.is_null() {
        return None;
    }
    unsafe {
        let p = jni!(env, GetStringUTFChars, s, null_mut());
        if p.is_null() {
            return None;
        }
        let out = CStr::from_ptr(p).to_string_lossy().into_owned();
        jni!(env, ReleaseStringUTFChars, s, p);
        Some(out)
    }
}

/// Live clients by handle. A handle is an id, never a pointer, and ids are never reused:
/// a call racing `nDestroy` (or using a stale handle) finds nothing or keeps the client
/// alive until it returns, instead of touching freed memory.
static CLIENTS: RwLock<BTreeMap<jlong, Arc<Client>>> = RwLock::new(BTreeMap::new());
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

unsafe fn client(h: jlong) -> Option<Arc<Client>> {
    CLIENTS.read().unwrap_or_else(|e| e.into_inner()).get(&h).cloned()
}

/// Run a native body, turning a panic into the default value (release builds abort).
fn guard<T: Default>(f: impl FnOnce() -> T) -> T {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_default()
}

// ----- natives -----

#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn n_create(
    env: *mut JNIEnv,
    _cls: jclass,
    api_id: jint,
    device_model: jstring,
    system_version: jstring,
    app_version: jstring,
    system_lang_code: jstring,
    lang_pack: jstring,
    lang_code: jstring,
    test: jboolean,
    workers: jint,
    auth_keys: jbyteArray,
    callback: jobject,
) -> jlong {
    guard(|| unsafe {
        // The server rejects empty device/system/app strings.
        let s = |j| jstring_to_string(env, j).filter(|v| !v.is_empty()).unwrap_or_else(|| "unknown".into());
        let init = InitParams {
            api_id,
            device_model: s(device_model),
            system_version: s(system_version),
            app_version: s(app_version),
            system_lang_code: s(system_lang_code),
            lang_pack: jstring_to_string(env, lang_pack).unwrap_or_default(),
            lang_code: s(lang_code),
            layer: tgapir::LAYER,
        };
        let mut cfg = Config::new(init);
        cfg.test_servers = test != 0;
        cfg.dcs = tgapir::default_dcs(cfg.test_servers);
        if workers > 0 {
            cfg.workers = workers as usize;
        }
        // auth_keys: repeated (int dc little-endian, 256 key bytes)
        if !auth_keys.is_null() {
            let n = jni!(env, GetArrayLength, auth_keys) as usize;
            let mut raw = vec![0u8; n];
            jni!(env, GetByteArrayRegion, auth_keys, 0, n as jsize, raw.as_mut_ptr() as *mut jbyte);
            for rec in raw.as_chunks::<260>().0 {
                let dc = i32::from_le_bytes(rec[..4].try_into().unwrap());
                let key: [u8; 256] = rec[4..].try_into().unwrap();
                cfg.auth_keys.push((dc, Box::new(key)));
            }
        }
        let Some(sink) = JavaSink::new(env, callback) else { return 0 };
        match Client::start(cfg, Arc::new(sink)) {
            Ok(c) => {
                let h = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
                CLIENTS.write().unwrap_or_else(|e| e.into_inner()).insert(h, Arc::new(c));
                h
            }
            Err(_) => 0,
        }
    })
}

unsafe extern "system" fn n_destroy(_env: *mut JNIEnv, _cls: jclass, h: jlong) {
    guard(|| {
        let c = CLIENTS.write().unwrap_or_else(|e| e.into_inner()).remove(&h);
        if let Some(c) = c {
            c.shutdown();
        }
    })
}

unsafe fn invoke(h: jlong, dc: jint, kind: jint, data: &[u8]) -> jlong {
    let Some(c) = (unsafe { client(h) }) else { return 0 };
    let mut b = tgapir::BufMut::with_capacity(data.len());
    b.extend_from_slice(data);
    c.invoke_raw(dc, ConnKind::from_u8(kind as u8), b.freeze()) as jlong
}

unsafe extern "system" fn n_invoke(
    env: *mut JNIEnv,
    _cls: jclass,
    h: jlong,
    dc: jint,
    kind: jint,
    buf: jobject,
    off: jint,
    len: jint,
) -> jlong {
    guard(|| unsafe {
        let p = jni!(env, GetDirectBufferAddress, buf) as *const u8;
        let cap = jni!(env, GetDirectBufferCapacity, buf);
        if p.is_null() || off < 0 || len < 0 || (off as i64 + len as i64) > cap {
            return 0;
        }
        let data = std::slice::from_raw_parts(p.add(off as usize), len as usize);
        invoke(h, dc, kind, data)
    })
}

unsafe extern "system" fn n_invoke_bytes(
    env: *mut JNIEnv,
    _cls: jclass,
    h: jlong,
    dc: jint,
    kind: jint,
    arr: jbyteArray,
    off: jint,
    len: jint,
) -> jlong {
    guard(|| unsafe {
        let n = jni!(env, GetArrayLength, arr);
        if off < 0 || len < 0 || off as i64 + len as i64 > n as i64 {
            return 0;
        }
        let Some(c) = client(h) else { return 0 };
        // Copy once, straight from the Java array into a pooled buffer.
        let mut b = tgapir::BufMut::with_capacity(len as usize);
        b.resize(len as usize, 0);
        jni!(env, GetByteArrayRegion, arr, off, len, b.as_mut_ptr() as *mut jbyte);
        c.invoke_raw(dc, ConnKind::from_u8(kind as u8), b.freeze()) as jlong
    })
}

unsafe extern "system" fn n_cancel(_env: *mut JNIEnv, _cls: jclass, h: jlong, req: jlong) {
    guard(|| unsafe { client(h).map(|c| c.cancel(req as u64)) });
}

unsafe extern "system" fn n_set_network(_env: *mut JNIEnv, _cls: jclass, h: jlong, v: jboolean) {
    guard(|| unsafe { client(h).map(|c| c.set_network(v != 0)) });
}

unsafe extern "system" fn n_pause(_env: *mut JNIEnv, _cls: jclass, h: jlong) {
    guard(|| unsafe { client(h).map(|c| c.pause()) });
}

unsafe extern "system" fn n_resume(_env: *mut JNIEnv, _cls: jclass, h: jlong) {
    guard(|| unsafe { client(h).map(|c| c.resume()) });
}

/// Bumped on every proxy change so a slow DNS answer cannot override a newer setting.
static PROXY_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Apply a proxy whose host may be a name. Until the name resolves, connections go to an
/// unroutable address (RFC 6666 discard prefix): traffic never bypasses the proxy.
fn apply_proxy(c: &Client, host: String, port: u16, make: impl Fn(SocketAddr) -> Proxy + Send + 'static) {
    use std::sync::atomic::Ordering;
    let generation = PROXY_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        c.set_proxy(Some(make(SocketAddr::new(ip, port))));
        return;
    }
    c.set_proxy(Some(make(SocketAddr::new(std::net::Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0).into(), port))));
    let remote = c.remote();
    let _ = std::thread::Builder::new().name("tgapir-dns".into()).spawn(move || {
        use std::net::ToSocketAddrs;
        let Some(addr) = (host.as_str(), port).to_socket_addrs().ok().and_then(|mut a| a.next()) else { return };
        if PROXY_GEN.load(Ordering::SeqCst) == generation {
            remote.set_proxy(Some(make(addr)));
        }
    });
}

unsafe extern "system" fn n_set_proxy(
    env: *mut JNIEnv,
    _cls: jclass,
    h: jlong,
    host: jstring,
    port: jint,
    secret: jstring,
) -> jboolean {
    guard(|| unsafe {
        let Some(c) = client(h) else { return JNI_FALSE };
        let Some(host) = jstring_to_string(env, host) else {
            PROXY_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            c.set_proxy(None);
            return JNI_TRUE;
        };
        let c = &*c;
        let Some(transport) = jstring_to_string(env, secret).and_then(|s| tgapir::parse_secret(&s)) else {
            return JNI_FALSE;
        };
        let Ok(port) = u16::try_from(port) else { return JNI_FALSE };
        apply_proxy(c, host, port, move |addr| Proxy::MtProxy { addr, transport: transport.clone() });
        JNI_TRUE
    })
}

unsafe extern "system" fn n_set_socks_proxy(
    env: *mut JNIEnv,
    _cls: jclass,
    h: jlong,
    host: jstring,
    port: jint,
    user: jstring,
    pass: jstring,
) -> jboolean {
    guard(|| unsafe {
        let Some(c) = client(h) else { return JNI_FALSE };
        let c = &*c;
        let Some(host) = jstring_to_string(env, host) else { return JNI_FALSE };
        let Ok(port) = u16::try_from(port) else { return JNI_FALSE };
        let auth = jstring_to_string(env, user)
            .filter(|u| !u.is_empty())
            .map(|u| (u, jstring_to_string(env, pass).unwrap_or_default()));
        apply_proxy(c, host, port, move |addr| Proxy::Socks5 { addr, auth: auth.clone() });
        JNI_TRUE
    })
}

unsafe extern "system" fn n_set_dcs(
    env: *mut JNIEnv,
    _cls: jclass,
    h: jlong,
    ids: jintArray,
    ips: jobjectArray,
    ports: jintArray,
    flags: jintArray,
) {
    guard(|| unsafe {
        let Some(c) = client(h) else { return };
        let n = jni!(env, GetArrayLength, ids) as usize;
        if [ports, flags].iter().any(|a| jni!(env, GetArrayLength, *a) as usize != n)
            || jni!(env, GetArrayLength, ips) as usize != n
        {
            return;
        }
        let read = |a: jintArray| {
            let mut v = vec![0i32; n];
            jni!(env, GetIntArrayRegion, a, 0, n as jsize, v.as_mut_ptr());
            v
        };
        let (idv, portv, flagv) = (read(ids), read(ports), read(flags));
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let s = jni!(env, GetObjectArrayElement, ips, i as jsize);
            let ip = jstring_to_string(env, s);
            jni!(env, DeleteLocalRef, s);
            let Some(ip) = ip else { continue };
            let addr = format!("{ip}:{}", portv[i]).parse().or_else(|_| format!("[{ip}]:{}", portv[i]).parse());
            if let Ok(addr) = addr {
                out.push(DcOption {
                    id: idv[i],
                    addr,
                    media_only: flagv[i] & 1 != 0,
                    secret: None,
                    cdn: flagv[i] & 2 != 0,
                });
            }
        }
        c.set_dcs(out);
    })
}

/// Returns how many of the PEM keys were accepted.
unsafe extern "system" fn n_set_cdn_keys(env: *mut JNIEnv, _cls: jclass, h: jlong, pems: jobjectArray) -> jint {
    guard(|| unsafe {
        let Some(c) = client(h) else { return 0 };
        let n = if pems.is_null() { 0 } else { jni!(env, GetArrayLength, pems) };
        let mut keys = Vec::with_capacity(n as usize);
        for i in 0..n {
            let s = jni!(env, GetObjectArrayElement, pems, i);
            let pem = jstring_to_string(env, s);
            jni!(env, DeleteLocalRef, s);
            if let Some(k) = pem.as_deref().and_then(RsaKey::from_pem) {
                keys.push(k);
            }
        }
        let accepted = keys.len() as jint;
        c.set_rsa_keys(keys);
        accepted
    })
}

/// The JSON of a push payload, or null if it does not decrypt with `secret`.
unsafe extern "system" fn n_decrypt_push(env: *mut JNIEnv, _cls: jclass, secret: jbyteArray, p: jstring) -> jbyteArray {
    guard(|| unsafe {
        if secret.is_null() || jni!(env, GetArrayLength, secret) != 256 {
            return None;
        }
        let mut key = [0u8; 256];
        jni!(env, GetByteArrayRegion, secret, 0, 256, key.as_mut_ptr() as *mut jbyte);
        let json = tgapir::decrypt_push(&key, &jstring_to_string(env, p)?).ok()?;
        let arr = jni!(env, NewByteArray, json.len() as jsize);
        if arr.is_null() {
            clear_exception(env);
            return None;
        }
        jni!(env, SetByteArrayRegion, arr, 0, json.len() as jsize, json.as_ptr() as *const jbyte);
        Some(arr)
    })
    .unwrap_or(null_mut())
}

/// Copy a Java `byte[]` (null = empty).
unsafe fn byte_array(env: *mut JNIEnv, a: jbyteArray) -> Vec<u8> {
    if a.is_null() {
        return Vec::new();
    }
    unsafe {
        let n = jni!(env, GetArrayLength, a);
        let mut v = vec![0u8; n as usize];
        jni!(env, GetByteArrayRegion, a, 0, n, v.as_mut_ptr() as *mut jbyte);
        v
    }
}

/// SRP for `auth.checkPassword`: `A (256) | M1 (32)`, or null on unsafe parameters.
/// Blocks for the 100 000 PBKDF2 rounds: the Java side must call it off the UI thread.
#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn n_srp_answer(
    env: *mut JNIEnv,
    _cls: jclass,
    password: jbyteArray,
    salt1: jbyteArray,
    salt2: jbyteArray,
    g: jint,
    p: jbyteArray,
    srp_b: jbyteArray,
) -> jbyteArray {
    guard(|| unsafe {
        let mut pass = byte_array(env, password);
        let ans = tgapir::mt_crypto::srp::check_password(
            &pass,
            &byte_array(env, salt1),
            &byte_array(env, salt2),
            g,
            &byte_array(env, p),
            &byte_array(env, srp_b),
        );
        pass.fill(0);
        std::hint::black_box(&pass);
        let ans = ans.ok()?;
        let arr = jni!(env, NewByteArray, 288);
        if arr.is_null() {
            clear_exception(env);
            return None;
        }
        jni!(env, SetByteArrayRegion, arr, 0, 256, ans.a.as_ptr() as *const jbyte);
        jni!(env, SetByteArrayRegion, arr, 256, 32, ans.m1.as_ptr() as *const jbyte);
        Some(arr)
    })
    .unwrap_or(null_mut())
}

unsafe extern "system" fn n_reset_auth_key(_env: *mut JNIEnv, _cls: jclass, h: jlong, dc: jint) {
    guard(|| unsafe { client(h).map(|c| c.reset_auth_key(dc)) });
}

unsafe extern "system" fn n_release(_env: *mut JNIEnv, _cls: jclass, frame: jlong) {
    if frame != 0 {
        drop(unsafe { Box::from_raw(frame as *mut Bytes) });
    }
}

unsafe extern "system" fn n_layer(_env: *mut JNIEnv, _cls: jclass) -> jint {
    tgapir::LAYER
}

fn method(name: &'static CStr, sig: &'static CStr, f: *mut c_void) -> JNINativeMethod {
    JNINativeMethod { name: name.as_ptr() as *mut c_char, signature: sig.as_ptr() as *mut c_char, fnPtr: f }
}

/// Register the natives of `org.tgapir.NativeClient`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn JNI_OnLoad(vm: *mut JavaVM, _reserved: *mut c_void) -> jint {
    VM.store(vm, Ordering::Release);
    unsafe {
        let mut env: *mut c_void = null_mut();
        if ((**vm).GetEnv.unwrap())(vm, &mut env, JNI_VERSION_1_6) != JNI_OK {
            return JNI_ERR;
        }
        let env = env as *mut JNIEnv;
        let cls = jni!(env, FindClass, CLASS.as_ptr());
        if cls.is_null() {
            clear_exception(env);
            return JNI_ERR;
        }
        let methods = [
            method(
                c"nCreate",
                c"(ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;ZI[BLorg/tgapir/NativeClient$Callback;)J",
                n_create as *mut c_void,
            ),
            method(c"nDestroy", c"(J)V", n_destroy as *mut c_void),
            method(c"nInvoke", c"(JIILjava/nio/ByteBuffer;II)J", n_invoke as *mut c_void),
            method(c"nInvokeBytes", c"(JII[BII)J", n_invoke_bytes as *mut c_void),
            method(c"nCancel", c"(JJ)V", n_cancel as *mut c_void),
            method(c"nSetNetwork", c"(JZ)V", n_set_network as *mut c_void),
            method(c"nPause", c"(J)V", n_pause as *mut c_void),
            method(c"nResume", c"(J)V", n_resume as *mut c_void),
            method(c"nSetProxy", c"(JLjava/lang/String;ILjava/lang/String;)Z", n_set_proxy as *mut c_void),
            method(
                c"nSetSocksProxy",
                c"(JLjava/lang/String;ILjava/lang/String;Ljava/lang/String;)Z",
                n_set_socks_proxy as *mut c_void,
            ),
            method(c"nSetDcs", c"(J[I[Ljava/lang/String;[I[I)V", n_set_dcs as *mut c_void),
            method(c"nSetCdnKeys", c"(J[Ljava/lang/String;)I", n_set_cdn_keys as *mut c_void),
            method(c"nDecryptPush", c"([BLjava/lang/String;)[B", n_decrypt_push as *mut c_void),
            method(c"nSrpAnswer", c"([B[B[BI[B[B)[B", n_srp_answer as *mut c_void),
            method(c"nResetAuthKey", c"(JI)V", n_reset_auth_key as *mut c_void),
            method(c"nRelease", c"(J)V", n_release as *mut c_void),
            method(c"nLayer", c"()I", n_layer as *mut c_void),
        ];
        let rc = jni!(env, RegisterNatives, cls, methods.as_ptr(), methods.len() as jint);
        jni!(env, DeleteLocalRef, cls);
        if rc != JNI_OK {
            clear_exception(env);
            return JNI_ERR;
        }
    }
    JNI_VERSION_1_6
}
