//! The network runtime against a local mock server: obfuscated2 + padded intermediate,
//! MTProto 2.0 with a pre-shared permanent key (PFS off), so no RSA handshake is needed.
//! Covers answers, errors, updates, gzip, salts, reconnects with retransmission, time
//! correction and cancel, without touching the network.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mt_crypto::aes::AesCtr;
use mt_crypto::mtproto::{AuthKey, Side, decrypt, encrypt};
use mt_net::*;

const INVOKE_WITH_LAYER: u32 = 0xda9b0d0d;
const INIT_CONNECTION: u32 = 0xc1cd5ea9;
const CONTAINER: u32 = 0x73f1f8dc;
const MSGS_ACK: u32 = 0x62d6b459;
const PING_DELAY_DISCONNECT: u32 = 0xf3427b8c;
const PING: u32 = 0x7abe77ec;
const PONG: u32 = 0x347773c5;
const GET_FUTURE_SALTS: u32 = 0xb921bd04;
const RPC_DROP_ANSWER: u32 = 0x58e4a740;
const RPC_ANSWER_UNKNOWN: u32 = 0x5e2ad36e;
const FUTURE_SALTS: u32 = 0xae500895;
const RPC_RESULT: u32 = 0xf35c6d01;
const RPC_ERROR: u32 = 0x2144ca19;
const GZIP_PACKED: u32 = 0x3072cfa1;
const BAD_SERVER_SALT: u32 = 0xedab447b;
const BAD_MSG_NOTIFICATION: u32 = 0xa7eff811;
const NEW_SESSION_CREATED: u32 = 0x9ec20908;
const UPDATES_TOO_LONG: u32 = 0xe317af7e;
/// A made-up function id for requests in these tests.
const ECHO: u32 = 0x0e0e0e0e;

fn key() -> [u8; 256] {
    let mut k = [0u8; 256];
    for (i, b) in k.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(97).wrapping_add(13);
    }
    k
}

/// One query the client sent (after unwrapping invokeWithLayer/initConnection).
#[derive(Debug, Clone)]
struct Query {
    conn: usize,
    msg_id: i64,
    salt: i64,
    body: Vec<u8>,
    /// Was wrapped in invokeWithLayer(initConnection(...)): (layer, api_id).
    init: Option<(i32, i32)>,
    /// `device_model` of that initConnection.
    device: Option<String>,
}

/// What to do with a query.
enum Action {
    /// Answer with these bytes as an rpc_result.
    Reply(Vec<u8>),
    /// Send these service-message bodies (they are not answers).
    Send(Vec<Vec<u8>>),
    /// Close the connection without answering.
    Drop,
    /// Transport error -404 (the server does not know the auth key), then close.
    KeyUnknown,
    Ignore,
}

type Handler = dyn Fn(&Query) -> Action + Send + Sync;

struct Conn {
    stream: TcpStream,
    dec: AesCtr,
    enc: AesCtr,
    key: AuthKey,
    session_id: i64,
    salt: i64,
    seq: i32,
    /// Seconds added to the server's clock in its msg_ids.
    time_shift: i64,
    counter: Arc<AtomicI64>,
    /// Plain (unencrypted) messages seen: the client is creating a key.
    plain: Arc<AtomicUsize>,
}

impl Conn {
    fn read_exact(&mut self, n: usize) -> Option<Vec<u8>> {
        let mut v = vec![0u8; n];
        self.stream.read_exact(&mut v).ok()?;
        self.dec.apply(&mut v);
        Some(v)
    }

    /// One encrypted packet: (salt, session_id, msg_id, body).
    fn read_packet(&mut self) -> Option<(i64, i64, i64, Vec<u8>)> {
        let len = u32::from_le_bytes(self.read_exact(4)?.try_into().unwrap()) & 0x7fff_ffff;
        let mut p = self.read_exact(len as usize)?;
        if p.len() >= 8 && p[..8] == [0; 8] {
            // a key exchange: the mock knows no RSA private key, so it hangs up
            self.plain.fetch_add(1, Ordering::SeqCst);
            return None;
        }
        let end = 24 + (p.len() - 24) / 16 * 16;
        let plain = decrypt(&self.key, Side::Client, &mut p[..end]).expect("client packet decrypts");
        let rd = |o: usize| i64::from_le_bytes(plain[o..o + 8].try_into().unwrap());
        let len = u32::from_le_bytes(plain[28..32].try_into().unwrap()) as usize;
        Some((rd(0), rd(8), rd(16), plain[32..32 + len].to_vec()))
    }

    fn msg_id(&self, answer: bool) -> i64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let secs = now.as_secs() as i64 + self.time_shift;
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        (secs << 32) | ((n * 4 + if answer { 1 } else { 3 }) & 0xffff_ffff)
    }

    fn send(&mut self, body: &[u8], content: bool, answer: bool) {
        let msg_id = self.msg_id(answer);
        let seqno = if content {
            self.seq += 1;
            self.seq * 2 - 1
        } else {
            self.seq * 2
        };
        let mut plain = Vec::new();
        plain.extend_from_slice(&self.salt.to_le_bytes());
        plain.extend_from_slice(&self.session_id.to_le_bytes());
        plain.extend_from_slice(&msg_id.to_le_bytes());
        plain.extend_from_slice(&seqno.to_le_bytes());
        plain.extend_from_slice(&(body.len() as u32).to_le_bytes());
        plain.extend_from_slice(body);
        let pad = 12 + (16 - (plain.len() + 12) % 16) % 16;
        plain.resize(plain.len() + pad, 0x5a);
        let mut packet = vec![0u8; 24];
        packet.extend_from_slice(&plain);
        encrypt(&self.key, Side::Server, &mut packet);
        let mut frame = (packet.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(&packet);
        self.enc.apply(&mut frame);
        let _ = self.stream.write_all(&frame);
    }
}

fn tl_string_len(b: &[u8], o: usize) -> usize {
    if b[o] < 254 {
        let n = b[o] as usize;
        (1 + n).div_ceil(4) * 4
    } else {
        let n = b[o + 1] as usize | (b[o + 2] as usize) << 8 | (b[o + 3] as usize) << 16;
        (4 + n).div_ceil(4) * 4
    }
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

/// Strip invokeWithLayer(initConnection(...)); also returns its device_model.
fn unwrap_init(body: &[u8]) -> (Vec<u8>, Option<(i32, i32)>, Option<String>) {
    if u32_at(body, 0) != INVOKE_WITH_LAYER {
        return (body.to_vec(), None, None);
    }
    let layer = u32_at(body, 4) as i32;
    assert_eq!(u32_at(body, 8), INIT_CONNECTION, "invokeWithLayer wraps initConnection");
    let flags = u32_at(body, 12);
    assert_eq!(flags & !1, 0, "no proxy params in these tests");
    let api_id = u32_at(body, 16) as i32;
    assert!(body[20] < 254, "short device_model");
    let device = String::from_utf8(body[21..21 + body[20] as usize].to_vec()).unwrap();
    let mut o = 20;
    for _ in 0..6 {
        o += tl_string_len(body, o);
    }
    if flags & 1 != 0 {
        o += 4;
        o += tl_string_len(body, o);
        o += 4;
    }
    (body[o..].to_vec(), Some((layer, api_id)), Some(device))
}

struct Mock {
    addr: SocketAddr,
    queries: Arc<Mutex<Vec<Query>>>,
    conns: Arc<AtomicUsize>,
    time_shift: Arc<AtomicI64>,
    /// rpc_drop_answer requests seen.
    drops: Arc<AtomicUsize>,
    /// Key exchanges the client started.
    plain: Arc<AtomicUsize>,
}

impl Mock {
    fn start(handler: impl Fn(&Query) -> Action + Send + Sync + 'static) -> Mock {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let queries = Arc::new(Mutex::new(Vec::new()));
        let conns = Arc::new(AtomicUsize::new(0));
        let time_shift = Arc::new(AtomicI64::new(0));
        let handler: Arc<Handler> = Arc::new(handler);
        let counter = Arc::new(AtomicI64::new(1));
        let drops = Arc::new(AtomicUsize::new(0));
        let plain = Arc::new(AtomicUsize::new(0));
        let (q, c, t, d, pl) = (queries.clone(), conns.clone(), time_shift.clone(), drops.clone(), plain.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let n = c.fetch_add(1, Ordering::SeqCst);
                let sh = Shared {
                    queries: q.clone(),
                    handler: handler.clone(),
                    time_shift: t.clone(),
                    counter: counter.clone(),
                    drops: d.clone(),
                    plain: pl.clone(),
                };
                std::thread::spawn(move || serve(stream, n, sh));
            }
        });
        Mock { addr, queries, conns, time_shift, drops, plain }
    }

    fn config(&self) -> NetConfig {
        let mut cfg = NetConfig::new(InitParams {
            api_id: 4242,
            device_model: "mock".into(),
            system_version: "test".into(),
            app_version: "1".into(),
            system_lang_code: "en".into(),
            lang_pack: "".into(),
            lang_code: "en".into(),
            layer: 236,
        });
        cfg.dcs = vec![DcOption { id: 2, addr: self.addr, media_only: false, secret: None, cdn: false }];
        cfg.auth_keys = vec![(2, Box::new(key()))];
        cfg.pfs = false;
        cfg.workers = 1;
        cfg
    }

    fn queries(&self) -> Vec<Query> {
        self.queries.lock().unwrap().clone()
    }
}

struct Shared {
    queries: Arc<Mutex<Vec<Query>>>,
    handler: Arc<Handler>,
    time_shift: Arc<AtomicI64>,
    counter: Arc<AtomicI64>,
    drops: Arc<AtomicUsize>,
    plain: Arc<AtomicUsize>,
}

fn serve(mut stream: TcpStream, n: usize, sh: Shared) {
    let Shared { queries, handler, time_shift, counter, drops, plain } = sh;
    let mut init = [0u8; 64];
    if stream.read_exact(&mut init).is_err() {
        return;
    }
    let mut rev = [0u8; 48];
    for (d, s) in rev.iter_mut().zip(init[8..56].iter().rev()) {
        *d = *s;
    }
    let mut dec = AesCtr::new(init[8..40].try_into().unwrap(), init[40..56].try_into().unwrap());
    let enc = AesCtr::new(rev[..32].try_into().unwrap(), rev[32..48].try_into().unwrap());
    let mut hdr = init;
    dec.apply(&mut hdr);
    assert_eq!(&hdr[56..60], &[0xdd; 4], "padded intermediate tag");
    let mut c = Conn {
        stream,
        dec,
        enc,
        key: AuthKey::from_bytes(key()),
        session_id: 0,
        salt: 0x1111,
        seq: 0,
        time_shift: 0,
        counter,
        plain,
    };
    while let Some((salt, session_id, msg_id, body)) = c.read_packet() {
        c.session_id = session_id;
        c.time_shift = time_shift.load(Ordering::SeqCst);
        let mut items = Vec::new();
        if u32_at(&body, 0) == CONTAINER {
            let count = u32_at(&body, 4) as usize;
            let mut o = 8;
            for _ in 0..count {
                let id = i64::from_le_bytes(body[o..o + 8].try_into().unwrap());
                let len = u32_at(&body, o + 12) as usize;
                items.push((id, body[o + 16..o + 16 + len].to_vec()));
                o += 16 + len;
            }
        } else {
            items.push((msg_id, body));
        }
        for (msg_id, body) in items {
            match u32_at(&body, 0) {
                MSGS_ACK => continue,
                PING | PING_DELAY_DISCONNECT => {
                    let mut pong = PONG.to_le_bytes().to_vec();
                    pong.extend_from_slice(&msg_id.to_le_bytes());
                    pong.extend_from_slice(&body[4..12]);
                    c.send(&pong, false, true);
                    continue;
                }
                RPC_DROP_ANSWER => {
                    // answered like any query, with rpc_answer_unknown (already answered or never seen)
                    let mut r = RPC_RESULT.to_le_bytes().to_vec();
                    r.extend_from_slice(&msg_id.to_le_bytes());
                    r.extend_from_slice(&RPC_ANSWER_UNKNOWN.to_le_bytes());
                    c.send(&r, true, true);
                    drops.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                GET_FUTURE_SALTS => {
                    let now = now_secs() as i32;
                    let mut f = FUTURE_SALTS.to_le_bytes().to_vec();
                    f.extend_from_slice(&msg_id.to_le_bytes());
                    f.extend_from_slice(&now.to_le_bytes());
                    f.extend_from_slice(&1i32.to_le_bytes());
                    // one future_salt (bare: no constructor id)
                    f.extend_from_slice(&(now - 60).to_le_bytes());
                    f.extend_from_slice(&(now + 3600).to_le_bytes());
                    f.extend_from_slice(&c.salt.to_le_bytes());
                    c.send(&f, false, true);
                    continue;
                }
                _ => {}
            }
            let (body, init, device) = unwrap_init(&body);
            let q = Query { conn: n, msg_id, salt, body, init, device };
            queries.lock().unwrap().push(q.clone());
            match handler(&q) {
                Action::Reply(result) => {
                    let mut r = RPC_RESULT.to_le_bytes().to_vec();
                    r.extend_from_slice(&msg_id.to_le_bytes());
                    r.extend_from_slice(&result);
                    c.send(&r, true, true);
                }
                Action::Send(bodies) => {
                    for b in bodies {
                        let content = u32_at(&b, 0) != BAD_SERVER_SALT && u32_at(&b, 0) != BAD_MSG_NOTIFICATION;
                        if u32_at(&b, 0) == BAD_SERVER_SALT {
                            c.salt = i64::from_le_bytes(b[16..24].try_into().unwrap());
                        }
                        c.send(&b, content, false);
                    }
                }
                Action::Drop => {
                    let _ = c.stream.shutdown(std::net::Shutdown::Both);
                    return;
                }
                Action::KeyUnknown => {
                    let mut f = 4u32.to_le_bytes().to_vec();
                    f.extend_from_slice(&(-404i32).to_le_bytes());
                    c.enc.apply(&mut f);
                    let _ = c.stream.write_all(&f);
                    let _ = c.stream.shutdown(std::net::Shutdown::Both);
                    return;
                }
                Action::Ignore => {}
            }
        }
    }
}

fn echo(arg: u32) -> Vec<u8> {
    let mut v = ECHO.to_le_bytes().to_vec();
    v.extend_from_slice(&arg.to_le_bytes());
    v
}

fn arg_of(q: &Query) -> Option<u32> {
    (q.body.len() == 8 && u32_at(&q.body, 0) == ECHO).then(|| u32_at(&q.body, 4))
}

/// `boolTrue` followed by the argument, as a made-up answer.
fn answer(arg: u32) -> Vec<u8> {
    let mut v = 0x997275b5u32.to_le_bytes().to_vec();
    v.extend_from_slice(&arg.to_le_bytes());
    v
}

fn start(mock: &Mock) -> (Runtime, Receiver<NetEvent>) {
    let (tx, rx) = channel();
    let tx = Mutex::new(tx);
    let rt = Runtime::start(
        mock.config(),
        Arc::new(move |ev: NetEvent| {
            let _ = tx.lock().unwrap().send(ev);
        }),
    )
    .unwrap();
    (rt, rx)
}

/// Wait for an event matching `f`, skipping others.
fn wait<T>(rx: &Receiver<NetEvent>, mut f: impl FnMut(&NetEvent) -> Option<T>) -> T {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let ev = rx.recv_timeout(left).expect("timed out waiting for an event");
        if let Some(v) = f(&ev) {
            return v;
        }
    }
}

fn result_of(rx: &Receiver<NetEvent>, req: RequestId) -> Vec<u8> {
    wait(rx, |ev| match ev {
        NetEvent::Result { req: r, body } if *r == req => Some(body.to_vec()),
        NetEvent::RpcError { req: r, code, message } if *r == req => {
            panic!("rpc error {code} {}", String::from_utf8_lossy(message))
        }
        NetEvent::Failed { req: r, reason } if *r == req => panic!("failed: {reason:?}"),
        _ => None,
    })
}

fn invoke(rt: &Runtime, arg: u32) -> RequestId {
    rt.invoke(2, ConnKind::Main, Bytes::copy_from_slice(&echo(arg)))
}

#[test]
fn answers_and_init_connection() {
    let mock = Mock::start(|q| match arg_of(q) {
        Some(a) => Action::Reply(answer(a)),
        None => Action::Ignore,
    });
    let (rt, rx) = start(&mock);
    let a = invoke(&rt, 1);
    assert_eq!(result_of(&rx, a), answer(1));
    let reqs: Vec<_> = (2..12).map(|i| (i, invoke(&rt, i))).collect();
    for (i, r) in reqs {
        assert_eq!(result_of(&rx, r), answer(i));
    }
    let qs = mock.queries();
    assert_eq!(qs.len(), 11, "service queries are not counted");
    assert_eq!(qs[0].init, Some((236, 4242)), "first query carries initConnection");
    assert!(qs[1..].iter().all(|q| q.init.is_none()), "only the first one");
    rt.shutdown();
}

#[test]
fn rpc_error_gzip_and_updates() {
    let mock = Mock::start(|q| match arg_of(q) {
        Some(1) => {
            let mut e = RPC_ERROR.to_le_bytes().to_vec();
            e.extend_from_slice(&420i32.to_le_bytes());
            e.extend_from_slice(&[12]);
            e.extend_from_slice(b"FLOOD_WAIT_7");
            e.extend_from_slice(&[0, 0, 0]);
            Action::Reply(e)
        }
        Some(2) => {
            let big: Vec<u8> = (0..20_000u32).flat_map(|i| (i % 7).to_le_bytes()).collect();
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            gz.write_all(&big).unwrap();
            let packed = gz.finish().unwrap();
            let mut g = GZIP_PACKED.to_le_bytes().to_vec();
            g.push(254);
            g.extend_from_slice(&(packed.len() as u32).to_le_bytes()[..3]);
            g.extend_from_slice(&packed);
            g.resize(g.len() + (4 - (4 + packed.len()) % 4) % 4, 0);
            Action::Reply(g)
        }
        Some(3) => Action::Send(vec![UPDATES_TOO_LONG.to_le_bytes().to_vec()]),
        _ => Action::Ignore,
    });
    let (rt, rx) = start(&mock);
    let r = invoke(&rt, 1);
    let (code, msg) = wait(&rx, |ev| match ev {
        NetEvent::RpcError { req, code, message } if *req == r => Some((*code, message.to_vec())),
        _ => None,
    });
    assert_eq!((code, &msg[..]), (420, &b"FLOOD_WAIT_7"[..]));

    let r = invoke(&rt, 2);
    let body = result_of(&rx, r);
    assert_eq!(body.len(), 80_000, "gzip_packed answer is inflated");
    assert_eq!(&body[4..8], &1u32.to_le_bytes());

    invoke(&rt, 3);
    let upd = wait(&rx, |ev| match ev {
        NetEvent::Update { dc: 2, body } => Some(body.to_vec()),
        _ => None,
    });
    assert_eq!(upd, UPDATES_TOO_LONG.to_le_bytes());
    rt.shutdown();
}

#[test]
fn bad_server_salt_resends_with_new_salt() {
    const NEW_SALT: i64 = 0x0123_4567_89ab_cdef;
    let mock = Mock::start(|q| {
        if q.salt == NEW_SALT {
            return Action::Reply(answer(arg_of(q).unwrap()));
        }
        let mut b = BAD_SERVER_SALT.to_le_bytes().to_vec();
        b.extend_from_slice(&q.msg_id.to_le_bytes());
        b.extend_from_slice(&0i32.to_le_bytes());
        b.extend_from_slice(&48i32.to_le_bytes());
        b.extend_from_slice(&NEW_SALT.to_le_bytes());
        Action::Send(vec![b])
    });
    let (rt, rx) = start(&mock);
    let r = invoke(&rt, 5);
    assert_eq!(result_of(&rx, r), answer(5));
    let qs = mock.queries();
    assert!(qs.len() >= 2);
    assert_ne!(qs[0].salt, NEW_SALT);
    assert_eq!(qs.last().unwrap().salt, NEW_SALT);
    rt.shutdown();
}

#[test]
fn reconnect_retransmits_unanswered_request() {
    let mock = Mock::start(|q| {
        if q.conn == 0 {
            Action::Drop // first connection dies before answering
        } else {
            Action::Reply(answer(arg_of(q).unwrap()))
        }
    });
    let (rt, rx) = start(&mock);
    let r = invoke(&rt, 9);
    assert_eq!(result_of(&rx, r), answer(9));
    let qs = mock.queries();
    assert!(mock.conns.load(Ordering::SeqCst) >= 2, "reconnected");
    assert_eq!(qs[0].msg_id, qs.last().unwrap().msg_id, "resent with its original msg_id");
    assert!(qs.last().unwrap().init.is_some(), "a new connection sends initConnection again");
    rt.shutdown();
}

#[test]
fn time_correction_on_bad_msg_16() {
    let mock = Mock::start(|q| {
        let first = arg_of(q) == Some(1) && q.conn == 0 && q.msg_id >> 32 < now_secs() + 100;
        if first {
            let mut b = BAD_MSG_NOTIFICATION.to_le_bytes().to_vec();
            b.extend_from_slice(&q.msg_id.to_le_bytes());
            b.extend_from_slice(&0i32.to_le_bytes());
            b.extend_from_slice(&16i32.to_le_bytes()); // msg_id too low
            Action::Send(vec![b])
        } else {
            Action::Reply(answer(arg_of(q).unwrap()))
        }
    });
    mock.time_shift.store(1000, Ordering::SeqCst);
    let (rt, rx) = start(&mock);
    let r = invoke(&rt, 1);
    assert_eq!(result_of(&rx, r), answer(1));
    let qs = mock.queries();
    let last = qs.last().unwrap();
    assert_ne!(qs[0].msg_id, last.msg_id, "resent under a new msg_id");
    let skew = (last.msg_id >> 32) - now_secs();
    assert!((990..=1010).contains(&skew), "client clock follows the server: {skew}");
    rt.shutdown();
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

#[test]
fn new_session_created_is_reported() {
    let mock = Mock::start(|q| {
        let mut n = NEW_SESSION_CREATED.to_le_bytes().to_vec();
        n.extend_from_slice(&q.msg_id.to_le_bytes());
        n.extend_from_slice(&7i64.to_le_bytes());
        n.extend_from_slice(&0x2222i64.to_le_bytes());
        let mut r = RPC_RESULT.to_le_bytes().to_vec();
        r.extend_from_slice(&q.msg_id.to_le_bytes());
        r.extend_from_slice(&answer(arg_of(q).unwrap()));
        Action::Send(vec![n, r])
    });
    let (rt, rx) = start(&mock);
    let r = invoke(&rt, 3);
    wait(&rx, |ev| matches!(ev, NetEvent::NewSession { dc: 2 }).then_some(()));
    assert_eq!(result_of(&rx, r), answer(3));
    rt.shutdown();
}

#[test]
fn cancel_reports_cancelled() {
    let mock = Mock::start(|_| Action::Ignore);
    let (rt, rx) = start(&mock);
    let r = invoke(&rt, 1);
    // let it reach the server first
    let t = std::time::Instant::now();
    while mock.queries().is_empty() && t.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(10));
    }
    rt.cancel(r);
    let reason = wait(&rx, |ev| match ev {
        NetEvent::Failed { req, reason } if *req == r => Some(*reason),
        _ => None,
    });
    assert!(matches!(reason, FailReason::Cancelled));
    rt.shutdown();
}

#[test]
fn server_dropping_every_connection_backs_off() {
    let mock = Mock::start(|_| Action::Drop);
    let (rt, _rx) = start(&mock);
    invoke(&rt, 1);
    std::thread::sleep(Duration::from_secs(3));
    let n = mock.conns.load(Ordering::SeqCst);
    eprintln!("connections in 3 s: {n}");
    assert!(n <= 6, "reconnect storm: {n} connections in 3 s");
    rt.shutdown();
}

#[test]
fn ten_thousand_parallel_requests() {
    let mock = Mock::start(|q| Action::Reply(answer(arg_of(q).unwrap())));
    let (rt, rx) = start(&mock);
    let n = 10_000u32;
    let t = std::time::Instant::now();
    let reqs: std::collections::HashMap<RequestId, u32> = (0..n).map(|i| (invoke(&rt, i), i)).collect();
    let mut got = 0;
    while got < n {
        let ev = rx.recv_timeout(Duration::from_secs(20)).expect("answers stopped");
        if let NetEvent::Result { req, body } = ev {
            assert_eq!(body.to_vec(), answer(reqs[&req]));
            got += 1;
        }
    }
    eprintln!("{n} requests answered in {:?}", t.elapsed());
    assert_eq!(mock.queries().len(), n as usize, "each request reached the server exactly once");
    rt.shutdown();
}

/// Requests made while offline wait, nothing dials, and they go out as soon as the
/// network is back.
#[test]
fn offline_requests_go_out_when_network_returns() {
    let mock = Mock::start(|q| Action::Reply(answer(arg_of(q).unwrap())));
    let (rt, rx) = start(&mock);
    assert_eq!(result_of(&rx, invoke(&rt, 1)), answer(1));
    rt.set_network(false);
    std::thread::sleep(Duration::from_millis(100));
    let conns = mock.conns.load(Ordering::SeqCst);
    let r = invoke(&rt, 2);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(mock.conns.load(Ordering::SeqCst), conns, "no dialing while offline");
    assert_eq!(mock.queries().len(), 1);
    let t = std::time::Instant::now();
    rt.set_network(true);
    assert_eq!(result_of(&rx, r), answer(2));
    eprintln!("answered {:?} after the network came back", t.elapsed());
    assert!(t.elapsed() < Duration::from_secs(1));
    rt.shutdown();
}

/// The network drops while a request is in flight: it is answered after the network is back.
#[test]
fn request_in_flight_survives_network_loss() {
    let mock = Mock::start(|q| if q.conn == 0 { Action::Ignore } else { Action::Reply(answer(arg_of(q).unwrap())) });
    let (rt, rx) = start(&mock);
    let r = invoke(&rt, 7);
    let t = std::time::Instant::now();
    while mock.queries().is_empty() && t.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(5));
    }
    rt.set_network(false);
    std::thread::sleep(Duration::from_millis(200));
    rt.set_network(true);
    assert_eq!(result_of(&rx, r), answer(7));
    rt.shutdown();
}

#[test]
fn pause_and_resume() {
    let mock = Mock::start(|q| Action::Reply(answer(arg_of(q).unwrap())));
    let (rt, rx) = start(&mock);
    assert_eq!(result_of(&rx, invoke(&rt, 1)), answer(1));
    rt.pause();
    std::thread::sleep(Duration::from_millis(100));
    let conns = mock.conns.load(Ordering::SeqCst);
    let r = invoke(&rt, 2);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(mock.conns.load(Ordering::SeqCst), conns, "no dialing while paused");
    rt.resume();
    assert_eq!(result_of(&rx, r), answer(2));
    rt.shutdown();
}

/// After a long outage with failed dials (backoff grown), a returning network dials at once.
#[test]
fn network_return_skips_backoff() {
    let mock = Mock::start(|q| Action::Reply(answer(arg_of(q).unwrap())));
    let mut cfg = mock.config();
    // first address is dead (connection refused), so backoff grows
    let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    cfg.dcs = vec![DcOption { id: 2, addr: dead, media_only: false, secret: None, cdn: false }];
    let (tx, rx) = channel();
    let tx = Mutex::new(tx);
    let rt = Runtime::start(cfg, Arc::new(move |ev: NetEvent| drop(tx.lock().unwrap().send(ev)))).unwrap();
    let r = invoke(&rt, 3);
    std::thread::sleep(Duration::from_secs(4)); // several failed dials: backoff is now seconds
    rt.set_dcs(vec![DcOption { id: 2, addr: mock.addr, media_only: false, secret: None, cdn: false }]);
    rt.set_network(false);
    rt.set_network(true);
    let t = std::time::Instant::now();
    assert_eq!(result_of(&rx, r), answer(3));
    eprintln!("answered {:?} after the network came back", t.elapsed());
    assert!(t.elapsed() < Duration::from_millis(500), "waited out the old backoff: {:?}", t.elapsed());
    rt.shutdown();
}

/// Two reactor threads, Main and Download connections, cancels racing answers: every
/// request ends exactly once (answer or cancel), nothing is lost or doubled.
#[test]
fn mixed_kinds_and_cancels_end_exactly_once() {
    let mock = Mock::start(|q| Action::Reply(answer(arg_of(q).unwrap())));
    let mut cfg = mock.config();
    cfg.workers = 2;
    let (tx, rx) = channel();
    let tx = Mutex::new(tx);
    let rt = Arc::new(Runtime::start(cfg, Arc::new(move |ev: NetEvent| drop(tx.lock().unwrap().send(ev)))).unwrap());
    let n = 4000u32;
    let mut reqs = std::collections::HashSet::new();
    for i in 0..n {
        let kind = if i % 2 == 0 { ConnKind::Main } else { ConnKind::Download };
        let r = rt.invoke(2, kind, Bytes::copy_from_slice(&echo(i)));
        reqs.insert(r);
        if i % 5 == 0 {
            rt.cancel(r);
        }
    }
    let mut ended = std::collections::HashSet::new();
    while ended.len() < reqs.len() {
        let ev = rx.recv_timeout(Duration::from_secs(20)).expect("requests stopped ending");
        let req = match ev {
            NetEvent::Result { req, .. } => req,
            NetEvent::Failed { req, reason: FailReason::Cancelled } => req,
            NetEvent::Failed { req, reason } => panic!("{req} failed: {reason:?}"),
            NetEvent::RpcError { req, .. } => panic!("{req} rpc error"),
            _ => continue,
        };
        assert!(reqs.contains(&req));
        assert!(ended.insert(req), "request {req} ended twice");
    }
    eprintln!("rpc_drop_answer sent for {} cancelled requests", mock.drops.load(Ordering::SeqCst));
    // nothing more arrives for them
    std::thread::sleep(Duration::from_millis(200));
    while let Ok(ev) = rx.try_recv() {
        if let NetEvent::Result { req, .. } | NetEvent::Failed { req, .. } = ev {
            panic!("late event for {req}");
        }
    }
    rt.shutdown();
}

#[test]
fn cdn_connection_keeps_privacy_and_survives_key_loss() {
    let mock = Mock::start(|q| match arg_of(q) {
        Some(1) => Action::Reply(answer(1)),
        Some(2) => {
            let mut r = RPC_RESULT.to_le_bytes().to_vec();
            r.extend_from_slice(&q.msg_id.to_le_bytes());
            r.extend_from_slice(&answer(2));
            Action::Send(vec![UPDATES_TOO_LONG.to_le_bytes().to_vec(), r])
        }
        Some(3) => Action::KeyUnknown,
        _ => Action::Ignore,
    });
    let mut cfg = mock.config();
    cfg.dcs = vec![DcOption { id: 203, addr: mock.addr, media_only: false, secret: None, cdn: true }];
    cfg.auth_keys = vec![(203, Box::new(key()))];
    // PFS stays on: a CDN must still use its permanent key directly (the mock could not
    // complete a temporary-key exchange).
    cfg.pfs = true;
    let (tx, rx) = channel();
    let tx = Mutex::new(tx);
    let rt = Runtime::start(
        cfg,
        Arc::new(move |ev: NetEvent| {
            let _ = tx.lock().unwrap().send(ev);
        }),
    )
    .unwrap();
    let call = |arg| rt.invoke(203, ConnKind::Main, Bytes::copy_from_slice(&echo(arg)));

    assert_eq!(result_of(&rx, call(1)), answer(1));
    let qs = mock.queries();
    assert_eq!(qs[0].init.map(|i| i.1), Some(4242), "initConnection is still sent");
    assert_eq!(qs[0].device.as_deref(), Some("n/a"), "the device model is hidden from the CDN");
    assert_eq!(mock.plain.load(Ordering::SeqCst), 0, "no key exchange with a known key");

    let r = call(2);
    let got = wait(&rx, |ev| match ev {
        NetEvent::Update { .. } => panic!("a CDN delivered an update"),
        NetEvent::Result { req, body } if *req == r => Some(body.to_vec()),
        _ => None,
    });
    assert_eq!(got, answer(2));

    // -404: the key is dropped and a new one made; the request is kept, not failed.
    let r = call(3);
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while mock.plain.load(Ordering::SeqCst) == 0 {
        assert!(std::time::Instant::now() < deadline, "no new key exchange after -404");
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(NetEvent::Failed { req, reason }) if req == r => panic!("CDN request failed: {reason:?}"),
            _ => {}
        }
    }
    rt.shutdown();
    let reason = wait(&rx, |ev| match ev {
        NetEvent::Failed { req, reason } if *req == r => Some(*reason),
        _ => None,
    });
    assert_eq!(reason, FailReason::Shutdown, "the request waited for the new key");
}
