//! Session tests against a minimal in-test server.

use super::*;
use crate::transport::MAX_HEADER;
use std::io::Write;

fn init() -> InitParams {
    InitParams {
        api_id: 1,
        device_model: "test".into(),
        system_version: "1".into(),
        app_version: "1".into(),
        system_lang_code: "en".into(),
        lang_pack: "".into(),
        lang_code: "en".into(),
        layer: tl_types::LAYER,
    }
}

fn key() -> AuthKey {
    AuthKey::from_bytes(core::array::from_fn(|i| (i * 7 + 1) as u8))
}

fn clock(ms: u64) -> Clock {
    Clock { mono_ms: ms, unix_ms: 1_700_000_000_000 + ms as i64 }
}

fn bytes(b: &[u8]) -> Bytes {
    Bytes::copy_from_slice(b)
}

/// A decoded client message.
#[derive(Debug)]
struct Msg {
    msg_id: i64,
    seqno: i32,
    body: Vec<u8>,
}

struct Server {
    key: AuthKey,
    session_id: i64,
    salt: i64,
    next_id: i64,
}

impl Server {
    fn new(s: &Session) -> Self {
        Server { key: key(), session_id: s.session_id(), salt: s.salt(), next_id: (1_700_000_000i64 << 32) | 1 }
    }

    /// Decrypt a client packet; containers are flattened.
    fn read(&self, out: &BufMut) -> (i64, i64, Vec<Msg>) {
        let mut pkt = out[MAX_HEADER..].to_vec();
        let plain = mcrypto::decrypt(&self.key, Side::Client, &mut pkt).unwrap().to_vec();
        let salt = i64::from_le_bytes(plain[..8].try_into().unwrap());
        let sid = i64::from_le_bytes(plain[8..16].try_into().unwrap());
        let msg_id = i64::from_le_bytes(plain[16..24].try_into().unwrap());
        let seqno = i32::from_le_bytes(plain[24..28].try_into().unwrap());
        let len = u32::from_le_bytes(plain[28..32].try_into().unwrap()) as usize;
        let pad = plain.len() - 32 - len;
        assert!((12..=1024).contains(&pad), "pad {pad}");
        let body = &plain[32..32 + len];
        let mut msgs = Vec::new();
        if u32::from_le_bytes(body[..4].try_into().unwrap()) == ids::MSG_CONTAINER {
            assert_eq!(seqno % 2, 0);
            let n = i32::from_le_bytes(body[4..8].try_into().unwrap()) as usize;
            let mut o = 8;
            for _ in 0..n {
                let id = i64::from_le_bytes(body[o..o + 8].try_into().unwrap());
                let sq = i32::from_le_bytes(body[o + 8..o + 12].try_into().unwrap());
                let l = u32::from_le_bytes(body[o + 12..o + 16].try_into().unwrap()) as usize;
                msgs.push(Msg { msg_id: id, seqno: sq, body: body[o + 16..o + 16 + l].to_vec() });
                o += 16 + l;
            }
        } else {
            msgs.push(Msg { msg_id, seqno, body: body.to_vec() });
        }
        // The session asks for future salts on its own; not what these tests look at.
        msgs.retain(|m| u32::from_le_bytes(m.body[..4].try_into().unwrap()) != ids::GET_FUTURE_SALTS);
        (salt, sid, msgs)
    }

    fn packet(&mut self, seqno: i32, body: &[u8]) -> (BufMut, Range<usize>) {
        let mut plain = Vec::new();
        plain.extend_from_slice(&self.salt.to_le_bytes());
        plain.extend_from_slice(&self.session_id.to_le_bytes());
        self.next_id += 4;
        plain.extend_from_slice(&self.next_id.to_le_bytes());
        plain.extend_from_slice(&seqno.to_le_bytes());
        plain.extend_from_slice(&(body.len() as u32).to_le_bytes());
        plain.extend_from_slice(body);
        let pad = 12 + (16 - (plain.len() + 12) % 16) % 16;
        plain.extend(std::iter::repeat_n(0xaa, pad));
        let mut b = BufMut::with_capacity(plain.len() + 40);
        b.extend_from_slice(&[0u8; 4]); // transport header
        b.extend_from_slice(&[0u8; HEADER_LEN]);
        b.extend_from_slice(&plain);
        mcrypto::encrypt(&self.key, Side::Server, &mut b[4..]);
        let n = b.len();
        (b, 4..n)
    }

    fn rpc_result(&mut self, req: i64, result: &[u8]) -> (BufMut, Range<usize>) {
        let mut body = ids::RPC_RESULT.to_le_bytes().to_vec();
        body.extend_from_slice(&req.to_le_bytes());
        body.extend_from_slice(result);
        self.packet(1, &body)
    }
}

const GET_CONFIG: [u8; 4] = 0xc4f9186bu32.to_le_bytes();

#[test]
fn first_request_is_wrapped_and_answered() {
    let mut s = Session::new(key(), 77, 0, &init());
    let mut srv = Server::new(&s);
    s.enqueue(1, bytes(&GET_CONFIG));
    let mut out = BufMut::with_capacity(0);
    assert!(s.poll_transmit(clock(0), &mut out));
    let (salt, sid, msgs) = srv.read(&out);
    assert_eq!((salt, sid), (77, s.session_id()));
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].seqno, 1);
    let prefix = init().prefix();
    assert_eq!(&msgs[0].body[..prefix.len()], &prefix[..]);
    assert_eq!(&msgs[0].body[prefix.len()..], &GET_CONFIG);
    assert!(!s.poll_transmit(clock(1), &mut out));

    let (pkt, r) = srv.rpc_result(msgs[0].msg_id, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let mut ev = Vec::new();
    s.handle_packet(clock(10), pkt, r, &mut ev).unwrap();
    match &ev[..] {
        [Event::Result { req: 1, body }] => assert_eq!(&body[..], &[1, 2, 3, 4, 5, 6, 7, 8]),
        e => panic!("{e:?}"),
    }
    // The answer is acked after the ack delay, and later requests are not wrapped.
    assert!(!s.wants_transmit(clock(11)));
    assert!(s.wants_transmit(clock(10 + ACK_DELAY_MS)));
    s.enqueue(2, bytes(&GET_CONFIG));
    assert!(s.poll_transmit(clock(40), &mut out));
    let (_, _, msgs) = srv.read(&out);
    assert_eq!(msgs.len(), 2, "ack + request in a container");
    assert_eq!(u32::from_le_bytes(msgs[0].body[..4].try_into().unwrap()), ids::MSGS_ACK);
    assert_eq!(msgs[0].seqno % 2, 0);
    assert_eq!(&msgs[1].body[..], &GET_CONFIG);
    assert_eq!(msgs[1].seqno, 3);
}

#[test]
fn container_and_rpc_error() {
    let mut s = Session::new(key(), 1, 0, &init());
    let mut srv = Server::new(&s);
    for i in 0..3 {
        s.enqueue(i, bytes(&GET_CONFIG));
    }
    let mut out = BufMut::with_capacity(0);
    s.poll_transmit(clock(0), &mut out);
    let (_, _, msgs) = srv.read(&out);
    assert_eq!(msgs.len(), 3);
    let ids: Vec<i64> = msgs.iter().map(|m| m.msg_id).collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]));

    let mut err = ids::RPC_ERROR.to_le_bytes().to_vec();
    err.extend_from_slice(&420i32.to_le_bytes());
    tl_types::rt::write_bytes(&mut err, b"FLOOD_WAIT_7");
    let (pkt, r) = srv.rpc_result(ids[1], &err);
    let mut ev = Vec::new();
    s.handle_packet(clock(5), pkt, r, &mut ev).unwrap();
    match &ev[..] {
        [Event::RpcError { req: 1, code: 420, message }] => assert_eq!(&message[..], b"FLOOD_WAIT_7"),
        e => panic!("{e:?}"),
    }
    assert_eq!(s.in_flight(), 2);
}

#[test]
fn bad_server_salt_resends_same_msg_id() {
    let mut s = Session::new(key(), 1, 0, &init());
    let mut srv = Server::new(&s);
    s.enqueue(9, bytes(&GET_CONFIG));
    let mut out = BufMut::with_capacity(0);
    s.poll_transmit(clock(0), &mut out);
    let (_, _, msgs) = srv.read(&out);
    let id = msgs[0].msg_id;

    let mut b = ids::BAD_SERVER_SALT.to_le_bytes().to_vec();
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(&1i32.to_le_bytes());
    b.extend_from_slice(&48i32.to_le_bytes());
    b.extend_from_slice(&555i64.to_le_bytes());
    let (pkt, r) = srv.packet(0, &b);
    let mut ev = Vec::new();
    s.handle_packet(clock(5), pkt, r, &mut ev).unwrap();
    assert_eq!(s.salt(), 555);
    assert!(s.poll_transmit(clock(6), &mut out));
    let (salt, _, msgs) = srv.read(&out);
    assert_eq!(salt, 555);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].msg_id, id);
}

#[test]
fn time_correction_on_bad_msg_16() {
    let mut s = Session::new(key(), 1, 0, &init());
    let mut srv = Server::new(&s);
    s.enqueue(1, bytes(&GET_CONFIG));
    let mut out = BufMut::with_capacity(0);
    s.poll_transmit(clock(0), &mut out);
    let (_, _, msgs) = srv.read(&out);
    // The server is 1000 s ahead.
    srv.next_id = ((1_700_001_000i64) << 32) | 1;
    let mut b = ids::BAD_MSG_NOTIFICATION.to_le_bytes().to_vec();
    b.extend_from_slice(&msgs[0].msg_id.to_le_bytes());
    b.extend_from_slice(&1i32.to_le_bytes());
    b.extend_from_slice(&16i32.to_le_bytes());
    let (pkt, r) = srv.packet(0, &b);
    s.handle_packet(clock(0), pkt, r, &mut Vec::new()).unwrap();
    assert!((s.time_offset_s() - 1000).abs() <= 1);
    s.poll_transmit(clock(1), &mut out);
    let (_, _, msgs2) = srv.read(&out);
    assert!(msgs2[0].msg_id >> 32 >= 1_700_001_000);
}

#[test]
fn reconnect_retransmits_under_original_id() {
    let mut s = Session::new(key(), 1, 0, &init());
    let srv = Server::new(&s);
    s.enqueue(1, bytes(&GET_CONFIG));
    s.enqueue(2, bytes(&GET_CONFIG));
    let mut out = BufMut::with_capacity(0);
    s.poll_transmit(clock(0), &mut out);
    let (_, _, first) = srv.read(&out);
    s.on_disconnect(clock(100));
    assert!(s.poll_transmit(clock(200), &mut out));
    let (_, _, again) = srv.read(&out);
    let a: Vec<(i64, i32)> = first.iter().map(|m| (m.msg_id, m.seqno)).collect();
    let b: Vec<(i64, i32)> = again.iter().map(|m| (m.msg_id, m.seqno)).collect();
    assert_eq!(a, b);
    // wrapped again in initConnection on the new connection
    assert!(again[0].body.len() > 4);
}

#[test]
fn gzipped_result_and_updates_in_container() {
    let mut s = Session::new(key(), 1, 0, &init());
    let mut srv = Server::new(&s);
    s.enqueue(5, bytes(&GET_CONFIG));
    let mut out = BufMut::with_capacity(0);
    s.poll_transmit(clock(0), &mut out);
    let (_, _, msgs) = srv.read(&out);

    let payload: Vec<u8> = (0..5000u32).map(|i| (i % 7) as u8).collect();
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(&payload).unwrap();
    let gz = e.finish().unwrap();
    let mut packed = ids::GZIP_PACKED.to_le_bytes().to_vec();
    tl_types::rt::write_bytes(&mut packed, &gz);
    let mut result = ids::RPC_RESULT.to_le_bytes().to_vec();
    result.extend_from_slice(&msgs[0].msg_id.to_le_bytes());
    result.extend_from_slice(&packed);
    let update = 0xe317af7eu32.to_le_bytes(); // updatesTooLong

    let mut c = ids::MSG_CONTAINER.to_le_bytes().to_vec();
    c.extend_from_slice(&2i32.to_le_bytes());
    for (i, item) in [&result[..], &update[..]].iter().enumerate() {
        c.extend_from_slice(&(((1_700_000_000i64) << 32) | (100 + 4 * i as i64 + 1)).to_le_bytes());
        c.extend_from_slice(&1i32.to_le_bytes());
        c.extend_from_slice(&(item.len() as u32).to_le_bytes());
        c.extend_from_slice(item);
    }
    let (pkt, r) = srv.packet(0, &c);
    let mut ev = Vec::new();
    s.handle_packet(clock(1), pkt, r, &mut ev).unwrap();
    assert_eq!(ev.len(), 2);
    match &ev[0] {
        Event::Result { req: 5, body } => assert_eq!(&body[..], &payload[..]),
        e => panic!("{e:?}"),
    }
    assert!(matches!(&ev[1], Event::Update(b) if b[..] == update[..]));
    // both items acked
    assert_eq!(s.acks.len(), 2);
}

#[test]
fn cancel_sends_drop_answer() {
    let mut s = Session::new(key(), 1, 0, &init());
    let srv = Server::new(&s);
    s.enqueue(1, bytes(&GET_CONFIG));
    let mut out = BufMut::with_capacity(0);
    s.poll_transmit(clock(0), &mut out);
    let (_, _, msgs) = srv.read(&out);
    s.cancel(1);
    assert_eq!(s.in_flight(), 0);
    s.poll_transmit(clock(1), &mut out);
    let (_, _, m) = srv.read(&out);
    assert_eq!(u32::from_le_bytes(m[0].body[..4].try_into().unwrap()), ids::RPC_DROP_ANSWER);
    assert_eq!(i64::from_le_bytes(m[0].body[4..12].try_into().unwrap()), msgs[0].msg_id);
}

#[test]
fn garbage_never_panics() {
    let mut s = Session::new(key(), 1, 0, &init());
    let mut srv = Server::new(&s);
    for n in 0..64usize {
        let body: Vec<u8> = (0..n).map(|i| (i * 31) as u8).collect();
        let mut b = ids::MSG_CONTAINER.to_le_bytes().to_vec();
        b.extend_from_slice(&body);
        let (pkt, r) = srv.packet(1, &b);
        let _ = s.handle_packet(clock(1), pkt, r, &mut Vec::new());
    }
}

/// Decrypt the MTProto 1.0 inner message of `auth.bindTempAuthKey` with the permanent key.
fn open_bind(body: &[u8], perm: &AuthKey) -> (i64, Vec<u8>) {
    assert_eq!(u32::from_le_bytes(body[..4].try_into().unwrap()), 0xcdd42a05);
    assert_eq!(&body[4..12], &perm.id());
    let mut r = tl_types::Reader::new(&body[24..]);
    let enc = r.bytes().unwrap().to_vec();
    assert_eq!(enc.len(), 104);
    assert_eq!(&enc[..8], &perm.id());
    let mk: [u8; 16] = enc[8..24].try_into().unwrap();
    let (k, iv) = mcrypto::kdf1(perm, &mk, Side::Client);
    let mut data = enc[24..].to_vec();
    mt_crypto::aes::ige_decrypt(&mut data, &k, &iv);
    use sha1::Digest;
    assert_eq!(&sha1::Sha1::digest(&data[..72])[4..20], &mk);
    let msg_id = i64::from_le_bytes(data[16..24].try_into().unwrap());
    assert_eq!(i32::from_le_bytes(data[24..28].try_into().unwrap()), 0, "seqno 0");
    (msg_id, data[32..72].to_vec())
}

#[test]
fn pfs_bind_holds_requests_until_bound() {
    let perm = AuthKey::from_bytes(core::array::from_fn(|i| (i * 13 + 5) as u8));
    let mut s = Session::new(key(), 77, 0, &init());
    let mut srv = Server::new(&s);
    s.enqueue(1, bytes(&GET_CONFIG));
    s.start_bind(AuthKey::from_bytes(*perm.bytes()), 1_700_086_400);
    assert!(!s.is_bound());

    let mut out = BufMut::with_capacity(0);
    assert!(s.poll_transmit(clock(0), &mut out));
    let (_, _, msgs) = srv.read(&out);
    assert_eq!(msgs.len(), 1, "only the bind goes out");
    assert_eq!(msgs[0].body.len(), BIND_LEN);
    let (inner_id, inner) = open_bind(&msgs[0].body, &perm);
    assert_eq!(inner_id, msgs[0].msg_id, "inner msg_id is the outer one");
    assert_eq!(u32::from_le_bytes(inner[..4].try_into().unwrap()), 0x75a3f765);
    assert_eq!(&inner[12..20], &key().id(), "temp key id");
    assert_eq!(&inner[20..28], &perm.id(), "perm key id");
    assert_eq!(i64::from_le_bytes(inner[28..36].try_into().unwrap()), s.session_id());
    assert_eq!(i32::from_le_bytes(inner[36..40].try_into().unwrap()), 1_700_086_400);
    assert!(!s.poll_transmit(clock(1), &mut out), "the request waits for the bind");

    // bad_msg_notification 17 (msg_id too high): the bind goes again with a new
    // msg_id, and its inner message is rebuilt to match
    let mut b = ids::BAD_MSG_NOTIFICATION.to_le_bytes().to_vec();
    b.extend_from_slice(&msgs[0].msg_id.to_le_bytes());
    b.extend_from_slice(&msgs[0].seqno.to_le_bytes());
    b.extend_from_slice(&17i32.to_le_bytes());
    let (pkt, r) = srv.packet(1, &b);
    let mut ev = Vec::new();
    s.handle_packet(clock(5), pkt, r, &mut ev).unwrap();
    assert!(s.poll_transmit(clock(6), &mut out));
    let (_, _, msgs2) = srv.read(&out);
    let bind = msgs2.iter().find(|m| m.body.len() == BIND_LEN).expect("bind again");
    assert_ne!(bind.msg_id, msgs[0].msg_id);
    assert_eq!(open_bind(&bind.body, &perm).0, bind.msg_id);
    assert!(msgs2.iter().all(|m| m.body != GET_CONFIG));

    // boolTrue: bound, and the request goes out wrapped in initConnection
    let (pkt, r) = srv.rpc_result(bind.msg_id, &0x997275b5u32.to_le_bytes());
    ev.clear();
    s.handle_packet(clock(10), pkt, r, &mut ev).unwrap();
    assert!(matches!(ev[..], [Event::Bound]), "{ev:?}");
    assert!(s.is_bound());
    assert!(s.poll_transmit(clock(11), &mut out));
    let (_, _, msgs) = srv.read(&out);
    let req = msgs.iter().find(|m| m.body.ends_with(&GET_CONFIG)).expect("request");
    let prefix = init().prefix();
    assert_eq!(&req.body[..prefix.len()], &prefix[..]);
}

#[test]
fn pfs_bind_failure_is_reported() {
    let perm = AuthKey::from_bytes([3; 256]);
    let mut s = Session::new(key(), 77, 0, &init());
    let mut srv = Server::new(&s);
    s.start_bind(perm, 1);
    let mut out = BufMut::with_capacity(0);
    assert!(s.poll_transmit(clock(0), &mut out));
    let (_, _, msgs) = srv.read(&out);
    let mut err = ids::RPC_ERROR.to_le_bytes().to_vec();
    err.extend_from_slice(&400i32.to_le_bytes());
    let mut w = Vec::new();
    tl_types::rt::write_bytes(&mut w, b"ENCRYPTED_MESSAGE_INVALID");
    err.extend_from_slice(&w);
    let (pkt, r) = srv.rpc_result(msgs[0].msg_id, &err);
    let mut ev = Vec::new();
    s.handle_packet(clock(10), pkt, r, &mut ev).unwrap();
    match &ev[..] {
        [Event::BindFailed { code: 400, message }] => assert_eq!(&message[..], b"ENCRYPTED_MESSAGE_INVALID"),
        e => panic!("{e:?}"),
    }
    assert!(!s.is_bound());
}

#[test]
fn replayed_old_message_is_dropped() {
    let mut s = Session::new(key(), 1, 0, &init());
    let mut srv = Server::new(&s);
    let update = 0xe317af7eu32.to_le_bytes(); // updatesTooLong
    let (first, first_range) = srv.packet(1, &update);
    let replay = first.to_vec();
    let mut ev = Vec::new();
    s.handle_packet(clock(1), first, first_range.clone(), &mut ev).unwrap();
    for _ in 0..300 {
        let (p, r) = srv.packet(1, &update);
        s.handle_packet(clock(2), p, r, &mut ev).unwrap();
    }
    assert_eq!(ev.iter().filter(|e| matches!(e, Event::Update(_))).count(), 301);
    // A recorded packet sent again long after its msg_id left the duplicate window.
    let mut again = BufMut::with_capacity(replay.len());
    again.extend_from_slice(&replay);
    ev.clear();
    s.handle_packet(clock(3), again, first_range, &mut ev).unwrap();
    assert!(ev.iter().all(|e| !matches!(e, Event::Update(_))), "replay delivered again: {ev:?}");
}
