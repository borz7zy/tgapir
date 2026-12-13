//! Live check against a Telegram DC with blocking std sockets:
//! key exchange, then an encrypted `ping_delay_disconnect` -> `pong`, then
//! `help.getNearestDc` (answered without login).
//!
//! `cargo run -p mt-proto --example live_handshake -- [ip:port] [dc]`

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use mt_proto::session::{parse_plain, plain_msg_id, write_plain};
use mt_proto::transport::MAX_HEADER;
use mt_proto::*;

fn read_frame(sock: &mut TcpStream, t: &mut Transport, buf: &mut Vec<u8>) -> BufMut {
    loop {
        if let Some((h, l)) = t.frame_len(buf).expect("transport")
            && buf.len() >= h + l
        {
            let mut out = BufMut::with_capacity(l);
            out.extend_from_slice(&buf[h..h + l]);
            buf.drain(..h + l);
            return out;
        }
        let mut tmp = [0u8; 65536];
        let n = sock.read(&mut tmp).expect("read");
        assert!(n > 0, "connection closed");
        let start = buf.len();
        buf.extend_from_slice(&tmp[..n]);
        t.decrypt_incoming(&mut buf[start..]);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let addr = args.get(1).map(String::as_str).unwrap_or("149.154.167.51:443");
    let dc: i32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(2);
    let mut sock = TcpStream::connect(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    sock.set_nodelay(true).unwrap();

    let mut opening = Vec::new();
    let mut t = Transport::new(&TransportConfig::default(), dc as i16, &mut opening);
    sock.write_all(&opening).unwrap();

    let t0 = std::time::Instant::now();
    let mut hs = Handshake::new(dc, false, false, KeyKind::Permanent);
    let mut last = 0i64;
    let mut body = hs.start();
    let mut rbuf = Vec::new();
    let result = loop {
        let mut out = Vec::new();
        write_plain(&mut out, plain_msg_id(Clock::now(), 0, &mut last), &body);
        let s = t.seal(&mut out);
        sock.write_all(&out[s..]).unwrap();
        let frame = read_frame(&mut sock, &mut t, &mut rbuf);
        let reply = parse_plain(&frame).expect("plain reply");
        match hs.handle(reply, Clock::now().unix_ms / 1000).expect("handshake") {
            handshake::Step::Send(b) => body = b,
            handshake::Step::Done(r) => break r,
        }
    };
    println!(
        "auth key {:?} in {:?}, time offset {} s, salt {:#x}",
        result.auth_key,
        t0.elapsed(),
        result.time_offset,
        result.server_salt
    );

    let init = InitParams {
        api_id: 0,
        device_model: "tgapir".into(),
        system_version: std::env::consts::OS.into(),
        app_version: "0.1".into(),
        system_lang_code: "en".into(),
        lang_pack: "".into(),
        lang_code: "en".into(),
        layer: tl_types::LAYER,
    };
    let mut session = Session::new(result.auth_key, result.server_salt, result.time_offset, &init);
    session.ping(Clock::now(), 35);
    // help.getNearestDc
    session.enqueue(1, Bytes::copy_from_slice(&0x1fb33026u32.to_le_bytes()));
    let mut out = BufMut::with_capacity(0);
    let mut events = Vec::new();
    let mut got = (false, false);
    while !(got.0 && got.1) {
        while session.poll_transmit(Clock::now(), &mut out) {
            let s = t.seal(&mut out);
            sock.write_all(&out[s..]).unwrap();
        }
        let frame = read_frame(&mut sock, &mut t, &mut rbuf);
        let n = frame.len();
        session.handle_packet(Clock::now(), frame, 0..n, &mut events).expect("packet");
        for e in events.drain(..) {
            match e {
                Event::Pong { rtt_ms } => {
                    println!("pong, rtt {rtt_ms} ms");
                    got.0 = true;
                }
                Event::Result { req: 1, body } => {
                    let v: tl_types::api::enums::NearestDc = tl_types::Reader::new(&body).read().expect("decode");
                    println!("help.getNearestDc -> {v:?}");
                    got.1 = true;
                }
                Event::RpcError { req, code, message } => {
                    println!("rpc error for {req}: {code} {}", String::from_utf8_lossy(&message));
                    got.1 = true;
                }
                e => println!("event: {e:?}"),
            }
        }
    }
    let _ = MAX_HEADER;
}
