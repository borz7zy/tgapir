//! End-to-end check of fake-TLS (`ee` secrets): a minimal local MTProxy that speaks
//! fake-TLS to the client and plain obfuscated2 to the test datacenter, then
//! `help.getConfig` through it.
//!
//! `cargo run -p mt-net --example faketls_proxy`
//! With a real proxy instead: `TG_PROXY=host:port TG_SECRET=ee... cargo run ...`

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mt_crypto::aes::AesCtr;
use mt_crypto::faketls::hmac_sha256;
use mt_net::*;
use mt_proto::transport::parse_secret;
use sha2::{Digest, Sha256};
use tl_types::TlWrite;
use tl_types::api::{enums, functions};

const SECRET: [u8; 16] = *b"tgapir-test-key!";
const DOMAIN: &str = "www.example.com";

fn main() {
    let (proxy_addr, secret_text) = match (std::env::var("TG_PROXY"), std::env::var("TG_SECRET")) {
        (Ok(p), Ok(s)) => (p.to_socket_addrs().expect("resolve").next().expect("address"), s),
        _ => {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            std::thread::spawn(move || {
                for c in l.incoming().flatten() {
                    std::thread::spawn(move || {
                        if let Err(e) = serve(c) {
                            eprintln!("proxy: {e}");
                        }
                    });
                }
            });
            let hex: String = SECRET.iter().chain(DOMAIN.as_bytes()).map(|b| format!("{b:02x}")).collect();
            println!("local fake-TLS proxy on {addr}");
            (addr, format!("ee{hex}"))
        }
    };
    let transport = parse_secret(&secret_text).expect("secret");
    assert!(transport.tls_domain.is_some(), "not an ee secret");

    let init = InitParams {
        api_id: std::env::var("TG_API_ID")
            .ok()
            .and_then(|v| v.parse().ok())
            .expect("set TG_API_ID (from my.telegram.org)"),
        device_model: "tgapir example".into(),
        system_version: std::env::consts::OS.into(),
        app_version: "0.1".into(),
        system_lang_code: "en".into(),
        lang_pack: "".into(),
        lang_code: "en".into(),
        layer: tl_types::LAYER,
    };
    let mut cfg = NetConfig::new(init);
    let real = std::env::var("TG_PROXY").is_ok();
    cfg.test_servers = !real;
    cfg.dcs = default_dcs(!real);
    cfg.proxy = Some(Proxy::MtProxy { addr: proxy_addr, transport });

    let (tx, rx) = mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    let rt = Runtime::start(cfg, Arc::new(move |ev: NetEvent| drop(tx.lock().unwrap().send(ev)))).unwrap();
    let t0 = Instant::now();
    let req = rt.invoke(2, ConnKind::Main, Bytes::copy_from_slice(&functions::help::GetConfig::new().to_vec()));
    loop {
        match rx.recv_timeout(Duration::from_secs(30)).expect("timeout") {
            NetEvent::Result { req: r, body } if r == req => {
                let enums::Config::Config(c) = tl_types::Reader::new(&body).read::<enums::Config>().unwrap();
                println!(
                    "help.getConfig through fake-TLS in {:?}: this_dc={} test_mode={} dc_options={}",
                    t0.elapsed(),
                    c.this_dc,
                    c.test_mode,
                    c.dc_options.len()
                );
                break;
            }
            NetEvent::RpcError { code, message, .. } => {
                panic!("rpc error {code} {}", String::from_utf8_lossy(&message))
            }
            NetEvent::State { state, .. } => println!("state {state:?} after {:?}", t0.elapsed()),
            _ => {}
        }
    }
    rt.shutdown();
}

// ----- the proxy -----

fn read_record(s: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 5];
    s.read_exact(&mut h)?;
    let mut body = vec![0u8; u16::from_be_bytes([h[3], h[4]]) as usize];
    s.read_exact(&mut body)?;
    Ok((h[0], body))
}

fn serve(mut client: TcpStream) -> Result<(), String> {
    // ClientHello: random = HMAC(secret, hello with zero random) ^ time in the last 4 bytes.
    let mut hello = vec![0u8; 5];
    client.read_exact(&mut hello).map_err(|e| e.to_string())?;
    if hello[..3] != *b"\x16\x03\x01" {
        return Err("not a TLS hello".into());
    }
    let len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
    hello.resize(5 + len, 0);
    client.read_exact(&mut hello[5..]).map_err(|e| e.to_string())?;
    let client_random: [u8; 32] = hello[11..43].try_into().unwrap();
    let mut zeroed = hello.clone();
    zeroed[11..43].fill(0);
    let d = hmac_sha256(&SECRET, &[&zeroed]);
    if d[..28] != client_random[..28] {
        return Err("bad hello signature".into());
    }
    let t =
        i32::from_le_bytes(d[28..32].try_into().unwrap()) ^ i32::from_le_bytes(client_random[28..].try_into().unwrap());
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i32;
    if (now - t).abs() > 120 {
        return Err(format!("hello time skew {}", now - t));
    }

    // ServerHello + CCS + one application record, signed over the client random.
    let mut resp = b"\x16\x03\x03\x00\x7a\x02\x00\x00\x76\x03\x03".to_vec();
    resp.extend_from_slice(&[0u8; 32]);
    resp.push(0x20);
    resp.extend_from_slice(&hello[44..76]); // echo the session id
    resp.resize(5 + 0x7a, 0);
    resp.extend_from_slice(b"\x14\x03\x03\x00\x01\x01\x17\x03\x03\x01\x00");
    let mut noise = [0u8; 256];
    mt_crypto::rand::fill(&mut noise);
    resp.extend_from_slice(&noise);
    let mac = hmac_sha256(&SECRET, &[&client_random, &resp]);
    resp[11..43].copy_from_slice(&mac);
    client.write_all(&resp).map_err(|e| e.to_string())?;

    // Client stream: CCS, then records carrying obfuscated2 keyed with the secret.
    let (ty, _) = read_record(&mut client).map_err(|e| e.to_string())?;
    if ty != 0x14 {
        return Err("expected change_cipher_spec".into());
    }
    let mut stream = Vec::new();
    while stream.len() < 64 {
        let (ty, body) = read_record(&mut client).map_err(|e| e.to_string())?;
        if ty != 0x17 {
            return Err("expected application data".into());
        }
        stream.extend_from_slice(&body);
    }
    let init: [u8; 64] = stream[..64].try_into().unwrap();
    let key = |k: &[u8]| -> [u8; 32] { Sha256::new().chain_update(k).chain_update(SECRET).finalize().into() };
    let mut rev = [0u8; 48];
    for (d, s) in rev.iter_mut().zip(init[8..56].iter().rev()) {
        *d = *s;
    }
    let mut from_client = AesCtr::new(&key(&init[8..40]), init[40..56].try_into().unwrap());
    let mut to_client = AesCtr::new(&key(&rev[..32]), rev[32..48].try_into().unwrap());
    let mut head = init;
    from_client.apply(&mut head);
    if head[56..60] != [0xdd; 4] {
        return Err("expected padded intermediate".into());
    }
    let dc = i16::from_le_bytes([head[60], head[61]]).unsigned_abs() as i32 % 10000;
    let target: SocketAddr = default_dcs(true).into_iter().find(|o| o.id == dc && !o.addr.is_ipv6()).ok_or("dc")?.addr;

    // Upstream: plain obfuscated2 (no secret) to the datacenter.
    let mut up = TcpStream::connect_timeout(&target, Duration::from_secs(10)).map_err(|e| e.to_string())?;
    let mut uinit = [0u8; 64];
    loop {
        mt_crypto::rand::fill(&mut uinit);
        if uinit[0] != 0xef && uinit[4..8] != [0; 4] && uinit[..4] != [0xdd; 4] && uinit[..4] != [0xee; 4] {
            break;
        }
    }
    uinit[56..60].copy_from_slice(&[0xdd; 4]);
    uinit[60..62].copy_from_slice(&(dc as i16).to_le_bytes());
    let mut urev = [0u8; 48];
    for (d, s) in urev.iter_mut().zip(uinit[8..56].iter().rev()) {
        *d = *s;
    }
    let mut to_dc = AesCtr::new(uinit[8..40].try_into().unwrap(), uinit[40..56].try_into().unwrap());
    let mut from_dc = AesCtr::new(urev[..32].try_into().unwrap(), urev[32..48].try_into().unwrap());
    let mut enc = uinit;
    to_dc.apply(&mut enc);
    up.write_all(&uinit[..56]).and_then(|_| up.write_all(&enc[56..])).map_err(|e| e.to_string())?;

    let mut rest = stream[64..].to_vec();
    from_client.apply(&mut rest);
    to_dc.apply(&mut rest);
    up.write_all(&rest).map_err(|e| e.to_string())?;

    // dc -> client: decrypt, re-encrypt with the client keys, wrap in records.
    let (mut up_r, mut cl_w) = (up.try_clone().unwrap(), client.try_clone().unwrap());
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 16384];
        while let Ok(n) = up_r.read(&mut buf) {
            if n == 0 {
                break;
            }
            from_dc.apply(&mut buf[..n]);
            to_client.apply(&mut buf[..n]);
            let mut rec = vec![0x17, 0x03, 0x03];
            rec.extend_from_slice(&(n as u16).to_be_bytes());
            rec.extend_from_slice(&buf[..n]);
            if cl_w.write_all(&rec).is_err() {
                break;
            }
        }
        let _ = cl_w.shutdown(std::net::Shutdown::Both);
    });
    // client -> dc
    while let Ok((ty, mut body)) = read_record(&mut client) {
        if ty != 0x17 {
            return Err("unexpected record".into());
        }
        from_client.apply(&mut body);
        to_dc.apply(&mut body);
        if up.write_all(&body).is_err() {
            break;
        }
    }
    let _ = up.shutdown(std::net::Shutdown::Both);
    Ok(())
}
