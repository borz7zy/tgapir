//! End-to-end check of SOCKS5: a minimal local SOCKS5 server (username/password),
//! then `help.getConfig` on the test servers through it.
//!
//! `cargo run -p mt-net --example socks5_proxy`
//! With a real server: `TG_SOCKS=host:port [TG_SOCKS_USER=.. TG_SOCKS_PASS=..] cargo run ...`

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use mt_net::*;
use tl_types::TlWrite;
use tl_types::api::{enums, functions};

fn main() {
    let (addr, auth) = match std::env::var("TG_SOCKS") {
        Ok(a) => {
            let auth = std::env::var("TG_SOCKS_USER").ok().zip(std::env::var("TG_SOCKS_PASS").ok());
            (a.to_socket_addrs().expect("resolve").next().expect("address"), auth)
        }
        Err(_) => {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            std::thread::spawn(move || {
                for c in l.incoming().flatten() {
                    std::thread::spawn(move || {
                        if let Err(e) = serve(c) {
                            eprintln!("socks: {e}");
                        }
                    });
                }
            });
            println!("local SOCKS5 server on {addr}");
            (addr, Some(("user".to_string(), "secret".to_string())))
        }
    };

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
    cfg.test_servers = true;
    cfg.dcs = default_dcs(true);
    cfg.proxy = Some(Proxy::Socks5 { addr, auth });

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
                    "help.getConfig through SOCKS5 in {:?}: this_dc={} dc_options={}",
                    t0.elapsed(),
                    c.this_dc,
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

fn serve(mut c: TcpStream) -> std::io::Result<()> {
    let bad = |m: &str| std::io::Error::other(m.to_string());
    let mut b = [0u8; 2];
    c.read_exact(&mut b)?;
    let mut methods = vec![0u8; b[1] as usize];
    c.read_exact(&mut methods)?;
    if b[0] != 5 || !methods.contains(&2) {
        c.write_all(&[5, 0xff])?;
        return Err(bad("client offers no password auth"));
    }
    c.write_all(&[5, 2])?;
    let mut v = [0u8; 2];
    c.read_exact(&mut v)?;
    let mut user = vec![0u8; v[1] as usize];
    c.read_exact(&mut user)?;
    let mut l = [0u8; 1];
    c.read_exact(&mut l)?;
    let mut pass = vec![0u8; l[0] as usize];
    c.read_exact(&mut pass)?;
    let ok = user == b"user" && pass == b"secret";
    c.write_all(&[1, if ok { 0 } else { 1 }])?;
    if !ok {
        return Err(bad("wrong credentials"));
    }
    let mut req = [0u8; 4];
    c.read_exact(&mut req)?;
    let ip: IpAddr = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            c.read_exact(&mut a)?;
            a.into()
        }
        4 => {
            let mut a = [0u8; 16];
            c.read_exact(&mut a)?;
            a.into()
        }
        _ => return Err(bad("unsupported address type")),
    };
    let mut p = [0u8; 2];
    c.read_exact(&mut p)?;
    let target = SocketAddr::new(ip, u16::from_be_bytes(p));
    let up = match TcpStream::connect_timeout(&target, Duration::from_secs(10)) {
        Ok(s) => s,
        Err(e) => {
            c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])?;
            return Err(e);
        }
    };
    // reply with an IPv4 bound address
    c.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])?;
    let (mut a, mut b) = (c.try_clone()?, up.try_clone()?);
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut b, &mut a);
        let _ = a.shutdown(std::net::Shutdown::Both);
    });
    let mut up = up;
    let _ = std::io::copy(&mut c, &mut up);
    let _ = up.shutdown(std::net::Shutdown::Both);
    Ok(())
}
