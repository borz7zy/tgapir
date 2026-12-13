//! `help.getConfig` on the test servers through the non-blocking runtime.
//!
//! `cargo run -p mt-net --example get_config` (needs TG_API_ID from my.telegram.org;
//! TG_BAD_FIRST=1 puts a dead address first).

use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use mt_net::*;
use tl_types::TlWrite;
use tl_types::api::{enums, functions};

fn main() {
    let api_id: i32 =
        std::env::var("TG_API_ID").ok().and_then(|v| v.parse().ok()).expect("set TG_API_ID (from my.telegram.org)");
    let init = InitParams {
        api_id,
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
    // TG_BAD_FIRST=1: an address that never answers goes first (happy eyeballs check)
    if std::env::var("TG_BAD_FIRST").as_deref() == Ok("1") {
        let bad =
            DcOption { id: 2, addr: "10.255.255.1:443".parse().unwrap(), media_only: false, secret: None, cdn: false };
        cfg.dcs.insert(0, bad);
    }

    let (tx, rx) = mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    let sink = Arc::new(move |ev: NetEvent| {
        let _ = tx.lock().unwrap().send(ev);
    });
    let rt = Runtime::start(cfg, sink).expect("start");
    let t0 = Instant::now();
    let req = rt.invoke(2, ConnKind::Main, Bytes::copy_from_slice(&functions::help::GetConfig::new().to_vec()));

    loop {
        match rx.recv_timeout(Duration::from_secs(30)).expect("timeout") {
            NetEvent::Result { req: r, body } if r == req => {
                let enums::Config::Config(c) = tl_types::Reader::new(&body).read::<enums::Config>().expect("decode");
                println!(
                    "help.getConfig in {:?}: this_dc={} test_mode={} dc_options={}",
                    t0.elapsed(),
                    c.this_dc,
                    c.test_mode,
                    c.dc_options.len()
                );
                for o in c.dc_options.iter().flatten().take(6) {
                    let enums::DcOption::DcOption(o) = o;
                    println!(
                        "  dc{} {}:{} media_only={} ipv6={}",
                        o.id,
                        o.ip_address.as_str().unwrap_or("?"),
                        o.port,
                        o.media_only,
                        o.ipv6
                    );
                }
                break;
            }
            NetEvent::RpcError { code, message, .. } => {
                panic!("rpc error {code} {}", String::from_utf8_lossy(&message))
            }
            NetEvent::AuthKey { dc, .. } => println!("new auth key for dc{dc} after {:?}", t0.elapsed()),
            ev => println!("{ev:?}"),
        }
    }
    rt.shutdown();
}
