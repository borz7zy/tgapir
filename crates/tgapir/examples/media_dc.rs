//! Media-only addresses: take the real DC list from `help.getConfig`, then send a request
//! over a download connection. It must reach a media-only address with `-dc` in the
//! obfuscation header and bind a media temporary key (PFS).
//!
//! `cargo run -p tgapir --example media_dc` (production servers; TG_DC picks the DC, default 2)

use std::sync::Arc;
use std::time::Instant;

use tgapir::tl::api::{enums, functions};
use tgapir::*;

fn main() {
    let dc: i32 = std::env::var("TG_DC").ok().and_then(|v| v.parse().ok()).unwrap_or(2);
    let cfg = Config::new(InitParams {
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
        layer: LAYER,
    });
    let t0 = Instant::now();
    let client = Client::start(
        cfg,
        Arc::new(move |ev: NetEvent| {
            if let NetEvent::State { dc, kind, state } = ev {
                println!("  {:>6.0?} dc{dc} {kind:?} {state:?}", t0.elapsed());
            }
        }),
    )
    .unwrap();

    let body = block_on(client.call(dc, ConnKind::Main, &functions::help::GetConfig::new())).expect("help.getConfig");
    let enums::Config::Config(c) = decode::<functions::help::GetConfig>(&body).unwrap();
    let mut dcs = Vec::new();
    for o in c.dc_options.iter().flatten() {
        let enums::DcOption::DcOption(o) = o;
        if o.tcpo_only || o.cdn || o.ipv6 {
            continue;
        }
        let Ok(ip) = o.ip_address.as_str().unwrap_or("").parse::<std::net::IpAddr>() else { continue };
        dcs.push(DcOption {
            id: o.id,
            addr: std::net::SocketAddr::new(ip, o.port as u16),
            media_only: o.media_only,
            secret: o.secret.and_then(|s| s.0.try_into().ok()),
            cdn: false,
        });
    }
    let media: Vec<_> = dcs.iter().filter(|o| o.id == dc && o.media_only).map(|o| o.addr).collect();
    println!("dc{dc} media-only addresses: {media:?}");
    assert!(!media.is_empty(), "no media-only address for dc{dc}");
    client.set_dcs(dcs);

    let t = Instant::now();
    match block_on(client.call(dc, ConnKind::Download, &functions::help::GetNearestDc::new())) {
        Ok(b) => {
            let enums::NearestDc::NearestDc(n) = decode::<functions::help::GetNearestDc>(&b).unwrap();
            println!(
                "download connection: help.getNearestDc in {:?} (country {:?}, this_dc {})",
                t.elapsed(),
                n.country.as_str().unwrap_or("?"),
                n.this_dc
            );
        }
        Err(e) => println!("download connection: {e} after {:?}", t.elapsed()),
    }
    client.shutdown();
}
