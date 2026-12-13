//! Sign in on Telegram's test servers and fetch the account.
//!
//! Test numbers are `99966<dc><4 digits>`; their login code is the dc digit five
//! times. Nothing is stored: the auth key is printed and dropped.
//!
//! `cargo run -p tgapir --example test_login` (needs TG_API_ID / TG_API_HASH from my.telegram.org).

use std::sync::Arc;

use tgapir::tl::api::{enums, functions, types};
use tgapir::tl::{Obj, Vector};
use tgapir::*;

fn main() {
    let api_id: i32 =
        std::env::var("TG_API_ID").ok().and_then(|v| v.parse().ok()).expect("set TG_API_ID (from my.telegram.org)");
    let api_hash = std::env::var("TG_API_HASH").expect("set TG_API_HASH (from my.telegram.org)");
    let dc: i32 = std::env::var("TG_TEST_DC").ok().and_then(|v| v.parse().ok()).unwrap_or(2);
    let phone =
        std::env::var("TG_TEST_PHONE").unwrap_or_else(|_| format!("99966{dc}{:04}", mt_crypto::rand::below(10000)));
    let code = dc.to_string().repeat(5);

    let mut cfg = Config::new(InitParams {
        api_id,
        device_model: "tgapir example".into(),
        system_version: std::env::consts::OS.into(),
        app_version: "0.1".into(),
        system_lang_code: "en".into(),
        lang_pack: "".into(),
        lang_code: "en".into(),
        layer: LAYER,
    });
    cfg.test_servers = true;
    cfg.dcs = default_dcs(true);
    let sink = Arc::new(|ev: NetEvent| match ev {
        NetEvent::AuthKey { dc, key } => println!("[event] new auth key for dc{dc} ({} bytes, not stored)", key.len()),
        NetEvent::Update { body, .. } => println!("[event] update {:#010x?}", tl::RawObject(&body).constructor_id()),
        _ => {}
    });
    let client = Client::start(cfg, sink).expect("start");
    let t0 = std::time::Instant::now();

    // auth.sendCode, following PHONE_MIGRATE to the account's home DC.
    let settings = enums::CodeSettings::CodeSettings(types::CodeSettings::default());
    let mut home = dc;
    let sent = loop {
        let req = functions::auth::SendCode::new(
            phone.as_str().into(),
            api_id,
            api_hash.as_str().into(),
            Obj::new(&settings),
        );
        match block_on(client.call(home, ConnKind::Main, &req)) {
            Ok(body) => break body,
            Err(CallError::Rpc(e)) if e.migrate_dc().is_some() => {
                home = e.migrate_dc().unwrap();
                println!("{e} -> dc{home}");
            }
            Err(e) => panic!("auth.sendCode: {e}"),
        }
    };
    let sent = decode::<functions::auth::SendCode>(&sent).expect("decode");
    let enums::auth::SentCode::SentCode(sent) = sent else { panic!("unexpected {sent:?}") };
    let hash = sent.phone_code_hash;
    println!("code sent to {phone} after {:?}: {:?}", t0.elapsed(), sent.r#type);

    let mut sign_in = functions::auth::SignIn::new(phone.as_str().into(), hash);
    sign_in.phone_code = Some(code.as_str().into());
    let auth = block_on(client.call(home, ConnKind::Main, &sign_in)).expect("auth.signIn");
    let auth = match decode::<functions::auth::SignIn>(&auth).expect("decode") {
        enums::auth::Authorization::Authorization(_) => auth,
        enums::auth::Authorization::SignUpRequired(_) => {
            println!("new test account: signing up");
            let up = functions::auth::SignUp::new(phone.as_str().into(), hash, "tgapir".into(), "test".into());
            block_on(client.call(home, ConnKind::Main, &up)).expect("auth.signUp")
        }
    };
    let enums::auth::Authorization::Authorization(a) = decode::<functions::auth::SignIn>(&auth).unwrap() else {
        unreachable!()
    };
    if let enums::User::User(u) = a.user.get().unwrap() {
        println!(
            "signed in as id={} name={:?} phone={:?} after {:?}",
            u.id,
            u.first_name.map(|n| n.as_str().unwrap_or("?").to_owned()),
            u.phone.map(|p| p.as_str().unwrap_or("?").to_owned()),
            t0.elapsed()
        );
    }

    // An authorized call: users.getUsers([inputUserSelf]).
    let me = [enums::InputUser::InputUserSelf(types::InputUserSelf {})];
    let body = block_on(client.call(home, ConnKind::Main, &functions::users::GetUsers::new(Vector::Slice(&me))))
        .expect("users.getUsers");
    let users = decode::<functions::users::GetUsers>(&body).unwrap();
    println!("users.getUsers -> {} user(s), {} bytes", users.len(), body.len());

    // Pipelining: 50 requests in flight at once on the same session.
    let t1 = std::time::Instant::now();
    let calls: Vec<_> =
        (0..50).map(|_| client.call(home, ConnKind::Main, &functions::help::GetNearestDc::new())).collect();
    for c in calls {
        block_on(c).expect("help.getNearestDc");
    }
    println!("50 pipelined help.getNearestDc in {:?}", t1.elapsed());

    let _ = block_on(client.call(home, ConnKind::Main, &functions::auth::LogOut::new()));
    client.shutdown();
}
