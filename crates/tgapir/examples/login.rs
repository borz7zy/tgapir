//! Interactive login on the production servers (or the test servers with `TG_TEST=1`).
//!
//! Sends the code to `TG_PHONE`, then waits for the code to appear in the file
//! `TG_CODE_FILE` (one line). Signs in, makes a few read-only calls and logs out:
//! the client stores nothing, so the authorization would be useless afterwards anyway.
//! Set `TG_KEEP=1` to skip the log-out.
//!
//! If the account has a 2FA password, it is read from `TG_PASSWORD_FILE` (default:
//! `<TG_CODE_FILE>.password`); the file is removed right after reading.
//!
//! `TG_PHONE=+7... TG_CODE_FILE=/tmp/code cargo run -p tgapir --example login`

use std::sync::Arc;
use std::time::{Duration, Instant};

use tgapir::tl::api::{enums, functions, types};
use tgapir::tl::{Obj, Vector};
use tgapir::*;

fn main() {
    let api_id: i32 =
        std::env::var("TG_API_ID").ok().and_then(|v| v.parse().ok()).expect("set TG_API_ID (from my.telegram.org)");
    let api_hash = std::env::var("TG_API_HASH").expect("set TG_API_HASH (from my.telegram.org)");
    let phone: String = std::env::var("TG_PHONE").expect("TG_PHONE").chars().filter(char::is_ascii_digit).collect();
    let code_file = std::env::var("TG_CODE_FILE").expect("TG_CODE_FILE");
    let _ = std::fs::remove_file(&code_file);

    let mut cfg = Config::new(InitParams {
        api_id,
        device_model: "tgapir".into(),
        system_version: std::env::consts::OS.into(),
        app_version: "0.1".into(),
        system_lang_code: "ru".into(),
        lang_pack: "".into(),
        lang_code: "ru".into(),
        layer: LAYER,
    });
    // TG_TEST=1: Telegram's test servers (separate accounts, separate keys).
    if std::env::var("TG_TEST").as_deref() == Ok("1") {
        cfg.test_servers = true;
        cfg.dcs = default_dcs(true);
    }
    let client = Client::start(cfg, Arc::new(|_ev: NetEvent| {})).expect("start");
    let t0 = Instant::now();

    let settings = enums::CodeSettings::CodeSettings(types::CodeSettings::default());
    let mut home = 2;
    let sent = loop {
        let req = functions::auth::SendCode::new(
            phone.as_str().into(),
            api_id,
            api_hash.as_str().into(),
            Obj::new(&settings),
        );
        match block_on(client.call(home, ConnKind::Main, &req)) {
            Ok(b) => break b,
            Err(CallError::Rpc(e)) if e.migrate_dc().is_some() => {
                home = e.migrate_dc().unwrap();
                println!("{e} -> dc{home}");
            }
            Err(e) => {
                println!("auth.sendCode failed: {e}");
                return;
            }
        }
    };
    let enums::auth::SentCode::SentCode(sc) = decode::<functions::auth::SendCode>(&sent).expect("decode") else {
        println!("unexpected sendCode answer");
        return;
    };
    let kind = format!("{:?}", sc.r#type.get().map(|t| t.constructor_id()));
    let kind = match sc.r#type.get() {
        Ok(enums::auth::SentCodeType::App(_)) => "in the Telegram app".to_string(),
        Ok(enums::auth::SentCodeType::Sms(_)) => "by SMS".to_string(),
        Ok(t) => format!("{t:?}"),
        Err(_) => kind,
    };
    println!("CODE_SENT dc{home} {kind} after {:?}; waiting for {code_file}", t0.elapsed());

    let code = loop {
        if let Ok(s) = std::fs::read_to_string(&code_file) {
            let c: String = s.chars().filter(char::is_ascii_digit).collect();
            if !c.is_empty() {
                break c;
            }
        }
        if t0.elapsed() > Duration::from_secs(1800) {
            println!("no code within 30 minutes");
            return;
        }
        std::thread::sleep(Duration::from_millis(300));
    };
    let _ = std::fs::remove_file(&code_file);

    let mut sign_in = functions::auth::SignIn::new(phone.as_str().into(), sc.phone_code_hash);
    sign_in.phone_code = Some(code.as_str().into());
    let auth = match block_on(client.call(home, ConnKind::Main, &sign_in)) {
        Ok(b) => b,
        Err(CallError::Rpc(e)) if e.name == "SESSION_PASSWORD_NEEDED" => {
            let pwd_file = std::env::var("TG_PASSWORD_FILE").unwrap_or_else(|_| format!("{code_file}.password"));
            match check_password(&client, home, &pwd_file, t0) {
                Some(b) => b,
                None => return,
            }
        }
        Err(e) => {
            println!("auth.signIn failed: {e}");
            return;
        }
    };
    // auth.signIn and auth.checkPassword both return auth.Authorization.
    match decode::<functions::auth::CheckPassword>(&auth).expect("decode") {
        enums::auth::Authorization::Authorization(a) => {
            if let Ok(enums::User::User(u)) = a.user.get() {
                println!(
                    "SIGNED_IN id={} name={:?} premium={}",
                    u.id,
                    u.first_name.map(|n| n.as_str().unwrap_or("?").to_owned()),
                    u.premium
                );
            }
        }
        enums::auth::Authorization::SignUpRequired(_) => {
            println!("this number has no account (sign-up required)");
            return;
        }
    }

    // Read-only calls on the authorized session.
    let t1 = Instant::now();
    let me = [enums::InputUser::InputUserSelf(types::InputUserSelf {})];
    let body = block_on(client.call(home, ConnKind::Main, &functions::users::GetUsers::new(Vector::Slice(&me))))
        .expect("users.getUsers");
    println!("users.getUsers: {} bytes in {:?}", body.len(), t1.elapsed());

    let empty = enums::InputPeer::Empty(types::InputPeerEmpty {});
    let t2 = Instant::now();
    let req = functions::messages::GetDialogs::new(0, 0, Obj::new(&empty), 20, 0);
    match block_on(client.call(home, ConnKind::Main, &req)) {
        Ok(body) => {
            let n = match decode::<functions::messages::GetDialogs>(&body) {
                Ok(enums::messages::Dialogs::Dialogs(d)) => d.dialogs.len(),
                Ok(enums::messages::Dialogs::Slice(d)) => d.dialogs.len(),
                Ok(_) => 0,
                Err(e) => {
                    println!("decode error: {e}");
                    0
                }
            };
            println!("messages.getDialogs: {n} dialogs, {} bytes in {:?}", body.len(), t2.elapsed());
        }
        Err(e) => println!("messages.getDialogs failed: {e}"),
    }

    let t3 = Instant::now();
    let calls: Vec<_> =
        (0..50).map(|_| client.call(home, ConnKind::Main, &functions::help::GetNearestDc::new())).collect();
    for c in calls {
        block_on(c).expect("help.getNearestDc");
    }
    println!("50 pipelined help.getNearestDc in {:?}", t3.elapsed());

    if std::env::var("TG_KEEP").as_deref() != Ok("1") {
        let r = block_on(client.call(home, ConnKind::Main, &functions::auth::LogOut::new()));
        println!("auth.logOut: {}", if r.is_ok() { "ok" } else { "failed" });
    }
    client.shutdown();
}

/// account.getPassword -> wait for the password file -> SRP -> auth.checkPassword.
fn check_password(client: &Client, dc: i32, pwd_file: &str, t0: Instant) -> Option<Bytes> {
    let body = match block_on(client.call(dc, ConnKind::Main, &functions::account::GetPassword::new())) {
        Ok(b) => b,
        Err(e) => {
            println!("account.getPassword failed: {e}");
            return None;
        }
    };
    let enums::account::Password::Password(pwd) = decode::<functions::account::GetPassword>(&body).expect("decode");
    let hint = pwd.hint.map(|h| h.as_str().unwrap_or("?").to_owned()).unwrap_or_default();
    println!("PASSWORD_NEEDED hint={hint:?}; waiting for {pwd_file}");
    let password = loop {
        if let Ok(s) = std::fs::read_to_string(pwd_file) {
            let p = s.trim_end_matches(['\r', '\n']).to_owned();
            if !p.is_empty() {
                let _ = std::fs::remove_file(pwd_file);
                break p;
            }
        }
        if t0.elapsed() > Duration::from_secs(1800) {
            println!("no password within 30 minutes");
            return None;
        }
        std::thread::sleep(Duration::from_millis(300));
    };
    let t = Instant::now();
    let (srp_id, ans) = match password::srp_answer(&pwd, password.as_bytes()) {
        Ok(v) => v,
        Err(e) => {
            println!("SRP: {e}");
            return None;
        }
    };
    drop(password);
    println!("SRP computed in {:?}", t.elapsed());
    let input = enums::InputCheckPasswordSRP::InputCheckPasswordSRP(types::InputCheckPasswordSRP {
        srp_id,
        A: ans.a.as_slice().into(),
        M1: ans.m1.as_slice().into(),
    });
    match block_on(client.call(dc, ConnKind::Main, &functions::auth::CheckPassword::new(Obj::new(&input)))) {
        Ok(b) => Some(b),
        Err(e) => {
            println!("auth.checkPassword failed: {e}");
            None
        }
    }
}
