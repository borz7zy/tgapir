//! On-device check of the AES backends: correctness against the `aes` crate's
//! constant-time software AES, then throughput of CTR, IGE and the MTProto 2.0 packet path.
//!
//! armv7 with NEON bitslicing (nightly):
//!   cargo +nightly ndk -t armeabi-v7a build --release -p mt-crypto --features neon-armv7 --example device_check
//! then push target/armv7-linux-androideabi/release/examples/device_check and run it with adb shell.

use std::time::Instant;

use aes::cipher::{BlockEncrypt, KeyInit};
use mt_crypto::aes::{AesCtr, ige_encrypt};
use mt_crypto::mtproto::{self, AuthKey, HEADER_LEN, Side};

fn main() {
    println!(
        "arch={} ctr backend={}",
        std::env::consts::ARCH,
        if cfg!(all(target_arch = "arm", feature = "neon-armv7")) { "bitsliced NEON (8 blocks)" } else { "default" }
    );

    // CTR keystream vs reference: counter blocks encrypted one by one.
    for seed in 0..64u32 {
        let key: [u8; 32] = core::array::from_fn(|i| (i as u32 * 29 + seed * 5) as u8);
        let iv: [u8; 16] = core::array::from_fn(|i| (i as u32 * 3 + seed) as u8);
        let len = 1 + (seed as usize * 97) % 3000;
        let mut got = vec![0u8; len];
        let mut ctr = AesCtr::new(&key, &iv);
        // uneven pieces exercise the partial-batch paths
        let mut off = 0;
        let mut step = 1;
        while off < len {
            let n = step.min(len - off);
            ctr.apply(&mut got[off..off + n]);
            off += n;
            step = step * 3 + 1;
        }
        let c = aes::Aes256::new(&key.into());
        let mut counter = u128::from_be_bytes(iv);
        let mut want = Vec::with_capacity(len + 16);
        while want.len() < len {
            let mut b = counter.to_be_bytes().into();
            c.encrypt_block(&mut b);
            want.extend_from_slice(&b);
            counter = counter.wrapping_add(1);
        }
        assert_eq!(got, want[..len], "CTR mismatch, seed {seed}");
    }
    println!("CTR keystream: OK (64 keys, uneven chunks)");

    let mb = |bytes: usize, secs: f64| bytes as f64 / secs / (1024.0 * 1024.0);
    let mut buf = vec![0u8; 128 * 1024];
    let rounds = 80;

    let mut ctr = AesCtr::new(&[7; 32], &[9; 16]);
    ctr.apply(&mut buf);
    let t = Instant::now();
    for _ in 0..rounds {
        ctr.apply(&mut buf);
    }
    println!("AES-256-CTR   128 KiB: {:7.1} MiB/s", mb(buf.len() * rounds, t.elapsed().as_secs_f64()));

    let t = Instant::now();
    for _ in 0..rounds {
        ige_encrypt(&mut buf, &[1; 32], &[2; 32]);
    }
    println!("AES-256-IGE   128 KiB: {:7.1} MiB/s", mb(buf.len() * rounds, t.elapsed().as_secs_f64()));

    let t = Instant::now();
    for _ in 0..rounds {
        mt_crypto::aes::ige_decrypt(&mut buf, &[1; 32], &[2; 32]);
    }
    println!("AES-256-IGE decrypt 128 KiB: {:7.1} MiB/s", mb(buf.len() * rounds, t.elapsed().as_secs_f64()));

    let t = Instant::now();
    let mut acc = 0u8;
    for _ in 0..rounds {
        acc ^= <mt_crypto::Sha256 as mt_crypto::Digest>::digest(&buf)[0];
    }
    println!("SHA-256       128 KiB: {:7.1} MiB/s ({acc})", mb(buf.len() * rounds, t.elapsed().as_secs_f64()));

    let key = AuthKey::from_bytes([5; 256]);
    let mut pkt = vec![0u8; HEADER_LEN + 128 * 1024];
    let t = Instant::now();
    for _ in 0..rounds {
        mtproto::encrypt(&key, Side::Client, &mut pkt);
    }
    println!("MTProto 2.0 encrypt 128 KiB: {:7.1} MiB/s", mb(128 * 1024 * rounds, t.elapsed().as_secs_f64()));

    // A typical small packet: 1 KiB through MTProto encrypt + CTR (obfuscation).
    let mut small = vec![0u8; HEADER_LEN + 1024];
    let n = 20_000;
    let t = Instant::now();
    for _ in 0..n {
        mtproto::encrypt(&key, Side::Client, &mut small);
        ctr.apply(&mut small);
    }
    println!("1 KiB packet (encrypt + obfuscate): {:6.2} µs", t.elapsed().as_secs_f64() * 1e6 / n as f64);
}
