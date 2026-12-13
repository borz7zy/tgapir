//! 2FA password check: SRP for
//! `passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow`.
//!
//! Given the parameters of `account.getPassword` and the password, computes `A` and
//! `M1` for `inputCheckPasswordSRP`. The password never leaves the device.

use num_bigint::BigUint;
use num_traits::Zero;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroize;

use crate::dh::{DhError, check_g_a, check_prime};

/// `A` (256 bytes) and `M1` (32 bytes).
pub struct SrpAnswer {
    pub a: [u8; 256],
    pub m1: [u8; 32],
}

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
}

/// `SH(data, salt) = H(salt | data | salt)`
fn sh(data: &[u8], salt: &[u8]) -> [u8; 32] {
    h(&[salt, data, salt])
}

fn pad256(n: &BigUint) -> [u8; 256] {
    let b = n.to_bytes_be();
    let mut out = [0u8; 256];
    out[256 - b.len()..].copy_from_slice(&b);
    out
}

/// `PH2(password, salt1, salt2)`: the slow part (100 000 PBKDF2 rounds).
pub fn password_hash(password: &[u8], salt1: &[u8], salt2: &[u8]) -> [u8; 32] {
    let mut ph1 = sh(&sh(password, salt1), salt2);
    let mut kdf = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<Sha512>(&ph1, salt1, 100_000, &mut kdf);
    let ph2 = sh(&kdf, salt2);
    ph1.zeroize();
    kdf.zeroize();
    ph2
}

/// Compute the SRP answer. `srp_b` is `account.password.srp_B`.
pub fn check_password(
    password: &[u8],
    salt1: &[u8],
    salt2: &[u8],
    g: i32,
    p_bytes: &[u8],
    srp_b: &[u8],
) -> Result<SrpAnswer, DhError> {
    let p = BigUint::from_bytes_be(p_bytes);
    check_prime(&p, g)?;
    let g_b = BigUint::from_bytes_be(srp_b);
    check_g_a(&g_b, &p)?;
    let gn = BigUint::from(g as u32);
    let g_pad = pad256(&gn);
    let p_pad = pad256(&p);
    let b_pad = pad256(&g_b);

    let mut ph2 = password_hash(password, salt1, salt2);
    let x = BigUint::from_bytes_be(&ph2);
    ph2.zeroize();

    let k = BigUint::from_bytes_be(&h(&[&p_pad, &g_pad]));
    let v = gn.modpow(&x, &p);
    let kv = (k * &v) % &p;

    for _ in 0..8 {
        let mut a_raw = [0u8; 256];
        crate::rand::fill(&mut a_raw);
        let a = BigUint::from_bytes_be(&a_raw);
        a_raw.zeroize();
        let g_a = gn.modpow(&a, &p);
        if check_g_a(&g_a, &p).is_err() {
            continue;
        }
        let a_pad = pad256(&g_a);
        let u = BigUint::from_bytes_be(&h(&[&a_pad, &b_pad]));
        if u.is_zero() {
            continue;
        }
        // t = (g_b - k*v) mod p, kept non-negative
        let t = ((&g_b + &p) - &kv) % &p;
        let s_a = t.modpow(&(&a + &u * &x), &p);
        let k_a = h(&[&pad256(&s_a)]);

        let hp = h(&[&p_pad]);
        let hg = h(&[&g_pad]);
        let mut x_pg = [0u8; 32];
        for i in 0..32 {
            x_pg[i] = hp[i] ^ hg[i];
        }
        let m1 = h(&[&x_pg, &h(&[salt1]), &h(&[salt2]), &a_pad, &b_pad, &k_a]);
        return Ok(SrpAnswer { a: a_pad, m1 });
    }
    Err(DhError::BadGa)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Server side of SRP: verifies M1 for a known password.
    #[test]
    fn server_accepts_answer() {
        let p = BigUint::parse_bytes(
            b"c71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f48198a0aa7c14058229493d22530f4dbfa336f6e0ac925139543aed44cce7c3720fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f642477fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4a4a695811051907e162753b56b0f6b410dba74d8a84b2a14b3144e0ef1284754fd17ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4e418fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f0d8115f635b105ee2e4e15d04b2454bf6f4fadf034b10403119cd8e3b92fcc5b",
            16,
        )
        .unwrap();
        let g = 3i32;
        let gn = BigUint::from(3u32);
        let (salt1, salt2) = (b"salt-one-xxxxxxx".as_slice(), b"salt-two".as_slice());
        let password = b"hunter2";

        // server: verifier v = g^x, B = k*v + g^b
        let x = BigUint::from_bytes_be(&password_hash(password, salt1, salt2));
        let v = gn.modpow(&x, &p);
        let k = BigUint::from_bytes_be(&h(&[&pad256(&p), &pad256(&gn)]));
        let b = BigUint::from_bytes_be(&[0x77u8; 256]) % &p;
        let g_b = (&k * &v + gn.modpow(&b, &p)) % &p;

        let ans = check_password(password, salt1, salt2, g, &p.to_bytes_be(), &pad256(&g_b)).unwrap();

        // server: S = (A * v^u)^b
        let g_a = BigUint::from_bytes_be(&ans.a);
        let u = BigUint::from_bytes_be(&h(&[&ans.a, &pad256(&g_b)]));
        let s = (&g_a * v.modpow(&u, &p) % &p).modpow(&b, &p);
        let k_a = h(&[&pad256(&s)]);
        let hp = h(&[&pad256(&p)]);
        let hg = h(&[&pad256(&gn)]);
        let x_pg: Vec<u8> = hp.iter().zip(hg).map(|(a, b)| a ^ b).collect();
        let m1 = h(&[&x_pg, &h(&[salt1]), &h(&[salt2]), &ans.a, &pad256(&g_b), &k_a]);
        assert_eq!(m1, ans.m1);

        // a wrong password gives a different M1
        let bad = check_password(b"hunter3", salt1, salt2, g, &p.to_bytes_be(), &pad256(&g_b)).unwrap();
        let g_a = BigUint::from_bytes_be(&bad.a);
        let u = BigUint::from_bytes_be(&h(&[&bad.a, &pad256(&g_b)]));
        let s = (&g_a * v.modpow(&u, &p) % &p).modpow(&b, &p);
        let k_a = h(&[&pad256(&s)]);
        let m1 = h(&[&x_pg, &h(&[salt1]), &h(&[salt2]), &bad.a, &pad256(&g_b), &k_a]);
        assert_ne!(m1, bad.m1);
    }
}
