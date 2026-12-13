//! Primitives for the MTProxy fake-TLS (`ee` secrets) ClientHello.

use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use num_traits::One;
use sha2::Sha256;

/// HMAC-SHA256(key, parts...)
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// A random point on Curve25519, as the x-coordinate a TLS client sends in its
/// `key_share` (little-endian, 32 bytes). Same construction as the official clients:
/// a random x with x³ + 486662x² + x a square, doubled three times (cofactor cleared).
pub fn random_x25519_key() -> [u8; 32] {
    let p = (BigUint::one() << 255u32) - BigUint::from(19u32);
    // (p - 1) / 2: Euler's criterion
    let half = (&p - BigUint::one()) >> 1u32;
    let y2 = |x: &BigUint| -> BigUint {
        let a = BigUint::from(486662u32);
        let mut y = (x + &a) % &p;
        y = (y * x) % &p;
        y = (y + BigUint::one()) % &p;
        (y * x) % &p
    };
    let mut x;
    loop {
        let mut k = [0u8; 32];
        crate::rand::fill(&mut k);
        k[31] &= 127;
        x = BigUint::from_bytes_be(&k);
        x = (&x * &x) % &p;
        if y2(&x).modpow(&half, &p).is_one() {
            break;
        }
    }
    for _ in 0..3 {
        // x2 = (x² - 1)² / (4 y²)
        let den = (y2(&x) * BigUint::from(4u32)) % &p;
        let num = ((&x * &x) % &p + &p - BigUint::one()) % &p;
        let num = (&num * &num) % &p;
        let inv = den.modpow(&(&p - BigUint::from(2u32)), &p);
        x = (num * inv) % &p;
    }
    let mut out = [0u8; 32];
    let le = x.to_bytes_le();
    out[..le.len()].copy_from_slice(&le);
    out
}

/// A random-looking ML-KEM-768 encapsulation key (1184 bytes): 768 coefficients
/// below q = 3329 packed in 12 bits, then a 32-byte seed.
pub fn random_ml_kem_768_key(out: &mut [u8; 1184]) {
    const Q: u32 = 3329;
    let mut raw = [0u8; 768 * 4];
    crate::rand::fill(&mut raw);
    let v = |i: usize| u32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap()) % Q;
    for i in 0..384 {
        let (a, b) = (v(2 * i), v(2 * i + 1));
        out[i * 3] = a as u8;
        out[i * 3 + 1] = ((a >> 8) | ((b & 0x0f) << 4)) as u8;
        out[i * 3 + 2] = (b >> 4) as u8;
    }
    crate::rand::fill(&mut out[1152..]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_on_curve() {
        let p = (BigUint::one() << 255u32) - BigUint::from(19u32);
        let half = (&p - BigUint::one()) >> 1u32;
        for _ in 0..4 {
            let k = random_x25519_key();
            assert!(k[31] & 0x80 == 0);
            let x = BigUint::from_bytes_le(&k);
            let y2 = ((&x * &x * &x) + BigUint::from(486662u32) * &x * &x + &x) % &p;
            assert!(y2.modpow(&half, &p).is_one());
        }
    }

    #[test]
    fn hmac_rfc4231_case2() {
        let mac = hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(mac[..4], [0x5b, 0xdc, 0xc1, 0x46]);
    }
}
