//! Diffie-Hellman checks and the client half of the key exchange.

use num_bigint::BigUint;
use num_traits::{One, Zero};

/// The prime every Telegram server currently uses.
const KNOWN_PRIME: &str = "c71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f48198a0aa7c14058229493d22530f4dbfa336f6e0ac925139543aed44cce7c3720fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f642477fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4a4a695811051907e162753b56b0f6b410dba74d8a84b2a14b3144e0ef1284754fd17ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4e418fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f0d8115f635b105ee2e4e15d04b2454bf6f4fadf034b10403119cd8e3b92fcc5b";

fn known_prime() -> BigUint {
    BigUint::parse_bytes(KNOWN_PRIME.as_bytes(), 16).unwrap()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DhError {
    BadPrime,
    BadG,
    BadGa,
}

impl core::fmt::Display for DhError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            DhError::BadPrime => "dh_prime is not a safe 2048-bit prime",
            DhError::BadG => "g does not generate the right subgroup",
            DhError::BadGa => "g_a / g_b out of the safe range",
        })
    }
}

impl std::error::Error for DhError {}

fn miller_rabin(n: &BigUint, rounds: usize) -> bool {
    let one = BigUint::one();
    let two = &one + &one;
    if *n < two {
        return false;
    }
    if (n % &two).is_zero() {
        return *n == two;
    }
    let n1 = n - &one;
    let s = n1.trailing_zeros().unwrap_or(0);
    let d = &n1 >> s;
    'outer: for _ in 0..rounds {
        let mut buf = [0u8; 256];
        crate::rand::fill(&mut buf);
        let a = BigUint::from_bytes_be(&buf) % (n - 3u32) + &two;
        let mut x = a.modpow(&d, n);
        if x == one || x == n1 {
            continue;
        }
        for _ in 1..s {
            x = x.modpow(&two, n);
            if x == n1 {
                continue 'outer;
            }
        }
        return false;
    }
    true
}

/// `dh_prime` must be a 2048-bit safe prime for which `g` generates a cyclic subgroup of
/// prime order `(p-1)/2` (checks from the MTProto spec, as tgnet's `isGoodPrime`).
pub fn check_prime(p: &BigUint, g: i32) -> Result<(), DhError> {
    if !(2..=7).contains(&g) {
        return Err(DhError::BadG);
    }
    if p.bits() != 2048 {
        return Err(DhError::BadPrime);
    }
    let x = (p % (4 * g as u32)).to_u32_digits().first().copied().unwrap_or(0);
    let ok = match g {
        2 => x == 7,
        3 => x % 3 == 2,
        4 => true,
        5 => x % 5 == 1 || x % 5 == 4,
        6 => x == 19 || x == 23,
        7 => x % 7 == 3 || x % 7 == 5 || x % 7 == 6,
        _ => false,
    };
    if !ok {
        return Err(DhError::BadG);
    }
    if *p == known_prime() {
        return Ok(());
    }
    let half = (p - 1u32) >> 1;
    if miller_rabin(p, 32) && miller_rabin(&half, 32) { Ok(()) } else { Err(DhError::BadPrime) }
}

/// `1 < g_a < p - 1` and both `g_a` and `p - g_a` are at least `2^(2048-64)`.
pub fn check_g_a(g_a: &BigUint, p: &BigUint) -> Result<(), DhError> {
    if g_a >= p || g_a.bits() < 2048 - 64 || (p - g_a).bits() < 2048 - 64 {
        return Err(DhError::BadGa);
    }
    Ok(())
}

/// Result of the client's DH step.
pub struct DhClient {
    /// `g^b mod p`, big-endian, to send in `client_DH_inner_data`.
    pub g_b: Vec<u8>,
    /// `g_a^b mod p`, zero-padded to 256 bytes: the new auth key.
    pub auth_key: [u8; 256],
}

/// Validate the server's parameters, pick `b`, and compute `g_b` and the shared key.
pub fn client_exchange(prime: &[u8], g: i32, g_a: &[u8]) -> Result<DhClient, DhError> {
    let p = BigUint::from_bytes_be(prime);
    check_prime(&p, g)?;
    let ga = BigUint::from_bytes_be(g_a);
    check_g_a(&ga, &p)?;
    let gb_base = BigUint::from(g as u32);
    for _ in 0..8 {
        let mut b = [0u8; 256];
        crate::rand::fill(&mut b);
        let b = BigUint::from_bytes_be(&b);
        let g_b = gb_base.modpow(&b, &p);
        if check_g_a(&g_b, &p).is_err() {
            continue;
        }
        let key = ga.modpow(&b, &p).to_bytes_be();
        let mut auth_key = [0u8; 256];
        auth_key[256 - key.len()..].copy_from_slice(&key);
        return Ok(DhClient { g_b: g_b.to_bytes_be(), auth_key });
    }
    Err(DhError::BadGa)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_prime_accepted() {
        let p = known_prime();
        assert!(check_prime(&p, 3).is_ok());
        assert_eq!(check_prime(&p, 8), Err(DhError::BadG));
        // Same check through Miller-Rabin (forces the slow path).
        assert!(miller_rabin(&p, 4));
        assert!(!miller_rabin(&(&p + 2u32), 4));
    }

    #[test]
    fn exchange_agrees() {
        let p = known_prime();
        let a = BigUint::from_bytes_be(&[0x5au8; 256]);
        let g_a = BigUint::from(3u32).modpow(&a, &p);
        let c = client_exchange(&p.to_bytes_be(), 3, &g_a.to_bytes_be()).unwrap();
        let server_key = BigUint::from_bytes_be(&c.g_b).modpow(&a, &p).to_bytes_be();
        assert_eq!(&c.auth_key[256 - server_key.len()..], &server_key[..]);
    }
}
