//! Telegram's RSA keys and `RSA_PAD`, the encryption of `p_q_inner_data` in `req_DH_params`.
//!
//! Two keys are built in (production and test servers). Other servers, such as CDN
//! datacenters, publish their own: parse them with [`RsaKey::from_pem`] (the
//! `public_key` strings of `help.getCdnConfig`).

use std::borrow::Cow;

use num_bigint::BigUint;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::aes::ige_encrypt;

/// A server's public key. `n` is the 2048-bit modulus, big-endian, without leading zeros.
#[derive(Clone, PartialEq, Eq)]
pub struct RsaKey {
    pub n: Cow<'static, [u8]>,
    pub e: u32,
    pub fingerprint: i64,
}

impl core::fmt::Debug for RsaKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "RsaKey({:016x})", self.fingerprint as u64)
    }
}

impl RsaKey {
    /// A key from its modulus (big-endian) and exponent. `None` unless the modulus is
    /// 2048 bits: `RSA_PAD` works only with such keys.
    pub fn new(n: &[u8], e: u32) -> Option<RsaKey> {
        let first = n.iter().position(|&b| b != 0)?;
        let n = &n[first..];
        if n.len() != 256 || n[0] < 0x80 || e == 0 {
            return None;
        }
        let eb = e.to_be_bytes();
        let eb = &eb[eb.iter().position(|&b| b != 0).unwrap_or(3)..];
        Some(RsaKey { fingerprint: fingerprint(n, eb), n: Cow::Owned(n.to_vec()), e })
    }

    /// Parse a PEM public key: PKCS#1 (`BEGIN RSA PUBLIC KEY`, as `help.getCdnConfig`
    /// sends) or SubjectPublicKeyInfo (`BEGIN PUBLIC KEY`).
    pub fn from_pem(pem: &str) -> Option<RsaKey> {
        let body: String = pem.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("-----")).collect();
        let der = base64_decode(&body)?;
        let mut outer = Der(&der).seq()?;
        let (n, e) = match outer.0.first() {
            // SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING { RSAPublicKey } }
            Some(0x30) => {
                outer.seq()?;
                let bits = outer.take(0x03)?;
                let (&unused, pkcs1) = bits.split_first()?;
                if unused != 0 {
                    return None;
                }
                let mut k = Der(pkcs1).seq()?;
                (k.take(0x02)?, k.take(0x02)?)
            }
            _ => (outer.take(0x02)?, outer.take(0x02)?),
        };
        let e =
            e.iter().skip_while(|&&b| b == 0).try_fold(0u32, |acc, &b| acc.checked_mul(256).map(|v| v | b as u32))?;
        RsaKey::new(n, e)
    }
}

/// Just enough DER for RSA public keys.
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    /// Next element with `tag`; returns its contents.
    fn take(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (&t, rest) = self.0.split_first()?;
        let (&l, mut rest) = rest.split_first()?;
        if t != tag {
            return None;
        }
        let len = if l < 0x80 {
            l as usize
        } else {
            let k = (l & 0x7f) as usize;
            if k == 0 || k > 4 || rest.len() < k {
                return None;
            }
            let v = rest[..k].iter().fold(0usize, |a, &b| a << 8 | b as usize);
            rest = &rest[k..];
            v
        };
        if rest.len() < len {
            return None;
        }
        let (v, rest) = rest.split_at(len);
        self.0 = rest;
        Some(v)
    }

    fn seq(&mut self) -> Option<Der<'a>> {
        self.take(0x30).map(Der)
    }
}

/// Base64 in either alphabet (standard or URL-safe), padding optional.
pub(crate) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (bits < 6).then_some(out)
}

const fn hex256(s: &str) -> [u8; 256] {
    let b = s.as_bytes();
    let mut out = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        out[i] = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("bad hex"),
    }
}

static PROD_N: [u8; 256] = hex256(
    "e8bb3305c0b52c6cf2afdf7637313489e63e05268e5badb601af417786472e5f93b85438968e20e6729a301c0afc121bf7151f834436f7fda680847a66bf64accec78ee21c0b316f0edafe2f41908da7bd1f4a5107638eeb67040ace472a14f90d9f7c2b7def99688ba3073adb5750bb02964902a359fe745d8170e36876d4fd8a5d41b2a76cbff9a13267eb9580b2d06d10357448d20d9da2191cb5d8c93982961cdfdeda629e37f1fb09a0722027696032fe61ed663db7a37f6f263d370f69db53a0dc0a1748bdaaff6209d5645485e6e001d1953255757e4b8e42813347b11da6ab500fd0ace7e6dfa3736199ccaf9397ed0745a427dcfa6cd67bcb1acff3",
);
static TEST_N: [u8; 256] = hex256(
    "c8c11d635691fac091dd9489aedced2932aa8a0bcefef05fa800892d9b52ed03200865c9e97211cb2ee6c7ae96d3fb0e15aeffd66019b44a08a240cfdd2868a85e1f54d6fa5deaa041f6941ddf302690d61dc476385c2fa655142353cb4e4b59f6e5b6584db76fe8b1370263246c010c93d011014113ebdf987d093f9d37c2be48352d69a1683f8f6e6c2167983c761e3ab169fde5daaa12123fa1beab621e4da5935e9c198f82f35eae583a99386d8110ea6bd1abb0f568759f62694419ea5f69847c43462abef858b4cb5edc84e7b9226cd7bd7e183aa974a712c079dde85b9dc063b8a5c08e8f859c0ee5dcd824c7807f20153361a7f63cfd2a433a1be7f5",
);

/// Production server key.
pub static PROD_KEY: RsaKey = RsaKey { n: Cow::Borrowed(&PROD_N), e: 65537, fingerprint: 0xd09d1d85de64fd85u64 as i64 };
/// Test server key.
pub static TEST_KEY: RsaKey = RsaKey { n: Cow::Borrowed(&TEST_N), e: 65537, fingerprint: 0xb25898df208d2603u64 as i64 };

/// Fingerprint of a key: the low 64 bits of SHA1 of its TL `rsa_public_key n:string e:string`.
pub fn fingerprint(n: &[u8], e: &[u8]) -> i64 {
    let mut tl = Vec::with_capacity(n.len() + e.len() + 8);
    tl_types::rt::write_bytes(&mut tl, n);
    tl_types::rt::write_bytes(&mut tl, e);
    i64::from_le_bytes(Sha1::digest(&tl)[12..20].try_into().unwrap())
}

/// `RSA_PAD(data, key)`: `data` is the serialized `p_q_inner_data_*` (at most 144 bytes).
/// Returns the 256-byte `encrypted_data`.
pub fn rsa_pad(data: &[u8], key: &RsaKey) -> Option<[u8; 256]> {
    if data.len() > 144 {
        return None;
    }
    let n = BigUint::from_bytes_be(&key.n);
    let e = BigUint::from(key.e);
    let mut padded = [0u8; 192];
    padded[..data.len()].copy_from_slice(data);
    loop {
        crate::rand::fill(&mut padded[data.len()..]);
        let temp_key: [u8; 32] = crate::rand::array();
        // data_with_hash = reverse(data_with_padding) || SHA256(temp_key || data_with_padding)
        let mut with_hash = [0u8; 224];
        for (d, s) in with_hash[..192].iter_mut().zip(padded.iter().rev()) {
            *d = *s;
        }
        let h = Sha256::new().chain_update(temp_key).chain_update(padded).finalize();
        with_hash[192..].copy_from_slice(&h);
        ige_encrypt(&mut with_hash, &temp_key, &[0u8; 32]);
        let h = Sha256::digest(with_hash);
        let mut key_aes = [0u8; 256];
        for i in 0..32 {
            key_aes[i] = temp_key[i] ^ h[i];
        }
        key_aes[32..].copy_from_slice(&with_hash);
        let m = BigUint::from_bytes_be(&key_aes);
        if m >= n {
            continue;
        }
        let c = m.modpow(&e, &n).to_bytes_be();
        let mut out = [0u8; 256];
        out[256 - c.len()..].copy_from_slice(&c);
        return Some(out);
    }
}

/// The key to use for a server that offers `fps`: the built-in key of the environment,
/// else one of `extra` (for example CDN keys).
pub fn key_for_fingerprints(fps: impl IntoIterator<Item = i64>, test: bool, extra: &[RsaKey]) -> Option<&RsaKey> {
    let builtin: &'static RsaKey = if test { &TEST_KEY } else { &PROD_KEY };
    let fps: Vec<i64> = fps.into_iter().collect();
    core::iter::once(builtin).chain(extra).find(|k| fps.contains(&k.fingerprint))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints() {
        let e = [1u8, 0, 1];
        assert_eq!(fingerprint(&PROD_KEY.n, &e), PROD_KEY.fingerprint);
        assert_eq!(fingerprint(&TEST_KEY.n, &e), TEST_KEY.fingerprint);
        assert_eq!(RsaKey::new(&PROD_KEY.n, 65537).unwrap(), PROD_KEY);
    }

    fn b64(data: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in data.chunks(3) {
            let v = c.iter().enumerate().fold(0u32, |a, (i, &b)| a | (b as u32) << (16 - 8 * i));
            for i in 0..=c.len() {
                s.push(A[(v >> (18 - 6 * i) & 63) as usize] as char);
            }
            s.push_str(&"=="[..3 - c.len()]);
        }
        s
    }

    fn pem(label: &str, der: &[u8]) -> String {
        let b = b64(der);
        let lines: Vec<&str> = b.as_bytes().chunks(64).map(|c| core::str::from_utf8(c).unwrap()).collect();
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
    }

    fn pkcs1(n: &[u8]) -> Vec<u8> {
        // SEQUENCE { INTEGER n (with a leading zero: the high bit is set), INTEGER 65537 }
        let mut d = vec![0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00];
        d.extend_from_slice(n);
        d.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
        d
    }

    #[test]
    fn pem_pkcs1_and_spki() {
        let p1 = pkcs1(&PROD_KEY.n);
        assert_eq!(RsaKey::from_pem(&pem("RSA PUBLIC KEY", &p1)).unwrap(), PROD_KEY);
        // SubjectPublicKeyInfo wrapping the same key
        let alg = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
        let mut bits = vec![0x03, 0x82, 0x01, 0x0f, 0x00];
        bits.extend_from_slice(&p1);
        let mut spki = vec![0x30, 0x82, 0x01, 0x22];
        spki.extend_from_slice(&alg);
        spki.extend_from_slice(&bits);
        assert_eq!(RsaKey::from_pem(&pem("PUBLIC KEY", &spki)).unwrap(), PROD_KEY);
        assert!(RsaKey::from_pem("-----BEGIN RSA PUBLIC KEY-----\nAAAA\n-----END RSA PUBLIC KEY-----").is_none());
        assert!(RsaKey::from_pem(&pem("RSA PUBLIC KEY", &p1[..200])).is_none());
    }

    #[test]
    fn extra_keys_are_found() {
        let cdn = RsaKey::new(&TEST_KEY.n, 3).unwrap();
        let extra = [cdn.clone()];
        assert_eq!(key_for_fingerprints([1, cdn.fingerprint], false, &extra), Some(&cdn));
        assert_eq!(key_for_fingerprints([PROD_KEY.fingerprint], false, &extra), Some(&PROD_KEY));
        assert_eq!(key_for_fingerprints([TEST_KEY.fingerprint], false, &extra), None);
    }

    #[test]
    fn base64_alphabets() {
        assert_eq!(base64_decode("+/-_").unwrap(), base64_decode("+/+/").unwrap());
        assert_eq!(base64_decode("aGk=").unwrap(), b"hi");
        assert_eq!(base64_decode("aGk").unwrap(), b"hi");
        assert!(base64_decode("a").is_none());
        assert!(base64_decode("a*").is_none());
    }

    #[test]
    fn rsa_pad_shape() {
        let out = rsa_pad(&[1u8; 100], &PROD_KEY).unwrap();
        assert!(BigUint::from_bytes_be(&out) < BigUint::from_bytes_be(&PROD_KEY.n));
        assert!(rsa_pad(&[0u8; 145], &PROD_KEY).is_none());
    }
}
