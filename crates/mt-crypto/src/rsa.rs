//! Telegram's RSA keys and `RSA_PAD`, the encryption of `p_q_inner_data` in `req_DH_params`.

use num_bigint::BigUint;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::aes::ige_encrypt;

pub struct RsaKey {
    pub n: &'static [u8; 256],
    pub e: u32,
    pub fingerprint: i64,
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
pub static PROD_KEY: RsaKey = RsaKey { n: &PROD_N, e: 65537, fingerprint: 0xd09d1d85de64fd85u64 as i64 };
/// Test server key.
pub static TEST_KEY: RsaKey = RsaKey { n: &TEST_N, e: 65537, fingerprint: 0xb25898df208d2603u64 as i64 };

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
    let n = BigUint::from_bytes_be(key.n);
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

pub fn key_for_fingerprints(fps: impl IntoIterator<Item = i64>, test: bool) -> Option<&'static RsaKey> {
    let k = if test { &TEST_KEY } else { &PROD_KEY };
    fps.into_iter().any(|f| f == k.fingerprint).then_some(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints() {
        let e = [1u8, 0, 1];
        assert_eq!(fingerprint(PROD_KEY.n, &e), PROD_KEY.fingerprint);
        assert_eq!(fingerprint(TEST_KEY.n, &e), TEST_KEY.fingerprint);
    }

    #[test]
    fn rsa_pad_shape() {
        let out = rsa_pad(&[1u8; 100], &PROD_KEY).unwrap();
        assert!(BigUint::from_bytes_be(&out) < BigUint::from_bytes_be(PROD_KEY.n));
        assert!(rsa_pad(&[0u8; 145], &PROD_KEY).is_none());
    }
}
