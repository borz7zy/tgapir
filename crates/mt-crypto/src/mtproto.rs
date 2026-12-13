//! MTProto 2.0 message encryption (and 1.0, needed only to bind temporary keys).

use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::aes::{Aes256Dec, Aes256Enc, ige_decrypt_with, ige_encrypt_with};

/// Offset of the encrypted payload in a packet: `auth_key_id (8) || msg_key (16)`.
pub const HEADER_LEN: usize = 24;

/// A 2048-bit authorization key with its derived identifiers.
#[derive(Clone)]
pub struct AuthKey {
    key: [u8; 256],
    id: [u8; 8],
    aux_hash: [u8; 8],
}

impl AuthKey {
    pub fn from_bytes(key: [u8; 256]) -> Self {
        let h = Sha1::digest(key);
        AuthKey { key, id: h[12..20].try_into().unwrap(), aux_hash: h[..8].try_into().unwrap() }
    }
    #[inline]
    pub fn bytes(&self) -> &[u8; 256] {
        &self.key
    }
    /// `auth_key_id` as it appears on the wire (little-endian `long`).
    #[inline]
    pub fn id(&self) -> [u8; 8] {
        self.id
    }
    #[inline]
    pub fn id_u64(&self) -> u64 {
        u64::from_le_bytes(self.id)
    }
    #[inline]
    pub fn aux_hash(&self) -> [u8; 8] {
        self.aux_hash
    }
}

impl Drop for AuthKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl core::fmt::Debug for AuthKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AuthKey({:016x})", self.id_u64())
    }
}

/// Direction of a message; selects `x` in the key derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// client -> server (`x = 0`)
    Client,
    /// server -> client (`x = 8`)
    Server,
}

impl Side {
    #[inline]
    fn x(self) -> usize {
        match self {
            Side::Client => 0,
            Side::Server => 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptError {
    TooShort,
    BadAlignment,
    WrongKeyId,
    MsgKeyMismatch,
}

impl core::fmt::Display for DecryptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            DecryptError::TooShort => "encrypted message too short",
            DecryptError::BadAlignment => "encrypted payload not a multiple of 16 bytes",
            DecryptError::WrongKeyId => "auth_key_id does not match",
            DecryptError::MsgKeyMismatch => "msg_key check failed",
        })
    }
}

impl std::error::Error for DecryptError {}

#[inline]
fn msg_key(key: &AuthKey, x: usize, plaintext: &[u8]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(&key.key[88 + x..120 + x]);
    h.update(plaintext);
    h.finalize()[8..24].try_into().unwrap()
}

/// MTProto 2.0 KDF: (aes_key, aes_iv) for a message key.
#[inline]
pub fn kdf2(key: &AuthKey, msg_key: &[u8; 16], side: Side) -> ([u8; 32], [u8; 32]) {
    let x = side.x();
    let a = Sha256::new().chain_update(msg_key).chain_update(&key.key[x..x + 36]).finalize();
    let b = Sha256::new().chain_update(&key.key[40 + x..76 + x]).chain_update(msg_key).finalize();
    let mut aes_key = [0u8; 32];
    aes_key[..8].copy_from_slice(&a[..8]);
    aes_key[8..24].copy_from_slice(&b[8..24]);
    aes_key[24..].copy_from_slice(&a[24..32]);
    let mut aes_iv = [0u8; 32];
    aes_iv[..8].copy_from_slice(&b[..8]);
    aes_iv[8..24].copy_from_slice(&a[8..24]);
    aes_iv[24..].copy_from_slice(&b[24..32]);
    (aes_key, aes_iv)
}

/// Encrypt a packet in place: `packet[24..]` holds the padded plaintext (a multiple of
/// 16 bytes, 12..1024 bytes of padding included); the header is filled in.
pub fn encrypt(key: &AuthKey, side: Side, packet: &mut [u8]) {
    let (hdr, data) = packet.split_at_mut(HEADER_LEN);
    debug_assert!(data.len() % 16 == 0 && !data.is_empty());
    let mk = msg_key(key, side.x(), data);
    let (mut k, mut iv) = kdf2(key, &mk, side);
    ige_encrypt_with(&Aes256Enc::new(&k), data, &iv);
    hdr[..8].copy_from_slice(&key.id);
    hdr[8..24].copy_from_slice(&mk);
    k.zeroize();
    iv.zeroize();
}

/// Decrypt a packet in place and check its `msg_key`. Returns the plaintext (with
/// padding; the caller checks the inner length). `side` is the sender's side.
pub fn decrypt<'p>(key: &AuthKey, side: Side, packet: &'p mut [u8]) -> Result<&'p mut [u8], DecryptError> {
    if packet.len() < HEADER_LEN + 32 {
        return Err(DecryptError::TooShort);
    }
    let (hdr, data) = packet.split_at_mut(HEADER_LEN);
    if data.len() % 16 != 0 {
        return Err(DecryptError::BadAlignment);
    }
    if hdr[..8] != key.id {
        return Err(DecryptError::WrongKeyId);
    }
    let mk: [u8; 16] = hdr[8..24].try_into().unwrap();
    let (mut k, mut iv) = kdf2(key, &mk, side);
    ige_decrypt_with(&Aes256Dec::new(&k), data, &iv);
    k.zeroize();
    iv.zeroize();
    let check = msg_key(key, side.x(), data);
    if !bool::from(check.ct_eq(&mk)) {
        return Err(DecryptError::MsgKeyMismatch);
    }
    Ok(data)
}

/// MTProto 1.0 KDF (SHA-1), used for `auth.bindTempAuthKey`'s `encrypted_message`.
pub fn kdf1(key: &AuthKey, msg_key: &[u8; 16], side: Side) -> ([u8; 32], [u8; 32]) {
    let x = side.x();
    let k = &key.key;
    let a = Sha1::new().chain_update(msg_key).chain_update(&k[x..x + 32]).finalize();
    let b =
        Sha1::new().chain_update(&k[32 + x..48 + x]).chain_update(msg_key).chain_update(&k[48 + x..64 + x]).finalize();
    let c = Sha1::new().chain_update(&k[64 + x..96 + x]).chain_update(msg_key).finalize();
    let d = Sha1::new().chain_update(msg_key).chain_update(&k[96 + x..128 + x]).finalize();
    let mut aes_key = [0u8; 32];
    aes_key[..8].copy_from_slice(&a[..8]);
    aes_key[8..20].copy_from_slice(&b[8..20]);
    aes_key[20..].copy_from_slice(&c[4..16]);
    let mut aes_iv = [0u8; 32];
    aes_iv[..12].copy_from_slice(&a[8..20]);
    aes_iv[12..20].copy_from_slice(&b[..8]);
    aes_iv[20..24].copy_from_slice(&c[16..20]);
    aes_iv[24..].copy_from_slice(&d[..8]);
    (aes_key, aes_iv)
}

/// MTProto 1.0 encryption in place: `packet[24..24 + plain_len]` is the plaintext and the
/// rest of `packet[24..]` (up to a multiple of 16) is random padding.
pub fn encrypt_v1(key: &AuthKey, packet: &mut [u8], plain_len: usize) {
    let (hdr, data) = packet.split_at_mut(HEADER_LEN);
    debug_assert!(data.len() % 16 == 0 && plain_len <= data.len());
    let mk: [u8; 16] = Sha1::digest(&data[..plain_len])[4..20].try_into().unwrap();
    let (k, iv) = kdf1(key, &mk, Side::Client);
    ige_encrypt_with(&Aes256Enc::new(&k), data, &iv);
    hdr[..8].copy_from_slice(&key.id);
    hdr[8..24].copy_from_slice(&mk);
}

/// Key and IV that decrypt `server_DH_params_ok.encrypted_answer` (and encrypt the
/// client's `set_client_DH_params` data) during the key exchange.
pub fn handshake_tmp_key(new_nonce: &[u8; 32], server_nonce: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let ns = Sha1::new().chain_update(new_nonce).chain_update(server_nonce).finalize();
    let sn = Sha1::new().chain_update(server_nonce).chain_update(new_nonce).finalize();
    let nn = Sha1::new().chain_update(new_nonce).chain_update(new_nonce).finalize();
    let mut key = [0u8; 32];
    key[..20].copy_from_slice(&ns);
    key[20..].copy_from_slice(&sn[..12]);
    let mut iv = [0u8; 32];
    iv[..8].copy_from_slice(&sn[12..20]);
    iv[8..28].copy_from_slice(&nn);
    iv[28..].copy_from_slice(&new_nonce[..4]);
    (key, iv)
}

/// `new_nonce_hash{1,2,3}` of `dh_gen_ok` / `dh_gen_retry` / `dh_gen_fail`.
pub fn new_nonce_hash(new_nonce: &[u8; 32], n: u8, key: &AuthKey) -> [u8; 16] {
    Sha1::new().chain_update(new_nonce).chain_update([n]).chain_update(key.aux_hash).finalize()[4..20]
        .try_into()
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> AuthKey {
        AuthKey::from_bytes(core::array::from_fn(|i| (i * 13 + 5) as u8))
    }

    #[test]
    fn roundtrip_both_sides() {
        let k = key();
        for side in [Side::Client, Side::Server] {
            let mut pkt = vec![0u8; HEADER_LEN + 96];
            for (i, b) in pkt[HEADER_LEN..].iter_mut().enumerate() {
                *b = i as u8;
            }
            let plain = pkt[HEADER_LEN..].to_vec();
            encrypt(&k, side, &mut pkt);
            assert_eq!(&pkt[..8], &k.id());
            assert_ne!(&pkt[HEADER_LEN..], &plain[..]);
            let out = decrypt(&k, side, &mut pkt).unwrap();
            assert_eq!(out, &plain[..]);
        }
    }

    #[test]
    fn tampering_detected() {
        let k = key();
        let mut pkt = vec![7u8; HEADER_LEN + 64];
        encrypt(&k, Side::Server, &mut pkt);
        for i in [8, 23, 30, 87] {
            let mut p = pkt.clone();
            p[i] ^= 1;
            assert_eq!(decrypt(&k, Side::Server, &mut p).unwrap_err(), DecryptError::MsgKeyMismatch);
        }
        let mut p = pkt.clone();
        assert_eq!(decrypt(&k, Side::Client, &mut p).unwrap_err(), DecryptError::MsgKeyMismatch);
        let mut p = pkt.clone();
        p[0] ^= 1;
        assert_eq!(decrypt(&k, Side::Server, &mut p).unwrap_err(), DecryptError::WrongKeyId);
    }
}
