//! Decryption of push notification payloads.
//!
//! A client that passes a `secret` (a 256-byte key of its own) to
//! `account.registerDevice` gets pushes whose `p` field is base64url of an MTProto 2.0
//! message encrypted with that key by the server (`x = 8`). The plaintext is a 32-bit
//! little-endian length followed by that many bytes of JSON, then padding.

use crate::mtproto::{AuthKey, DecryptError, Side, decrypt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushError {
    /// `p` is not base64.
    Base64,
    Decrypt(DecryptError),
    /// The length prefix does not fit the message.
    BadLength,
}

impl core::fmt::Display for PushError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PushError::Base64 => f.write_str("push payload is not base64"),
            PushError::Decrypt(e) => write!(f, "push payload: {e}"),
            PushError::BadLength => f.write_str("push payload: bad length prefix"),
        }
    }
}

impl std::error::Error for PushError {}

/// Decrypt a push payload (raw bytes: `auth_key_id || msg_key || encrypted_data`) and
/// return the JSON it carries. Fails if the payload was made for another key.
pub fn decrypt_push(key: &AuthKey, payload: &[u8]) -> Result<Vec<u8>, PushError> {
    let mut buf = payload.to_vec();
    let data = decrypt(key, Side::Server, &mut buf).map_err(PushError::Decrypt)?;
    let len = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
    if len > data.len() - 4 {
        return Err(PushError::BadLength);
    }
    Ok(data[4..4 + len].to_vec())
}

/// [`decrypt_push`] of the `p` field as it arrives (base64url, padding optional).
pub fn decrypt_push_b64(key: &AuthKey, p: &str) -> Result<Vec<u8>, PushError> {
    let raw = crate::rsa::base64_decode(p.trim()).ok_or(PushError::Base64)?;
    decrypt_push(key, &raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mtproto::{HEADER_LEN, encrypt};

    fn key(seed: u8) -> AuthKey {
        AuthKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)))
    }

    fn server_push(k: &AuthKey, json: &[u8]) -> Vec<u8> {
        let body = 4 + json.len();
        let padded = (body + 12).div_ceil(16) * 16;
        let mut pkt = vec![0x5a; HEADER_LEN + padded];
        pkt[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&(json.len() as u32).to_le_bytes());
        pkt[HEADER_LEN + 4..HEADER_LEN + body].copy_from_slice(json);
        encrypt(k, Side::Server, &mut pkt);
        pkt
    }

    fn b64url(data: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut s = String::new();
        for c in data.chunks(3) {
            let v = c.iter().enumerate().fold(0u32, |a, (i, &b)| a | (b as u32) << (16 - 8 * i));
            for i in 0..=c.len() {
                s.push(A[(v >> (18 - 6 * i) & 63) as usize] as char);
            }
        }
        s
    }

    #[test]
    fn decrypts_server_payload() {
        let k = key(7);
        let json = br#"{"loc_key":"MESSAGE_TEXT","custom":{"from_id":"1"}}"#;
        let pkt = server_push(&k, json);
        assert_eq!(decrypt_push(&k, &pkt).unwrap(), json);
        assert_eq!(decrypt_push_b64(&k, &b64url(&pkt)).unwrap(), json);
    }

    #[test]
    fn rejects_foreign_or_broken() {
        let k = key(7);
        let pkt = server_push(&k, b"{}");
        assert_eq!(decrypt_push(&key(8), &pkt), Err(PushError::Decrypt(DecryptError::WrongKeyId)));
        let mut bad = pkt.clone();
        bad[HEADER_LEN + 3] ^= 1;
        assert_eq!(decrypt_push(&k, &bad), Err(PushError::Decrypt(DecryptError::MsgKeyMismatch)));
        assert_eq!(decrypt_push_b64(&k, "@@"), Err(PushError::Base64));

        // a well-encrypted message whose length prefix points past its end
        let mut pkt = vec![0u8; HEADER_LEN + 32];
        pkt[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&29u32.to_le_bytes());
        encrypt(&k, Side::Server, &mut pkt);
        assert_eq!(decrypt_push(&k, &pkt), Err(PushError::BadLength));
    }
}
