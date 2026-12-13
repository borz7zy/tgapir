//! MTProto transports: framing (abridged, intermediate, padded intermediate) and the
//! obfuscated2 stream layer (with optional MTProxy secret).
//!
//! The transport works on caller buffers in place: outgoing packets are built with
//! [`MAX_HEADER`] bytes reserved in front, [`Transport::seal`] writes the header there
//! (and the padding after) and encrypts the frame; incoming bytes are decrypted in place
//! by [`Transport::decrypt_incoming`] and split with [`Transport::frame_len`].

use mt_crypto::aes::AesCtr;
use mt_crypto::{Digest, Sha256};

/// Bytes reserved in front of every outgoing payload.
pub const MAX_HEADER: usize = 4;
/// Largest frame accepted from the server.
pub const MAX_FRAME: usize = 16 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Framing {
    /// 1 or 4 byte length in words. Smallest overhead.
    Abridged,
    /// 4 byte length.
    Intermediate,
    /// 4 byte length + 0..15 random bytes: hides packet sizes from DPI.
    PaddedIntermediate,
}

impl Framing {
    fn tag(self) -> u32 {
        match self {
            Framing::Abridged => 0xefefefef,
            Framing::Intermediate => 0xeeeeeeee,
            Framing::PaddedIntermediate => 0xdddddddd,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    /// Frame length is not plausible (corrupt stream or wrong obfuscation keys).
    BadLength(usize),
    /// The server sent a transport error code instead of a packet (e.g. -404: unknown
    /// auth key, -429: too many connections).
    Server(i32),
}

impl core::fmt::Display for TransportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TransportError::BadLength(n) => write!(f, "bad frame length {n}"),
            TransportError::Server(c) => write!(f, "transport error {c}"),
        }
    }
}

impl std::error::Error for TransportError {}

/// How to talk to the server at the byte level.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TransportConfig {
    pub framing: Framing,
    /// Use obfuscated2 (required through MTProxy, recommended everywhere).
    pub obfuscated: bool,
    /// MTProxy secret (16 bytes, without the `dd`/`ee` prefix).
    pub secret: Option<[u8; 16]>,
    /// Fake-TLS domain (`ee` secrets): the stream is wrapped in TLS records
    /// (see [`crate::faketls`]). Requires `secret` and padded intermediate framing.
    pub tls_domain: Option<Vec<u8>>,
}

impl Default for TransportConfig {
    fn default() -> Self {
        TransportConfig { framing: Framing::PaddedIntermediate, obfuscated: true, secret: None, tls_domain: None }
    }
}

pub struct Transport {
    framing: Framing,
    obf: Option<(AesCtr, AesCtr)>,
}

impl Transport {
    /// Create the transport and write the bytes that open the connection into `out`.
    /// `dc` goes into the obfuscation header (negative for media DCs, as MTProxy expects).
    pub fn new(cfg: &TransportConfig, dc: i16, out: &mut Vec<u8>) -> Self {
        if !cfg.obfuscated && cfg.secret.is_none() {
            match cfg.framing {
                Framing::Abridged => out.push(0xef),
                f => out.extend_from_slice(&f.tag().to_le_bytes()),
            }
            return Transport { framing: cfg.framing, obf: None };
        }
        let mut init = [0u8; 64];
        loop {
            mt_crypto::rand::fill(&mut init);
            let first = u32::from_le_bytes(init[..4].try_into().unwrap());
            let second = u32::from_le_bytes(init[4..8].try_into().unwrap());
            if init[0] != 0xef
                && !matches!(
                    first,
                    0x44414548 | 0x54534f50 | 0x20544547 | 0x4954504f | 0xdddddddd | 0xeeeeeeee | 0x02010316
                )
                && second != 0
            {
                break;
            }
        }
        init[56..60].copy_from_slice(&cfg.framing.tag().to_le_bytes());
        init[60..62].copy_from_slice(&dc.to_le_bytes());

        let mut rev = [0u8; 48];
        for (d, s) in rev.iter_mut().zip(init[8..56].iter().rev()) {
            *d = *s;
        }
        let key = |k: &[u8]| -> [u8; 32] {
            match &cfg.secret {
                Some(s) => Sha256::new().chain_update(k).chain_update(s).finalize().into(),
                None => k.try_into().unwrap(),
            }
        };
        let mut enc = AesCtr::new(&key(&init[8..40]), init[40..56].try_into().unwrap());
        let dec = AesCtr::new(&key(&rev[..32]), rev[32..48].try_into().unwrap());

        let mut encrypted = init;
        enc.apply(&mut encrypted);
        out.extend_from_slice(&init[..56]);
        out.extend_from_slice(&encrypted[56..]);
        Transport { framing: cfg.framing, obf: Some((enc, dec)) }
    }

    #[inline]
    pub fn framing(&self) -> Framing {
        self.framing
    }

    /// Frame the payload at `buf[MAX_HEADER..]` in place and encrypt the frame.
    /// Returns the offset where the frame starts.
    pub fn seal(&mut self, buf: &mut Vec<u8>) -> usize {
        let len = buf.len() - MAX_HEADER;
        debug_assert!(len.is_multiple_of(4));
        let start = match self.framing {
            Framing::Abridged => {
                let words = len / 4;
                if words < 0x7f {
                    buf[3] = words as u8;
                    3
                } else {
                    buf[..4].copy_from_slice(&((words as u32) << 8 | 0x7f).to_le_bytes());
                    0
                }
            }
            Framing::Intermediate => {
                buf[..4].copy_from_slice(&(len as u32).to_le_bytes());
                0
            }
            Framing::PaddedIntermediate => {
                let pad = mt_crypto::rand::below(16) as usize;
                let mut p = [0u8; 16];
                mt_crypto::rand::fill(&mut p[..pad]);
                buf.extend_from_slice(&p[..pad]);
                buf[..4].copy_from_slice(&((len + pad) as u32).to_le_bytes());
                0
            }
        };
        if let Some((enc, _)) = &mut self.obf {
            enc.apply(&mut buf[start..]);
        }
        start
    }

    /// Decrypt freshly received bytes in place (all bytes, in stream order).
    #[inline]
    pub fn decrypt_incoming(&mut self, data: &mut [u8]) {
        if let Some((_, dec)) = &mut self.obf {
            dec.apply(data);
        }
    }

    /// Split the next frame off decrypted input: `(header_len, payload_len)` or `None`
    /// if the header is incomplete.
    pub fn frame_len(&self, data: &[u8]) -> Result<Option<(usize, usize)>, TransportError> {
        let (hdr, len) = match self.framing {
            Framing::Abridged => {
                let Some(&b) = data.first() else { return Ok(None) };
                let b = b & 0x7f; // high bit: quick ack requested (never by us)
                if b < 0x7f {
                    (1, b as usize * 4)
                } else {
                    if data.len() < 4 {
                        return Ok(None);
                    }
                    (4, (u32::from_le_bytes([data[1], data[2], data[3], 0]) as usize) * 4)
                }
            }
            Framing::Intermediate | Framing::PaddedIntermediate => {
                if data.len() < 4 {
                    return Ok(None);
                }
                let raw = u32::from_le_bytes(data[..4].try_into().unwrap());
                (4, (raw & 0x7fff_ffff) as usize)
            }
        };
        if !(4..=MAX_FRAME).contains(&len) {
            return Err(TransportError::BadLength(len));
        }
        // A bare 4-byte payload is a transport error code.
        if len == 4 && data.len() >= hdr + 4 {
            let code = i32::from_le_bytes(data[hdr..hdr + 4].try_into().unwrap());
            if code < 0 {
                return Err(TransportError::Server(code));
            }
        }
        Ok(Some((hdr, len)))
    }
}

/// Parse an MTProxy secret as found in `tg://proxy` links, hex or base64(url):
/// `<16 bytes>` (plain obfuscated), `dd<16 bytes>` (padded), `ee<16 bytes><domain>` (fake-TLS).
pub fn parse_secret(text: &str) -> Option<TransportConfig> {
    let text = text.trim();
    let raw = decode_hex(text).or_else(|| decode_base64(text))?;
    let cfg = |framing, key: &[u8], tls_domain| {
        Some(TransportConfig { framing, obfuscated: true, secret: Some(key.try_into().ok()?), tls_domain })
    };
    match raw.as_slice() {
        [0xee, key @ ..] if raw.len() > 17 => {
            let (key, domain) = key.split_at(16);
            cfg(Framing::PaddedIntermediate, key, Some(domain.to_vec()))
        }
        [0xdd, key @ ..] if key.len() == 16 => cfg(Framing::PaddedIntermediate, key, None),
        key if key.len() == 16 => cfg(Framing::Intermediate, key, None),
        _ => None,
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().take_while(|&c| c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Server side of obfuscated2, to test the client against.
    fn server_ctrs(init: &[u8; 64], secret: Option<[u8; 16]>) -> (AesCtr, AesCtr) {
        let mut rev = [0u8; 48];
        for (d, s) in rev.iter_mut().zip(init[8..56].iter().rev()) {
            *d = *s;
        }
        let key = |k: &[u8]| -> [u8; 32] {
            match &secret {
                Some(s) => Sha256::new().chain_update(k).chain_update(s).finalize().into(),
                None => k.try_into().unwrap(),
            }
        };
        // server decrypts with the client's encrypt key and vice versa
        let mut dec = AesCtr::new(&key(&init[8..40]), init[40..56].try_into().unwrap());
        let enc = AesCtr::new(&key(&rev[..32]), rev[32..48].try_into().unwrap());
        let mut tmp = *init;
        dec.apply(&mut tmp);
        (dec, enc)
    }

    fn roundtrip(cfg: TransportConfig) {
        let mut opening = Vec::new();
        let mut client = Transport::new(&cfg, 2, &mut opening);
        assert_eq!(opening.len(), 64);
        let init: [u8; 64] = opening[..].try_into().unwrap();
        let (mut sdec, mut senc) = server_ctrs(&init, cfg.secret);
        // the tag decrypts correctly on the server
        let mut hdr = init;
        {
            let mut d = AesCtr::new(
                &match &cfg.secret {
                    Some(s) => Sha256::new().chain_update(&init[8..40]).chain_update(s).finalize().into(),
                    None => init[8..40].try_into().unwrap(),
                },
                init[40..56].try_into().unwrap(),
            );
            d.apply(&mut hdr);
            assert_eq!(u32::from_le_bytes(hdr[56..60].try_into().unwrap()), cfg.framing.tag());
            assert_eq!(i16::from_le_bytes(hdr[60..62].try_into().unwrap()), 2);
        }

        for size in [4usize, 8, 400, 508, 512, 4000] {
            let payload: Vec<u8> = (0..size).map(|i| i as u8).collect();
            let mut buf = vec![0u8; MAX_HEADER];
            buf.extend_from_slice(&payload);
            let start = client.seal(&mut buf);
            let mut wire = buf[start..].to_vec();
            sdec.apply(&mut wire);
            // parse with the same framing logic
            let (h, l) = client.frame_len(&wire).unwrap().unwrap();
            assert!(l >= size && l < size + 16);
            assert_eq!(&wire[h..h + size], &payload[..]);

            // server -> client
            let mut back = wire.clone();
            senc.apply(&mut back);
            client.decrypt_incoming(&mut back);
            assert_eq!(back, wire);
        }
    }

    #[test]
    fn obfuscated_all_framings() {
        for framing in [Framing::Abridged, Framing::Intermediate, Framing::PaddedIntermediate] {
            roundtrip(TransportConfig { framing, obfuscated: true, secret: None, tls_domain: None });
            roundtrip(TransportConfig { framing, obfuscated: true, secret: Some([0x42; 16]), tls_domain: None });
        }
    }

    #[test]
    fn server_error_code() {
        let mut out = Vec::new();
        let t = Transport::new(
            &TransportConfig { framing: Framing::Intermediate, obfuscated: false, secret: None, tls_domain: None },
            2,
            &mut out,
        );
        assert_eq!(out, 0xeeeeeeeeu32.to_le_bytes());
        let mut d = 4u32.to_le_bytes().to_vec();
        d.extend_from_slice(&(-404i32).to_le_bytes());
        assert_eq!(t.frame_len(&d), Err(TransportError::Server(-404)));
    }

    #[test]
    fn secrets() {
        let c = parse_secret("dd00112233445566778899aabbccddeeff").unwrap();
        assert_eq!(c.framing, Framing::PaddedIntermediate);
        assert_eq!(c.secret.unwrap()[15], 0xff);
        assert!(parse_secret("ee00").is_none());
        // ee + key + "google.com", hex and base64url forms
        let hex = "ee00112233445566778899aabbccddeeff676f6f676c652e636f6d";
        let t = parse_secret(hex).unwrap();
        assert_eq!(t.tls_domain.as_deref(), Some(&b"google.com"[..]));
        assert_eq!(t.framing, Framing::PaddedIntermediate);
        assert_eq!(t.secret.unwrap()[1], 0x11);
        let b64 = "7gARIjNEVWZ3iJmqu8zd7v9nb29nbGUuY29t";
        assert_eq!(parse_secret(b64), Some(t));
        assert!(parse_secret("not a secret").is_none());
    }
}
