//! MTProxy fake-TLS (`ee` secrets), sans-IO.
//!
//! The client sends a TLS 1.3 ClientHello whose `random` is
//! HMAC-SHA256(secret, hello with zero random), with the last 4 bytes XORed with the
//! current unix time. The proxy answers with ServerHello + ChangeCipherSpec + one
//! application record, signed the same way over our random. After that the
//! obfuscated2 stream travels inside TLS application-data records.

use mt_crypto::faketls::{hmac_sha256, random_ml_kem_768_key, random_x25519_key};
use mt_crypto::rand;

/// Largest application record we send (as the official clients do).
pub const MAX_RECORD: usize = 2878;
/// Largest record we accept from the server.
const MAX_IN_RECORD: usize = 16384 + 2048;
const CCS: &[u8] = b"\x14\x03\x03\x00\x01\x01";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsError {
    /// The server's hello is not what an MTProxy sends.
    BadHello,
    /// The server's hello is not signed with our secret (wrong secret, or not a proxy).
    HashMismatch,
    /// A record other than application data, or too long.
    BadRecord,
}

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TlsError::BadHello => "fake-TLS: unexpected server hello",
            TlsError::HashMismatch => "fake-TLS: server hello not signed with the secret",
            TlsError::BadRecord => "fake-TLS: bad record",
        })
    }
}

impl std::error::Error for TlsError {}

pub struct FakeTls {
    secret: [u8; 16],
    client_random: [u8; 32],
    hello: Vec<u8>,
    sent_ccs: bool,
    hdr: [u8; 5],
    hdr_len: usize,
    left: usize,
}

impl FakeTls {
    /// Write the ClientHello for `domain` into `out`.
    pub fn start(secret: &[u8; 16], domain: &[u8], unix_time: i32, out: &mut Vec<u8>) -> FakeTls {
        let start = out.len();
        write_client_hello(domain, out);
        let mut digest = hmac_sha256(secret, &[&out[start..]]);
        let t = i32::from_le_bytes(digest[28..32].try_into().unwrap()) ^ unix_time;
        digest[28..32].copy_from_slice(&t.to_le_bytes());
        out[start + 11..start + 43].copy_from_slice(&digest);
        FakeTls {
            secret: *secret,
            client_random: digest,
            hello: Vec::new(),
            sent_ccs: false,
            hdr: [0; 5],
            hdr_len: 0,
            left: 0,
        }
    }

    /// Feed bytes received while waiting for the server hello. Returns how many bytes
    /// of `data` belonged to it once it is complete and verified (the rest are records).
    pub fn on_server_hello(&mut self, data: &[u8]) -> Result<Option<usize>, TlsError> {
        let before = self.hello.len();
        self.hello.extend_from_slice(data);
        let h = &self.hello;
        if h.len() < 5 {
            return Ok(None);
        }
        if h[..3] != *b"\x16\x03\x03" {
            return Err(TlsError::BadHello);
        }
        let len1 = u16::from_be_bytes([h[3], h[4]]) as usize;
        let ccs_at = 5 + len1;
        if h.len() < ccs_at + 11 {
            return Ok(None);
        }
        if h[ccs_at..ccs_at + 9] != *b"\x14\x03\x03\x00\x01\x01\x17\x03\x03" {
            return Err(TlsError::BadHello);
        }
        let len2 = u16::from_be_bytes([h[ccs_at + 9], h[ccs_at + 10]]) as usize;
        let total = ccs_at + 11 + len2;
        if h.len() < total {
            return Ok(None);
        }
        if len1 < 6 + 32 {
            return Err(TlsError::BadHello);
        }
        let mut resp = self.hello[..total].to_vec();
        let server_random: [u8; 32] = resp[11..43].try_into().unwrap();
        resp[11..43].fill(0);
        let expect = hmac_sha256(&self.secret, &[&self.client_random, &resp]);
        if !bool::from(subtle::ConstantTimeEq::ct_eq(&expect[..], &server_random[..])) {
            return Err(TlsError::HashMismatch);
        }
        self.hello = Vec::new();
        Ok(Some(total - before))
    }

    /// Wrap stream bytes into application-data records appended to `out`.
    pub fn wrap(&mut self, mut data: &[u8], out: &mut Vec<u8>) {
        if !self.sent_ccs {
            out.extend_from_slice(CCS);
            self.sent_ccs = true;
        }
        while !data.is_empty() {
            let n = data.len().min(MAX_RECORD);
            out.extend_from_slice(&[0x17, 0x03, 0x03]);
            out.extend_from_slice(&(n as u16).to_be_bytes());
            out.extend_from_slice(&data[..n]);
            data = &data[n..];
        }
    }

    /// Bytes `wrap` adds for `len` bytes of data (at most).
    pub fn overhead(len: usize) -> usize {
        CCS.len() + len.div_ceil(MAX_RECORD).max(1) * 5
    }

    /// Strip record headers: read from `input`, write the payload to `out`.
    /// Returns `(consumed, produced)`; stops when either side runs out.
    pub fn unwrap(&mut self, input: &[u8], out: &mut [u8]) -> Result<(usize, usize), TlsError> {
        let (mut i, mut o) = (0, 0);
        while i < input.len() {
            if self.left == 0 {
                let need = 5 - self.hdr_len;
                let take = need.min(input.len() - i);
                self.hdr[self.hdr_len..self.hdr_len + take].copy_from_slice(&input[i..i + take]);
                self.hdr_len += take;
                i += take;
                if self.hdr_len < 5 {
                    break;
                }
                self.hdr_len = 0;
                if self.hdr[..3] != *b"\x17\x03\x03" {
                    return Err(TlsError::BadRecord);
                }
                let len = u16::from_be_bytes([self.hdr[3], self.hdr[4]]) as usize;
                if len == 0 || len > MAX_IN_RECORD {
                    return Err(TlsError::BadRecord);
                }
                self.left = len;
                continue;
            }
            if o == out.len() {
                break;
            }
            let n = self.left.min(input.len() - i).min(out.len() - o);
            out[o..o + n].copy_from_slice(&input[i..i + n]);
            i += n;
            o += n;
            self.left -= n;
        }
        Ok((i, o))
    }
}

/// Decode an `ee` secret: 16 key bytes followed by the domain.
pub fn split_secret(raw: &[u8]) -> Option<([u8; 16], &[u8])> {
    if raw.len() <= 16 {
        return None;
    }
    Some((raw[..16].try_into().unwrap(), &raw[16..]))
}

// ----- ClientHello -----

struct W<'a> {
    out: &'a mut Vec<u8>,
    base: usize,
    scopes: Vec<usize>,
    grease: [u8; 7],
}

impl W<'_> {
    fn s(&mut self, b: &[u8]) {
        self.out.extend_from_slice(b);
    }
    fn random(&mut self, n: usize) {
        let at = self.out.len();
        self.out.resize(at + n, 0);
        rand::fill(&mut self.out[at..]);
    }
    fn zero(&mut self, n: usize) {
        self.out.resize(self.out.len() + n, 0);
    }
    fn grease(&mut self, i: usize) {
        let g = self.grease[i];
        self.s(&[g, g]);
    }
    fn begin(&mut self) {
        self.scopes.push(self.out.len());
        self.s(&[0, 0]);
    }
    fn end(&mut self) {
        let at = self.scopes.pop().unwrap();
        let len = (self.out.len() - at - 2) as u16;
        self.out[at..at + 2].copy_from_slice(&len.to_be_bytes());
    }
    fn key(&mut self) {
        self.s(&random_x25519_key());
    }
    fn len(&self) -> usize {
        self.out.len() - self.base
    }
}

type Ext = fn(&mut W<'_>, &[u8]);

fn write_client_hello(domain: &[u8], out: &mut Vec<u8>) {
    let mut grease = [0u8; 7];
    rand::fill(&mut grease);
    for g in &mut grease {
        *g = (*g & 0xf0) | 0x0a;
    }
    for i in (1..7).step_by(2) {
        if grease[i] == grease[i - 1] {
            grease[i] ^= 0x10;
        }
    }
    let domain = &domain[..domain.len().min(253)];
    let mut w = W { base: out.len(), out, scopes: Vec::with_capacity(8), grease };

    w.s(b"\x16\x03\x01");
    w.begin();
    w.s(b"\x01\x00");
    w.begin();
    w.s(b"\x03\x03");
    w.zero(32);
    w.s(b"\x20");
    w.random(32);
    w.s(b"\x00\x20");
    w.grease(0);
    w.s(b"\x13\x01\x13\x02\x13\x03\xc0\x2b\xc0\x2f\xc0\x2c\xc0\x30\xcc\xa9\xcc\xa8\xc0\x13\xc0\x14\x00\x9c\x00\x9d\x00\x2f\x00\x35\x01\x00");
    w.begin();
    w.grease(2);
    w.s(b"\x00\x00");

    let mut exts: [Ext; 16] = [
        |w, d| {
            w.s(b"\x00\x00");
            w.begin();
            w.begin();
            w.s(b"\x00");
            w.begin();
            w.s(d);
            w.end();
            w.end();
            w.end();
        },
        |w, _| w.s(b"\x00\x05\x00\x05\x01\x00\x00\x00\x00"),
        |w, _| {
            w.s(b"\x00\x0a\x00\x0c\x00\x0a");
            w.grease(4);
            w.s(b"\x11\xec\x00\x1d\x00\x17\x00\x18");
        },
        |w, _| w.s(b"\x00\x0b\x00\x02\x01\x00"),
        |w, _| {
            w.s(b"\x00\x0d\x00\x18\x00\x16\x09\x04\x09\x05\x09\x06\x04\x03\x08\x04\x04\x01\x05\x03\x08\x05\x05\x01\x08\x06\x06\x01")
        },
        |w, _| w.s(b"\x00\x10\x00\x0e\x00\x0c\x02\x68\x32\x08\x68\x74\x74\x70\x2f\x31\x2e\x31"),
        |w, _| w.s(b"\x00\x12\x00\x00"),
        |w, _| w.s(b"\x00\x17\x00\x00"),
        |w, _| w.s(b"\x00\x1b\x00\x03\x02\x00\x02"),
        |w, _| w.s(b"\x00\x23\x00\x00"),
        |w, _| {
            w.s(b"\x00\x2b\x00\x07\x06");
            w.grease(6);
            w.s(b"\x03\x04\x03\x03");
        },
        |w, _| w.s(b"\x00\x2d\x00\x02\x01\x01"),
        |w, _| {
            w.s(b"\x00\x33\x04\xef\x04\xed");
            w.grease(4);
            w.s(b"\x00\x01\x00\x11\xec\x04\xc0");
            let mut k = [0u8; 1184];
            random_ml_kem_768_key(&mut k);
            w.s(&k);
            w.key();
            w.s(b"\x00\x1d\x00\x20");
            w.key();
        },
        |w, _| w.s(b"\x44\xcd\x00\x05\x00\x03\x02\x68\x32"),
        |w, _| {
            w.s(b"\xfe\x0d");
            w.begin();
            w.s(b"\x00\x00\x01\x00\x01");
            w.random(1);
            w.s(b"\x00\x20");
            w.key();
            w.begin();
            let n = [144, 176, 208, 240][rand::below(4) as usize];
            w.random(n);
            w.end();
            w.end();
        },
        |w, _| w.s(b"\xff\x01\x00\x01\x00"),
    ];
    let n = exts.len();
    for i in 0..n - 1 {
        let j = i + rand::below((n - i) as u32) as usize;
        exts.swap(i, j);
    }
    for e in &exts {
        e(&mut w, domain);
    }

    w.grease(3);
    w.s(b"\x00\x01\x00");
    let len = w.len();
    if len <= 513 {
        w.s(b"\x00\x15");
        w.begin();
        w.zero(513 - len);
        w.end();
    }
    w.end();
    w.end();
    w.end();
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 16] = [7; 16];

    fn be16(b: &[u8], at: usize) -> usize {
        u16::from_be_bytes([b[at], b[at + 1]]) as usize
    }

    #[test]
    fn hello_is_well_formed() {
        for _ in 0..8 {
            let mut out = Vec::new();
            let tls = FakeTls::start(&SECRET, b"example.com", 1_700_000_000, &mut out);
            assert_eq!(&out[..3], b"\x16\x03\x01");
            assert_eq!(be16(&out, 3), out.len() - 5);
            assert_eq!(out[5], 1);
            assert_eq!(be16(&out, 7), out.len() - 9);
            // session id
            assert_eq!(out[43], 0x20);
            // extensions block covers the rest
            let ciphers = be16(&out, 76);
            assert_eq!(ciphers, 32);
            let exts = 76 + 2 + ciphers + 2; // + compression (01 00)
            assert_eq!(be16(&out, exts), out.len() - exts - 2);
            // walk extensions: every length is consistent, SNI is present
            let mut p = exts + 2;
            let mut sni = false;
            let mut count = 0;
            while p < out.len() {
                let ty = be16(&out, p);
                let l = be16(&out, p + 2);
                if ty == 0 {
                    sni = &out[p + 9..p + 4 + l] == b"example.com";
                }
                p += 4 + l;
                count += 1;
            }
            assert_eq!(p, out.len());
            assert!(sni);
            assert_eq!(count, 18); // 16 + 2 GREASE extensions
            // the random is HMAC(secret, hello with zero random) ^ time
            let mut z = out.clone();
            z[11..43].fill(0);
            let mut d = hmac_sha256(&SECRET, &[&z]);
            let t = i32::from_le_bytes(d[28..32].try_into().unwrap()) ^ 1_700_000_000;
            d[28..32].copy_from_slice(&t.to_le_bytes());
            assert_eq!(d, tls.client_random);
            assert_eq!(&out[11..43], &d);
        }
    }

    fn server_hello(client_random: &[u8; 32], secret: &[u8; 16], extra: &[u8]) -> Vec<u8> {
        let mut h = b"\x16\x03\x03\x00\x7a\x02\x00\x00\x76\x03\x03".to_vec();
        h.extend_from_slice(&[0u8; 32]);
        h.resize(5 + 0x7a, 0x55);
        h.extend_from_slice(b"\x14\x03\x03\x00\x01\x01\x17\x03\x03\x00\x40");
        h.extend_from_slice(&[0x99u8; 0x40]);
        let mac = hmac_sha256(secret, &[client_random, &h]);
        h[11..43].copy_from_slice(&mac);
        h.extend_from_slice(extra);
        h
    }

    #[test]
    fn server_hello_verified_in_pieces() {
        let mut out = Vec::new();
        let mut tls = FakeTls::start(&SECRET, b"a.b", 1, &mut out);
        let resp = server_hello(&tls.client_random, &SECRET, b"\x17\x03\x03\x00\x02hi");
        let mut done = None;
        for (i, chunk) in resp.chunks(7).enumerate() {
            if let Some(n) = tls.on_server_hello(chunk).unwrap() {
                done = Some((i * 7 + n, chunk[n..].to_vec()));
                break;
            }
        }
        let (consumed, rest) = done.expect("hello completes");
        assert_eq!(consumed, resp.len() - 7);
        let mut tail = rest;
        tail.extend_from_slice(&resp[consumed + tail.len()..]);
        let mut buf = [0u8; 8];
        let (c, p) = tls.unwrap(&tail, &mut buf).unwrap();
        assert_eq!((c, &buf[..p]), (7, &b"hi"[..]));

        let mut other = Vec::new();
        let mut tls2 = FakeTls::start(&SECRET, b"a.b", 1, &mut other);
        assert_eq!(tls2.on_server_hello(&resp), Err(TlsError::HashMismatch));
        let mut tls3 = FakeTls::start(&SECRET, b"a.b", 1, &mut other);
        assert_eq!(tls3.on_server_hello(b"HTTP/1.1 400"), Err(TlsError::BadHello));
    }

    #[test]
    fn records_roundtrip() {
        let mut tls = FakeTls::start(&SECRET, b"x", 0, &mut Vec::new());
        let data: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        let mut wire = Vec::new();
        tls.wrap(&data, &mut wire);
        assert!(wire.len() <= data.len() + FakeTls::overhead(data.len()));
        assert_eq!(&wire[..6], CCS);
        // the server side reads records the same way we do
        let mut got = Vec::new();
        let mut rx = FakeTls::start(&SECRET, b"x", 0, &mut Vec::new());
        for chunk in wire[6..].chunks(333) {
            let mut c = chunk;
            while !c.is_empty() {
                let mut buf = [0u8; 100];
                let (n, p) = rx.unwrap(c, &mut buf).unwrap();
                got.extend_from_slice(&buf[..p]);
                c = &c[n..];
            }
        }
        assert_eq!(got, data);
        assert_eq!(rx.unwrap(b"\x15\x03\x03\x00\x02", &mut [0; 4]), Err(TlsError::BadRecord));
    }
}
