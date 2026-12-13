//! Authorization key exchange (sans-IO).
//!
//! Feed it the bodies of the server's unencrypted messages; it answers with the bodies
//! to send and ends with a [`HandshakeResult`]. The caller wraps bodies in plain
//! messages ([`crate::session::write_plain`]) and stores the key if it wants to.

use std::sync::Arc;

use mt_crypto::dh;
use mt_crypto::mtproto::{AuthKey, handshake_tmp_key, new_nonce_hash};
use mt_crypto::{Digest, Sha1, rand, rsa};
use tl_types::mtproto::{enums, functions, types};
use tl_types::rt::{Reader, TlWrite};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    Decode(tl_types::Error),
    NonceMismatch,
    NoMatchingRsaKey,
    BadPq,
    BadAnswerHash,
    Dh(dh::DhError),
    BadNewNonceHash,
    DhGenFail,
    UnexpectedMessage,
}

impl core::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            HandshakeError::Decode(e) => write!(f, "handshake decode: {e}"),
            HandshakeError::Dh(e) => write!(f, "handshake: {e}"),
            e => write!(f, "handshake: {e:?}"),
        }
    }
}

impl std::error::Error for HandshakeError {}

impl From<tl_types::Error> for HandshakeError {
    fn from(e: tl_types::Error) -> Self {
        HandshakeError::Decode(e)
    }
}

/// Kind of key to create.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Permanent,
    /// Temporary key for PFS, valid for `expires_in` seconds.
    Temporary {
        expires_in: i32,
    },
}

#[derive(Debug)]
pub struct HandshakeResult {
    pub auth_key: AuthKey,
    pub server_salt: i64,
    /// `server_time - local_time` in seconds.
    pub time_offset: i32,
    /// For temporary keys: unix time of expiry (server clock).
    pub expires_at: Option<i32>,
}

// Holds a key on a cold path; boxing would only add an allocation.
#[allow(clippy::large_enum_variant)]
pub enum Step {
    /// Send this body in a plain message.
    Send(Vec<u8>),
    Done(HandshakeResult),
}

// Holds a key on a cold path; boxing would only add an allocation.
#[allow(clippy::large_enum_variant)]
enum State {
    ResPq,
    ServerDh,
    DhGen { dh_prime: Vec<u8>, g: i32, g_a: Vec<u8>, auth_key: [u8; 256] },
    Finished,
}

pub struct Handshake {
    state: State,
    nonce: [u8; 16],
    server_nonce: [u8; 16],
    new_nonce: [u8; 32],
    /// `dc` as written into `p_q_inner_data` (10000+ on test servers, negative for media).
    dc: i32,
    test: bool,
    /// Server keys besides the built-in one (CDN keys).
    rsa_keys: Arc<[rsa::RsaKey]>,
    kind: KeyKind,
    retry_id: i64,
    time_offset: i32,
    server_time: i32,
}

impl Handshake {
    pub fn new(dc_id: i32, test: bool, media: bool, kind: KeyKind) -> Self {
        let mut dc = if test { 10000 + dc_id } else { dc_id };
        if media && matches!(kind, KeyKind::Temporary { .. }) {
            dc = -dc;
        }
        Handshake {
            state: State::ResPq,
            nonce: rand::array(),
            server_nonce: [0; 16],
            new_nonce: rand::array(),
            dc,
            test,
            rsa_keys: Arc::new([]),
            kind,
            retry_id: 0,
            time_offset: 0,
            server_time: 0,
        }
    }

    /// Also accept these server keys (for example the CDN keys of `help.getCdnConfig`).
    pub fn with_rsa_keys(mut self, keys: Arc<[rsa::RsaKey]>) -> Self {
        self.rsa_keys = keys;
        self
    }

    /// Body of the first message (`req_pq_multi`).
    pub fn start(&self) -> Vec<u8> {
        functions::ReqPqMulti { nonce: self.nonce }.to_vec()
    }

    /// Process the body of a server message.
    pub fn handle(&mut self, body: &[u8], now_unix: i64) -> Result<Step, HandshakeError> {
        match std::mem::replace(&mut self.state, State::Finished) {
            State::ResPq => self.on_res_pq(body),
            State::ServerDh => self.on_server_dh(body, now_unix),
            State::DhGen { dh_prime, g, g_a, auth_key } => self.on_dh_gen(body, dh_prime, g, g_a, auth_key),
            State::Finished => Err(HandshakeError::UnexpectedMessage),
        }
    }

    fn on_res_pq(&mut self, body: &[u8]) -> Result<Step, HandshakeError> {
        let enums::ResPQ::ResPQ(res) = Reader::new(body).read::<enums::ResPQ>()?;
        if res.nonce != self.nonce {
            return Err(HandshakeError::NonceMismatch);
        }
        self.server_nonce = res.server_nonce;
        let fps = res.server_public_key_fingerprints.iter().filter_map(Result::ok);
        let key = rsa::key_for_fingerprints(fps, self.test, &self.rsa_keys).ok_or(HandshakeError::NoMatchingRsaKey)?;

        let pq_bytes = res.pq.as_bytes();
        if pq_bytes.len() != 8 {
            return Err(HandshakeError::BadPq);
        }
        let pq = u64::from_be_bytes(pq_bytes.try_into().unwrap());
        let (p, q) = mt_crypto::pq::factorize(pq).ok_or(HandshakeError::BadPq)?;
        let (p, q) = (p.to_be_bytes(), q.to_be_bytes());

        let inner = match self.kind {
            KeyKind::Permanent => enums::PQInnerData::Dc(types::PQInnerDataDc {
                pq: res.pq,
                p: (&p[..]).into(),
                q: (&q[..]).into(),
                nonce: self.nonce,
                server_nonce: self.server_nonce,
                new_nonce: self.new_nonce,
                dc: self.dc,
            }),
            KeyKind::Temporary { expires_in } => enums::PQInnerData::TempDc(types::PQInnerDataTempDc {
                pq: res.pq,
                p: (&p[..]).into(),
                q: (&q[..]).into(),
                nonce: self.nonce,
                server_nonce: self.server_nonce,
                new_nonce: self.new_nonce,
                dc: self.dc,
                expires_in,
            }),
        };
        let encrypted = rsa::rsa_pad(&inner.to_vec(), key).ok_or(HandshakeError::BadPq)?;
        let req = functions::ReqDHParams {
            nonce: self.nonce,
            server_nonce: self.server_nonce,
            p: (&p[..]).into(),
            q: (&q[..]).into(),
            public_key_fingerprint: key.fingerprint,
            encrypted_data: (&encrypted[..]).into(),
        };
        self.state = State::ServerDh;
        Ok(Step::Send(req.to_vec()))
    }

    fn on_server_dh(&mut self, body: &[u8], now_unix: i64) -> Result<Step, HandshakeError> {
        let enums::ServerDHParams::Ok(ok) = Reader::new(body).read::<enums::ServerDHParams>()?;
        if ok.nonce != self.nonce || ok.server_nonce != self.server_nonce {
            return Err(HandshakeError::NonceMismatch);
        }
        let (key, iv) = handshake_tmp_key(&self.new_nonce, &self.server_nonce);
        let mut answer = ok.encrypted_answer.as_bytes().to_vec();
        if answer.len() % 16 != 0 || answer.len() < 20 + 16 {
            return Err(HandshakeError::BadAnswerHash);
        }
        mt_crypto::aes::ige_decrypt(&mut answer, &key, &iv);
        let mut r = Reader::new(&answer[20..]);
        let enums::ServerDHInnerData::ServerDHInnerData(inner) = r.read::<enums::ServerDHInnerData>()?;
        let used = r.pos();
        if Sha1::digest(&answer[20..20 + used])[..] != answer[..20] || answer.len() - 20 - used >= 16 {
            return Err(HandshakeError::BadAnswerHash);
        }
        if inner.nonce != self.nonce || inner.server_nonce != self.server_nonce {
            return Err(HandshakeError::NonceMismatch);
        }
        self.server_time = inner.server_time;
        self.time_offset = (inner.server_time as i64 - now_unix) as i32;
        let dh_prime = inner.dh_prime.as_bytes().to_vec();
        let g_a = inner.g_a.as_bytes().to_vec();
        self.client_dh(dh_prime, inner.g, g_a)
    }

    fn client_dh(&mut self, dh_prime: Vec<u8>, g: i32, g_a: Vec<u8>) -> Result<Step, HandshakeError> {
        let res = dh::client_exchange(&dh_prime, g, &g_a).map_err(HandshakeError::Dh)?;
        let inner = enums::ClientDHInnerData::ClientDHInnerData(types::ClientDHInnerData {
            nonce: self.nonce,
            server_nonce: self.server_nonce,
            retry_id: self.retry_id,
            g_b: (&res.g_b[..]).into(),
        });
        let data = inner.to_vec();
        let mut with_hash = Vec::with_capacity(20 + data.len() + 16);
        with_hash.extend_from_slice(&Sha1::digest(&data));
        with_hash.extend_from_slice(&data);
        let pad = (16 - with_hash.len() % 16) % 16;
        let mut p = [0u8; 16];
        rand::fill(&mut p[..pad]);
        with_hash.extend_from_slice(&p[..pad]);
        let (key, iv) = handshake_tmp_key(&self.new_nonce, &self.server_nonce);
        mt_crypto::aes::ige_encrypt(&mut with_hash, &key, &iv);
        let req = functions::SetClientDHParams {
            nonce: self.nonce,
            server_nonce: self.server_nonce,
            encrypted_data: (&with_hash[..]).into(),
        };
        self.state = State::DhGen { dh_prime, g, g_a, auth_key: res.auth_key };
        Ok(Step::Send(req.to_vec()))
    }

    fn on_dh_gen(
        &mut self,
        body: &[u8],
        dh_prime: Vec<u8>,
        g: i32,
        g_a: Vec<u8>,
        auth_key: [u8; 256],
    ) -> Result<Step, HandshakeError> {
        let ans = Reader::new(body).read::<enums::SetClientDHParamsAnswer>()?;
        let key = AuthKey::from_bytes(auth_key);
        let (nonce, server_nonce) = match &ans {
            enums::SetClientDHParamsAnswer::DhGenOk(a) => (a.nonce, a.server_nonce),
            enums::SetClientDHParamsAnswer::DhGenRetry(a) => (a.nonce, a.server_nonce),
            enums::SetClientDHParamsAnswer::DhGenFail(a) => (a.nonce, a.server_nonce),
        };
        if nonce != self.nonce || server_nonce != self.server_nonce {
            return Err(HandshakeError::NonceMismatch);
        }
        match ans {
            enums::SetClientDHParamsAnswer::DhGenOk(a) => {
                if a.new_nonce_hash1 != new_nonce_hash(&self.new_nonce, 1, &key) {
                    return Err(HandshakeError::BadNewNonceHash);
                }
                let mut salt = [0u8; 8];
                for (i, s) in salt.iter_mut().enumerate() {
                    *s = self.new_nonce[i] ^ self.server_nonce[i];
                }
                let expires_at = match self.kind {
                    KeyKind::Temporary { expires_in } => Some(self.server_time + expires_in),
                    KeyKind::Permanent => None,
                };
                Ok(Step::Done(HandshakeResult {
                    auth_key: key,
                    server_salt: i64::from_le_bytes(salt),
                    time_offset: self.time_offset,
                    expires_at,
                }))
            }
            enums::SetClientDHParamsAnswer::DhGenRetry(a) => {
                if a.new_nonce_hash2 != new_nonce_hash(&self.new_nonce, 2, &key) {
                    return Err(HandshakeError::BadNewNonceHash);
                }
                self.retry_id = i64::from_le_bytes(key.aux_hash());
                self.client_dh(dh_prime, g, g_a)
            }
            enums::SetClientDHParamsAnswer::DhGenFail(_) => Err(HandshakeError::DhGenFail),
        }
    }
}
