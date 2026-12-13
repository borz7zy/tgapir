//! MTProto 2.0 session (sans-IO): message ids, sequence numbers, containers, acks,
//! salts, time correction, service messages and retransmission.
//!
//! The session never touches a socket or a clock. The caller:
//! - [`Session::enqueue`]s requests (already TL-serialized bodies);
//! - calls [`Session::poll_transmit`] to get encrypted packets to frame and send;
//! - passes received packets to [`Session::handle_packet`], which decrypts them in
//!   place and pushes [`Event`]s that borrow the packet storage (no copies);
//! - calls [`Session::on_disconnect`] when the connection drops: unanswered requests
//!   are sent again on the next connection under their original msg_id, so the server
//!   deduplicates them and non-idempotent calls run once.

use std::collections::VecDeque;
use std::ops::Range;

use mt_crypto::mtproto::{self as mcrypto, AuthKey, HEADER_LEN, Side};
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use tl_types::rt::{Bytes as TlBytes, Query, RawObject, TlWrite};

use crate::buf::{BufMut, Bytes};
use crate::gzip;
use crate::transport::MAX_HEADER;

/// Opaque request handle chosen by the caller.
pub type RequestId = u64;

mod ids {
    pub const MSG_CONTAINER: u32 = 0x73f1f8dc;
    pub const RPC_RESULT: u32 = 0xf35c6d01;
    pub const RPC_ERROR: u32 = 0x2144ca19;
    pub const GZIP_PACKED: u32 = 0x3072cfa1;
    pub const MSGS_ACK: u32 = 0x62d6b459;
    pub const BAD_SERVER_SALT: u32 = 0xedab447b;
    pub const BAD_MSG_NOTIFICATION: u32 = 0xa7eff811;
    pub const NEW_SESSION_CREATED: u32 = 0x9ec20908;
    pub const PONG: u32 = 0x347773c5;
    pub const FUTURE_SALTS: u32 = 0xae500895;
    pub const MSG_DETAILED_INFO: u32 = 0x276d3ec6;
    pub const MSG_NEW_DETAILED_INFO: u32 = 0x809db6df;
    pub const MSG_RESEND_REQ: u32 = 0x7d861a08;
    pub const MSGS_STATE_REQ: u32 = 0xda69fb52;
    pub const MSGS_STATE_INFO: u32 = 0x04deb57d;
    pub const MSGS_ALL_INFO: u32 = 0x8cc0d131;
    pub const DESTROY_SESSION_OK: u32 = 0xe22045fc;
    pub const DESTROY_SESSION_NONE: u32 = 0x62d350c9;
    pub const PING_DELAY_DISCONNECT: u32 = 0xf3427b8c;
    pub const GET_FUTURE_SALTS: u32 = 0xb921bd04;
    pub const RPC_DROP_ANSWER: u32 = 0x58e4a740;
}

/// Messages larger than this go out alone, not in a container.
const CONTAINER_MAX_ITEM: usize = 64 * 1024;
const CONTAINER_MAX_BYTES: usize = 1024 * 1024 - 1024;
const CONTAINER_MAX_MSGS: usize = 1020;
const MAX_ACKS: usize = 1024;
/// Acks wait this long for an outgoing packet to ride on.
pub const ACK_DELAY_MS: u64 = 20;
/// A request older than this is not retransmitted under its old msg_id
/// (the server only remembers 300 s).
const RETRANSMIT_WINDOW_MS: i64 = 240_000;
const DUP_WINDOW: usize = 256;
/// Size of `auth.bindTempAuthKey`: id, perm id, nonce, expires_at, bytes(104).
const BIND_LEN: usize = 4 + 8 + 8 + 4 + 108;

/// Wall-clock and monotonic time, supplied by the caller.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    pub mono_ms: u64,
    pub unix_ms: i64,
}

impl Clock {
    pub fn now() -> Clock {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        let start = *START.get_or_init(std::time::Instant::now);
        let unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        Clock { mono_ms: start.elapsed().as_millis() as u64, unix_ms }
    }
}

/// What the first request of a connection is wrapped in (`invokeWithLayer` +
/// `initConnection`).
#[derive(Debug, Clone)]
pub struct InitParams {
    pub api_id: i32,
    pub device_model: String,
    pub system_version: String,
    pub app_version: String,
    pub system_lang_code: String,
    pub lang_pack: String,
    pub lang_code: String,
    pub layer: i32,
}

impl InitParams {
    /// The same parameters with the device and the user's languages hidden: CDN
    /// datacenters must not receive private data from `initConnection`.
    pub fn for_cdn(&self) -> InitParams {
        InitParams {
            device_model: "n/a".into(),
            system_version: "n/a".into(),
            system_lang_code: "en".into(),
            lang_code: "en".into(),
            ..self.clone()
        }
    }

    /// Serialized prefix: everything of `invokeWithLayer(initConnection(query))` before
    /// the query bytes.
    pub fn prefix(&self) -> Vec<u8> {
        use tl_types::api::functions::{InitConnection, InvokeWithLayer};
        let empty = RawObject(&[]);
        let init = InitConnection::new(
            self.api_id,
            TlBytes(self.device_model.as_bytes()),
            TlBytes(self.system_version.as_bytes()),
            TlBytes(self.app_version.as_bytes()),
            TlBytes(self.system_lang_code.as_bytes()),
            TlBytes(self.lang_pack.as_bytes()),
            TlBytes(self.lang_code.as_bytes()),
            Query(&empty),
        );
        InvokeWithLayer::new(self.layer, Query(&init)).to_vec()
    }
}

/// Output of [`Session::handle_packet`].
#[derive(Debug)]
pub enum Event {
    /// Answer to a request: the TL-encoded result (inflated if it was gzipped).
    Result { req: RequestId, body: Bytes },
    /// `rpc_error` for a request.
    RpcError { req: RequestId, code: i32, message: Bytes },
    /// Anything the server sent on its own (updates), as TL bytes.
    Update(Bytes),
    /// The server started a new session: updates may have been lost; the host should
    /// fetch the difference.
    NewSession { first_msg_id: i64 },
    /// The server salt changed (hosts may cache it to skip one round trip next start).
    Salt(i64),
    /// Round-trip time measured by a ping.
    Pong { rtt_ms: u64 },
    /// PFS: the temporary key is bound to the permanent one; requests now flow.
    Bound,
    /// PFS: `auth.bindTempAuthKey` failed (`code` 0: the server answered boolFalse).
    /// `ENCRYPTED_MESSAGE_INVALID` means the permanent key is unknown to the server.
    BindFailed { code: i32, message: Bytes },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    Decrypt(mcrypto::DecryptError),
    BadPacket,
}

impl core::fmt::Display for SessionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SessionError::Decrypt(e) => write!(f, "{e}"),
            SessionError::BadPacket => f.write_str("malformed packet"),
        }
    }
}

impl std::error::Error for SessionError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Rpc(RequestId),
    Ping {
        ping_id: i64,
    },
    FutureSalts,
    /// Fire-and-forget service message (rpc_drop_answer, msg_resend_req, ...).
    Service,
    /// `auth.bindTempAuthKey`: the body is built at send time, it must carry its own msg_id.
    Bind,
}

/// PFS binding in progress.
struct Bind {
    perm: AuthKey,
    nonce: i64,
    expires_at: i32,
}

struct Pending {
    kind: Kind,
    body: Bytes,
}

struct Sent {
    kind: Kind,
    body: Bytes,
    seqno: i32,
    sent_unix_ms: i64,
    sent_mono_ms: u64,
    /// Container the message last went out in (0: none).
    container: i64,
}

pub struct Session {
    key: AuthKey,
    session_id: i64,
    salt: i64,
    /// (valid_since, valid_until, salt) in server time.
    future_salts: SmallVec<[(i32, i32, i64); 8]>,
    salts_requested_mono: Option<u64>,
    time_offset_ms: i64,
    last_msg_id: i64,
    seq: i32,
    init_prefix: Vec<u8>,
    /// Set once the server answered something in this session: initConnection is done.
    initialized: bool,
    queue: VecDeque<Pending>,
    /// Sent and not answered.
    sent: FxHashMap<i64, Sent>,
    /// Retransmissions waiting for the next packet, under their original msg_id.
    resend: VecDeque<i64>,
    containers: FxHashMap<i64, SmallVec<[i64; 8]>>,
    acks: Vec<i64>,
    first_ack_mono: u64,
    seen: [i64; DUP_WINDOW],
    seen_pos: usize,
    /// Highest msg_id pushed out of `seen`: anything at or below it is a replay or too old
    /// to tell apart from one (as tgnet's `minProcessedMessageId`).
    seen_floor: i64,
    scratch: Vec<i64>,
    /// False while a temporary key waits for `auth.bindTempAuthKey`: API requests stay queued.
    bound: bool,
    bind: Option<Bind>,
}

impl Session {
    pub fn new(key: AuthKey, salt: i64, time_offset_s: i32, init: &InitParams) -> Self {
        Session {
            key,
            session_id: mt_crypto::rand::i64(),
            salt,
            future_salts: SmallVec::new(),
            salts_requested_mono: None,
            time_offset_ms: time_offset_s as i64 * 1000,
            last_msg_id: 0,
            seq: 0,
            init_prefix: init.prefix(),
            initialized: false,
            queue: VecDeque::with_capacity(64),
            sent: FxHashMap::with_capacity_and_hasher(64, Default::default()),
            resend: VecDeque::with_capacity(16),
            containers: FxHashMap::with_capacity_and_hasher(16, Default::default()),
            acks: Vec::with_capacity(64),
            first_ack_mono: 0,
            seen: [0; DUP_WINDOW],
            seen_pos: 0,
            seen_floor: 0,
            scratch: Vec::with_capacity(64),
            bound: true,
            bind: None,
        }
    }

    /// PFS: this session runs on a temporary key; bind it to `perm` before any request.
    /// `expires_at` is the temporary key's expiry (server unix time).
    pub fn start_bind(&mut self, perm: AuthKey, expires_at: i32) {
        self.bound = false;
        self.bind = Some(Bind { perm, nonce: mt_crypto::rand::i64(), expires_at });
        self.queue.retain(|p| p.kind != Kind::Bind);
        self.queue.push_front(Pending { kind: Kind::Bind, body: Bytes::default() });
    }

    #[inline]
    pub fn is_bound(&self) -> bool {
        self.bound
    }

    /// Take every unanswered request with its body (to move them to another session).
    pub fn take_requests(&mut self) -> Vec<(RequestId, Bytes)> {
        let mut sent: Vec<(i64, RequestId, Bytes)> = self
            .sent
            .drain()
            .filter_map(|(id, s)| if let Kind::Rpc(r) = s.kind { Some((id, r, s.body)) } else { None })
            .collect();
        sent.sort_unstable_by_key(|x| x.0);
        let mut out: Vec<(RequestId, Bytes)> = sent.into_iter().map(|(_, r, b)| (r, b)).collect();
        out.extend(
            self.queue.drain(..).filter_map(|p| if let Kind::Rpc(r) = p.kind { Some((r, p.body)) } else { None }),
        );
        self.resend.clear();
        self.containers.clear();
        out
    }

    /// Something in the queue may go out now (API requests wait for the bind).
    fn has_sendable(&self) -> bool {
        if self.bound { !self.queue.is_empty() } else { self.queue.iter().any(|p| !matches!(p.kind, Kind::Rpc(_))) }
    }

    /// `auth.bindTempAuthKey` for the outer message `msg_id` (MTProto 1.0 inner message).
    fn bind_body(&self, msg_id: i64) -> Bytes {
        let b = self.bind.as_ref().expect("bind parameters");
        let mut inner = [0u8; 40];
        inner[..4].copy_from_slice(&0x75a3f765u32.to_le_bytes());
        inner[4..12].copy_from_slice(&b.nonce.to_le_bytes());
        inner[12..20].copy_from_slice(&self.key.id());
        inner[20..28].copy_from_slice(&b.perm.id());
        inner[28..36].copy_from_slice(&self.session_id.to_le_bytes());
        inner[36..40].copy_from_slice(&b.expires_at.to_le_bytes());
        // random salt, random session id, msg_id, seqno 0, length, body; padded to 16
        let mut msg = vec![0u8; HEADER_LEN + 80];
        let d = HEADER_LEN;
        mt_crypto::rand::fill(&mut msg[d..d + 16]);
        msg[d + 16..d + 24].copy_from_slice(&msg_id.to_le_bytes());
        msg[d + 28..d + 32].copy_from_slice(&40u32.to_le_bytes());
        msg[d + 32..d + 72].copy_from_slice(&inner);
        mt_crypto::rand::fill(&mut msg[d + 72..]);
        mcrypto::encrypt_v1(&b.perm, &mut msg, 72);

        let mut out = BufMut::with_capacity(160);
        out.extend_from_slice(&0xcdd42a05u32.to_le_bytes());
        out.extend_from_slice(&b.perm.id());
        out.extend_from_slice(&b.nonce.to_le_bytes());
        out.extend_from_slice(&b.expires_at.to_le_bytes());
        tl_types::rt::write_bytes(&mut out, &msg);
        out.freeze()
    }

    #[inline]
    pub fn auth_key(&self) -> &AuthKey {
        &self.key
    }
    #[inline]
    pub fn salt(&self) -> i64 {
        self.salt
    }
    #[inline]
    pub fn session_id(&self) -> i64 {
        self.session_id
    }
    #[inline]
    pub fn time_offset_s(&self) -> i32 {
        (self.time_offset_ms / 1000) as i32
    }
    /// Requests waiting to be sent or answered.
    pub fn in_flight(&self) -> usize {
        self.queue.iter().filter(|p| matches!(p.kind, Kind::Rpc(_))).count()
            + self.sent.values().filter(|s| matches!(s.kind, Kind::Rpc(_))).count()
    }

    /// Queue a request: `body` is the TL-serialized function.
    pub fn enqueue(&mut self, req: RequestId, body: Bytes) {
        self.queue.push_back(Pending { kind: Kind::Rpc(req), body });
    }

    /// Queue `ping_delay_disconnect`: the server closes the connection if it hears
    /// nothing for `disconnect_delay` seconds.
    pub fn ping(&mut self, clock: Clock, disconnect_delay: i32) {
        let ping_id = clock.mono_ms as i64;
        let mut b = BufMut::with_capacity(16);
        b.extend_from_slice(&ids::PING_DELAY_DISCONNECT.to_le_bytes());
        b.extend_from_slice(&ping_id.to_le_bytes());
        b.extend_from_slice(&disconnect_delay.to_le_bytes());
        self.queue.push_back(Pending { kind: Kind::Ping { ping_id }, body: b.freeze() });
    }

    /// Forget a request. If it was sent, ask the server to drop the answer.
    /// Returns whether the request was known.
    pub fn cancel(&mut self, req: RequestId) -> bool {
        if let Some(i) = self.queue.iter().position(|p| p.kind == Kind::Rpc(req)) {
            self.queue.remove(i);
            return true;
        }
        let msg_id = self.sent.iter().find(|(_, s)| s.kind == Kind::Rpc(req)).map(|(id, _)| *id);
        let Some(msg_id) = msg_id else { return false };
        self.forget(msg_id);
        let mut b = BufMut::with_capacity(12);
        b.extend_from_slice(&ids::RPC_DROP_ANSWER.to_le_bytes());
        b.extend_from_slice(&msg_id.to_le_bytes());
        self.queue.push_back(Pending { kind: Kind::Service, body: b.freeze() });
        true
    }

    /// Drop every request (returns their ids so the caller can fail them).
    pub fn drain_requests(&mut self) -> Vec<RequestId> {
        let mut out: Vec<RequestId> =
            self.queue.drain(..).filter_map(|p| if let Kind::Rpc(r) = p.kind { Some(r) } else { None }).collect();
        out.extend(self.sent.drain().filter_map(|(_, s)| if let Kind::Rpc(r) = s.kind { Some(r) } else { None }));
        self.resend.clear();
        self.containers.clear();
        out
    }

    /// The connection dropped: everything sent and unanswered goes out again on the next
    /// connection, under its old msg_id while the server can still recognise it.
    pub fn on_disconnect(&mut self, clock: Clock) {
        self.acks.clear();
        self.containers.clear();
        self.resend.clear();
        let mut ids: Vec<i64> = self.sent.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            let s = &self.sent[&id];
            match s.kind {
                Kind::Rpc(_) | Kind::Bind if clock.unix_ms - s.sent_unix_ms < RETRANSMIT_WINDOW_MS => {
                    self.resend.push_back(id)
                }
                Kind::Rpc(_) | Kind::Bind => {
                    let s = self.sent.remove(&id).unwrap();
                    self.queue.push_front(Pending { kind: s.kind, body: s.body });
                }
                _ => {
                    self.sent.remove(&id);
                }
            }
        }
        // initConnection must be repeated on a new connection.
        self.initialized = false;
    }

    /// Remove an answered message, and its container record once the container is done.
    fn forget(&mut self, msg_id: i64) -> Option<Sent> {
        let s = self.sent.remove(&msg_id)?;
        if s.container != 0
            && let Some(members) = self.containers.get_mut(&s.container)
        {
            members.retain(|m| *m != msg_id);
            if members.is_empty() {
                self.containers.remove(&s.container);
            }
        }
        Some(s)
    }

    // ----- ids -----

    fn new_msg_id(&mut self, clock: Clock) -> i64 {
        let t = clock.unix_ms + self.time_offset_ms;
        let secs = t.div_euclid(1000);
        let ms = t.rem_euclid(1000);
        let mut id = (secs << 32) | (((ms << 32) / 1000) & !3);
        if id <= self.last_msg_id {
            id = self.last_msg_id + 4;
        }
        self.last_msg_id = id;
        id
    }

    #[inline]
    fn next_seqno(&mut self, content: bool) -> i32 {
        if content {
            let s = self.seq * 2 + 1;
            self.seq += 1;
            s
        } else {
            self.seq * 2
        }
    }

    fn server_time(&self, clock: Clock) -> i32 {
        ((clock.unix_ms + self.time_offset_ms) / 1000) as i32
    }

    // ----- sending -----

    /// Whether [`poll_transmit`](Self::poll_transmit) has something to send now.
    pub fn wants_transmit(&self, clock: Clock) -> bool {
        self.has_sendable()
            || !self.resend.is_empty()
            || (!self.acks.is_empty() && (self.acks.len() >= 16 || clock.mono_ms >= self.first_ack_mono + ACK_DELAY_MS))
    }

    /// When the session next needs [`poll_transmit`](Self::poll_transmit) if nothing
    /// else happens (ack flush), in monotonic ms.
    pub fn next_deadline(&self) -> Option<u64> {
        (!self.acks.is_empty()).then_some(self.first_ack_mono + ACK_DELAY_MS)
    }

    fn maybe_switch_salt(&mut self, clock: Clock) {
        let now = self.server_time(clock);
        // Drop expired salts, adopt the current one.
        self.future_salts.retain(|(_, until, _)| *until > now);
        if let Some(&(_, _, salt)) =
            self.future_salts.iter().find(|(since, until, _)| *since <= now && now < *until - 60)
        {
            self.salt = salt;
        }
        let few = self.future_salts.len() < 2;
        let stale = self.salts_requested_mono.is_none_or(|t| clock.mono_ms > t + 60_000);
        if few && stale && self.initialized {
            self.salts_requested_mono = Some(clock.mono_ms);
            let mut b = BufMut::with_capacity(8);
            b.extend_from_slice(&ids::GET_FUTURE_SALTS.to_le_bytes());
            b.extend_from_slice(&32i32.to_le_bytes());
            self.queue.push_back(Pending { kind: Kind::FutureSalts, body: b.freeze() });
        }
    }

    /// Build the next encrypted packet into `out`: `MAX_HEADER` bytes are reserved for
    /// the transport, followed by `auth_key_id || msg_key || encrypted data`.
    /// Returns `false` (and leaves `out` empty) when there is nothing to send.
    pub fn poll_transmit(&mut self, clock: Clock, out: &mut BufMut) -> bool {
        out.clear();
        if !self.has_sendable() && self.resend.is_empty() && self.acks.is_empty() {
            return false;
        }
        self.maybe_switch_salt(clock);

        // Plaintext header (filled in at the end): salt, session_id, msg_id, seqno, len.
        let base = MAX_HEADER + HEADER_LEN;
        out.resize(base + 32, 0);
        let mut count = 0usize;
        let mut ids_in: SmallVec<[i64; 16]> = SmallVec::new();
        let mut single: Option<(i64, i32)> = None;

        // Messages are written as container items (msg_id, seqno, len, body); with a
        // single message the item header is turned into the packet header.
        let items_start = out.len() + 8; // room for the container header
        out.resize(items_start, 0);

        let mut total = 0usize;
        let fits = |total: usize, len: usize, count: usize| {
            count == 0
                || (len <= CONTAINER_MAX_ITEM && total + len + 16 <= CONTAINER_MAX_BYTES && count < CONTAINER_MAX_MSGS)
        };

        // 1. acks
        if !self.acks.is_empty() {
            let n = self.acks.len().min(MAX_ACKS);
            let len = 8 + 8 * n + 4;
            let msg_id = self.new_msg_id(clock);
            let seqno = self.next_seqno(false);
            self.write_item_header(out, msg_id, seqno, len);
            out.extend_from_slice(&ids::MSGS_ACK.to_le_bytes());
            out.extend_from_slice(&tl_types::rt::ID_VECTOR.to_le_bytes());
            out.extend_from_slice(&(n as i32).to_le_bytes());
            for id in self.acks.drain(..n) {
                out.extend_from_slice(&id.to_le_bytes());
            }
            total += len + 16;
            count += 1;
            single = Some((msg_id, seqno));
        }

        // 2. retransmissions (original msg_id and seqno)
        while let Some(&id) = self.resend.front() {
            let Some(s) = self.sent.get(&id) else {
                self.resend.pop_front();
                continue;
            };
            let wrap = matches!(s.kind, Kind::Rpc(_)) && !self.initialized;
            let len = s.body.len() + if wrap { self.init_prefix.len() } else { 0 };
            if !fits(total, len, count) {
                break;
            }
            self.resend.pop_front();
            let seqno = s.seqno;
            let body = s.body.clone();
            self.write_item_header(out, id, seqno, len);
            if wrap {
                out.extend_from_slice(&self.init_prefix);
            }
            out.extend_from_slice(&body);
            let s = self.sent.get_mut(&id).unwrap();
            s.sent_mono_ms = clock.mono_ms;
            total += len + 16;
            count += 1;
            ids_in.push(id);
            single = Some((id, seqno));
        }

        // 3. new messages (before the bind, only service messages and the bind itself)
        loop {
            let idx = if self.bound {
                0
            } else {
                match self.queue.iter().position(|p| !matches!(p.kind, Kind::Rpc(_))) {
                    Some(i) => i,
                    None => break,
                }
            };
            let Some(p) = self.queue.get(idx) else { break };
            let wrap = matches!(p.kind, Kind::Rpc(_)) && !self.initialized;
            // the bind body has a fixed size; it is built once its msg_id is known
            let body_len = if p.kind == Kind::Bind { BIND_LEN } else { p.body.len() };
            let len = body_len + if wrap { self.init_prefix.len() } else { 0 };
            if !fits(total, len, count) {
                break;
            }
            let mut p = self.queue.remove(idx).unwrap();
            let msg_id = self.new_msg_id(clock);
            let seqno = self.next_seqno(true);
            if p.kind == Kind::Bind {
                p.body = self.bind_body(msg_id);
                debug_assert_eq!(p.body.len(), BIND_LEN);
            }
            self.write_item_header(out, msg_id, seqno, len);
            if wrap {
                out.extend_from_slice(&self.init_prefix);
            }
            out.extend_from_slice(&p.body);
            total += len + 16;
            count += 1;
            single = Some((msg_id, seqno));
            if p.kind != Kind::Service {
                ids_in.push(msg_id);
                self.sent.insert(
                    msg_id,
                    Sent {
                        kind: p.kind,
                        body: p.body,
                        seqno,
                        sent_unix_ms: clock.unix_ms,
                        sent_mono_ms: clock.mono_ms,
                        container: 0,
                    },
                );
            }
        }

        if count == 0 {
            out.clear();
            return false;
        }
        let (msg_id, seqno) = if count == 1 {
            // A lone message needs no container: move its body over the container and
            // item headers, right after the packet header.
            let (id, seq) = single.unwrap();
            out.copy_within(items_start + 16.., base + 32);
            let new_len = out.len() - (items_start + 16 - (base + 32));
            out.truncate(new_len);
            (id, seq)
        } else {
            let cid = self.new_msg_id(clock);
            let seq = self.next_seqno(false);
            out[items_start - 8..items_start - 4].copy_from_slice(&ids::MSG_CONTAINER.to_le_bytes());
            out[items_start - 4..items_start].copy_from_slice(&(count as i32).to_le_bytes());
            for id in &ids_in {
                if let Some(s) = self.sent.get_mut(id) {
                    s.container = cid;
                }
            }
            self.containers.insert(cid, ids_in.iter().copied().collect());
            (cid, seq)
        };

        let body_len = out.len() - (base + 32);
        out[base..base + 8].copy_from_slice(&self.salt.to_le_bytes());
        out[base + 8..base + 16].copy_from_slice(&self.session_id.to_le_bytes());
        out[base + 16..base + 24].copy_from_slice(&msg_id.to_le_bytes());
        out[base + 24..base + 28].copy_from_slice(&seqno.to_le_bytes());
        out[base + 28..base + 32].copy_from_slice(&(body_len as u32).to_le_bytes());

        // Padding: 12..1024 bytes, total a multiple of 16; a little random extra hides sizes.
        let plain_len = out.len() - base;
        let mut pad = 12 + (16 - (plain_len + 12) % 16) % 16;
        if plain_len < 4096 {
            pad += 16 * mt_crypto::rand::below(4) as usize;
        }
        let start = out.len();
        out.resize(start + pad, 0);
        mt_crypto::rand::fill(&mut out[start..]);

        mcrypto::encrypt(&self.key, Side::Client, &mut out[MAX_HEADER..]);
        true
    }

    #[inline]
    fn write_item_header(&self, out: &mut Vec<u8>, msg_id: i64, seqno: i32, len: usize) {
        out.extend_from_slice(&msg_id.to_le_bytes());
        out.extend_from_slice(&seqno.to_le_bytes());
        out.extend_from_slice(&(len as u32).to_le_bytes());
    }

    // ----- receiving -----

    /// Decrypt and process one packet. `packet` holds the transport payload in
    /// `range` (`auth_key_id || msg_key || data`, plus any transport padding).
    pub fn handle_packet(
        &mut self,
        clock: Clock,
        mut packet: BufMut,
        range: Range<usize>,
        events: &mut Vec<Event>,
    ) -> Result<(), SessionError> {
        let (start, mut end) = (range.start, range.end);
        // Padded transports append 0..15 bytes: trim to a whole number of blocks.
        end = start + HEADER_LEN + (end - start).saturating_sub(HEADER_LEN) / 16 * 16;
        let plain_len = {
            let plain =
                mcrypto::decrypt(&self.key, Side::Server, &mut packet[start..end]).map_err(SessionError::Decrypt)?;
            if plain.len() < 32 {
                return Err(SessionError::BadPacket);
            }
            let session_id = i64::from_le_bytes(plain[8..16].try_into().unwrap());
            if session_id != self.session_id {
                return Ok(()); // stale packet of an earlier session
            }
            let len = u32::from_le_bytes(plain[28..32].try_into().unwrap()) as usize;
            let pad = plain.len().checked_sub(32 + len).ok_or(SessionError::BadPacket)?;
            if !len.is_multiple_of(4) || !(12..=1024).contains(&pad) {
                return Err(SessionError::BadPacket);
            }
            len
        };
        let p = start + HEADER_LEN;
        let msg_id = i64::from_le_bytes(packet[p + 16..p + 24].try_into().unwrap());
        let seqno = i32::from_le_bytes(packet[p + 24..p + 28].try_into().unwrap());
        let bytes = packet.freeze();
        let body = bytes.slice(p + 32..p + 32 + plain_len);
        self.initialized = true;
        self.process(clock, msg_id, seqno, body, events, 0)
    }

    fn is_duplicate(&mut self, msg_id: i64) -> bool {
        if msg_id <= self.seen_floor || self.seen.contains(&msg_id) {
            return true;
        }
        self.seen_floor = self.seen_floor.max(self.seen[self.seen_pos]);
        self.seen[self.seen_pos] = msg_id;
        self.seen_pos = (self.seen_pos + 1) % DUP_WINDOW;
        false
    }

    fn process(
        &mut self,
        clock: Clock,
        msg_id: i64,
        seqno: i32,
        body: Bytes,
        events: &mut Vec<Event>,
        depth: u8,
    ) -> Result<(), SessionError> {
        if msg_id & 1 == 0 {
            return Err(SessionError::BadPacket); // server ids are odd
        }
        if seqno & 1 == 1 {
            if self.acks.is_empty() {
                self.first_ack_mono = clock.mono_ms;
            }
            if self.acks.len() < MAX_ACKS * 4 {
                self.acks.push(msg_id);
            }
        }
        if self.is_duplicate(msg_id) {
            return Ok(());
        }
        let b = &body[..];
        let id = rd_u32(b, 0)?;
        match id {
            ids::MSG_CONTAINER if depth == 0 => {
                let n = rd_i32(b, 4)? as usize;
                let mut off = 8;
                for _ in 0..n {
                    let mid = rd_i64(b, off)?;
                    let seq = rd_i32(b, off + 8)?;
                    let len = rd_i32(b, off + 12)? as usize;
                    let s = off + 16;
                    if s > b.len() || len > b.len() - s {
                        return Err(SessionError::BadPacket);
                    }
                    self.process(clock, mid, seq, body.slice(s..s + len), events, depth + 1)?;
                    off = s + len;
                }
            }
            ids::RPC_RESULT => {
                let req_msg_id = rd_i64(b, 4)?;
                let result = body.slice(12..b.len());
                self.on_rpc_result(clock, req_msg_id, result, events)?;
            }
            ids::GZIP_PACKED => {
                let inflated = inflate(&body, 4)?;
                return self.process_unacked(clock, msg_id, inflated, events, depth);
            }
            ids::MSGS_ACK => {}
            ids::BAD_SERVER_SALT => {
                let bad_id = rd_i64(b, 4)?;
                self.salt = rd_i64(b, 20)?;
                self.future_salts.clear();
                events.push(Event::Salt(self.salt));
                self.retransmit(bad_id, false, clock);
            }
            ids::BAD_MSG_NOTIFICATION => {
                let bad_id = rd_i64(b, 4)?;
                let code = rd_i32(b, 16)?;
                match code {
                    16 | 17 => {
                        // msg_id too low / high: take the server's clock from its msg_id.
                        let server_ms = (msg_id >> 32) * 1000 + (((msg_id & 0xffff_ffff) * 1000) >> 32);
                        self.time_offset_ms = server_ms - clock.unix_ms;
                        self.last_msg_id = 0;
                        self.retransmit(bad_id, true, clock);
                    }
                    32 | 33 => {
                        // seqno too low / high: start over with a fresh session.
                        self.reset_session(clock);
                    }
                    _ => self.retransmit(bad_id, true, clock),
                }
            }
            ids::NEW_SESSION_CREATED => {
                let first = rd_i64(b, 4)?;
                self.salt = rd_i64(b, 20)?;
                events.push(Event::Salt(self.salt));
                events.push(Event::NewSession { first_msg_id: first });
            }
            ids::PONG => {
                let req = rd_i64(b, 4)?;
                if let Some(s) = self.forget(req) {
                    events.push(Event::Pong { rtt_ms: clock.mono_ms.saturating_sub(s.sent_mono_ms) });
                }
            }
            ids::FUTURE_SALTS => self.on_future_salts(b)?,
            ids::MSG_DETAILED_INFO | ids::MSG_NEW_DETAILED_INFO => {
                let (req, answer) = if id == ids::MSG_DETAILED_INFO {
                    (Some(rd_i64(b, 4)?), rd_i64(b, 12)?)
                } else {
                    (None, rd_i64(b, 4)?)
                };
                let waiting = req.is_none_or(|r| self.sent.contains_key(&r));
                if waiting && !self.seen.contains(&answer) {
                    // We lost the answer: ask for it again.
                    let mut q = BufMut::with_capacity(20);
                    q.extend_from_slice(&ids::MSG_RESEND_REQ.to_le_bytes());
                    q.extend_from_slice(&tl_types::rt::ID_VECTOR.to_le_bytes());
                    q.extend_from_slice(&1i32.to_le_bytes());
                    q.extend_from_slice(&answer.to_le_bytes());
                    self.queue.push_back(Pending { kind: Kind::Service, body: q.freeze() });
                } else {
                    if self.acks.is_empty() {
                        self.first_ack_mono = clock.mono_ms;
                    }
                    self.acks.push(answer);
                }
            }
            ids::MSG_RESEND_REQ => {
                let n = rd_i32(b, 8)? as usize;
                for i in 0..n {
                    let id = rd_i64(b, 12 + 8 * i)?;
                    if self.sent.contains_key(&id) {
                        self.resend.push_back(id);
                    }
                }
            }
            ids::MSGS_STATE_REQ | ids::MSGS_STATE_INFO | ids::MSGS_ALL_INFO => {}
            ids::DESTROY_SESSION_OK | ids::DESTROY_SESSION_NONE => {}
            _ => events.push(Event::Update(body)),
        }
        Ok(())
    }

    /// Process inflated content of a top-level `gzip_packed` (already acked).
    fn process_unacked(
        &mut self,
        clock: Clock,
        msg_id: i64,
        body: Bytes,
        events: &mut Vec<Event>,
        depth: u8,
    ) -> Result<(), SessionError> {
        // Remove from the duplicate window so `process` does not drop it, and pass an
        // even seqno so it is not acked twice.
        if let Some(i) = self.seen.iter().position(|&s| s == msg_id) {
            self.seen[i] = 0;
        }
        self.process(clock, msg_id, 0, body, events, depth + 1)
    }

    fn on_rpc_result(
        &mut self,
        _clock: Clock,
        req_msg_id: i64,
        mut result: Bytes,
        events: &mut Vec<Event>,
    ) -> Result<(), SessionError> {
        if rd_u32(&result, 0)? == ids::GZIP_PACKED {
            result = inflate(&result, 4)?;
        }
        let Some(s) = self.forget(req_msg_id) else { return Ok(()) };
        match s.kind {
            Kind::Rpc(req) => {
                if rd_u32(&result, 0)? == ids::RPC_ERROR {
                    let code = rd_i32(&result, 4)?;
                    let mut r = tl_types::Reader::new(&result[8..]);
                    let msg = r.bytes().map_err(|_| SessionError::BadPacket)?;
                    let off = 8 + (msg.as_ptr() as usize - result[8..].as_ptr() as usize);
                    let message = result.slice(off..off + msg.len());
                    events.push(Event::RpcError { req, code, message });
                } else {
                    events.push(Event::Result { req, body: result });
                }
            }
            Kind::FutureSalts => {
                if rd_u32(&result, 0)? == ids::FUTURE_SALTS {
                    self.on_future_salts(&result)?;
                }
            }
            Kind::Bind => {
                let id = rd_u32(&result, 0)?;
                if id == 0x997275b5 {
                    self.bound = true;
                    self.bind = None;
                    // initConnection goes with the first request on the bound key.
                    self.initialized = false;
                    events.push(Event::Bound);
                } else if id == ids::RPC_ERROR {
                    let code = rd_i32(&result, 4)?;
                    let mut r = tl_types::Reader::new(&result[8..]);
                    let msg = r.bytes().map_err(|_| SessionError::BadPacket)?;
                    let off = 8 + (msg.as_ptr() as usize - result[8..].as_ptr() as usize);
                    events.push(Event::BindFailed { code, message: result.slice(off..off + msg.len()) });
                } else {
                    events.push(Event::BindFailed { code: 0, message: Bytes::default() });
                }
            }
            Kind::Ping { .. } | Kind::Service => {}
        }
        Ok(())
    }

    fn on_future_salts(&mut self, b: &[u8]) -> Result<(), SessionError> {
        // future_salts req_msg_id:long now:int salts:vector<future_salt> (bare items)
        let req = rd_i64(b, 4)?;
        self.forget(req);
        let n = rd_i32(b, 16)? as usize;
        self.future_salts.clear();
        for i in 0..n.min(64) {
            let o = 20 + 16 * i;
            self.future_salts.push((rd_i32(b, o)?, rd_i32(b, o + 4)?, rd_i64(b, o + 8)?));
        }
        Ok(())
    }

    /// Send a message (or every message of a container) again. With `new_id` it gets a
    /// fresh msg_id and seqno; otherwise the original ones.
    fn retransmit(&mut self, bad_id: i64, new_id: bool, _clock: Clock) {
        self.scratch.clear();
        if let Some(members) = self.containers.remove(&bad_id) {
            self.scratch.extend(members);
        } else {
            self.scratch.push(bad_id);
        }
        let mut list = std::mem::take(&mut self.scratch);
        for id in list.drain(..) {
            if new_id {
                if let Some(s) = self.forget(id) {
                    self.queue.push_front(Pending { kind: s.kind, body: s.body });
                }
            } else if self.sent.contains_key(&id) {
                self.resend.push_back(id);
            }
        }
        self.scratch = list;
    }

    fn reset_session(&mut self, _clock: Clock) {
        self.session_id = mt_crypto::rand::i64();
        self.seq = 0;
        self.initialized = false;
        self.containers.clear();
        self.resend.clear();
        let mut ids: Vec<i64> = self.sent.keys().copied().collect();
        ids.sort_unstable_by(|a, b| b.cmp(a));
        for id in ids {
            let s = self.sent.remove(&id).unwrap();
            if matches!(s.kind, Kind::Rpc(_) | Kind::Bind) {
                self.queue.push_front(Pending { kind: s.kind, body: s.body });
            }
        }
    }
}

fn inflate(body: &Bytes, off: usize) -> Result<Bytes, SessionError> {
    let packed = tl_types::Reader::new(&body[off..]).bytes().map_err(|_| SessionError::BadPacket)?;
    gzip::gunzip(packed).map(BufMut::freeze).ok_or(SessionError::BadPacket)
}

#[inline]
fn rd_u32(b: &[u8], o: usize) -> Result<u32, SessionError> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap())).ok_or(SessionError::BadPacket)
}
#[inline]
fn rd_i32(b: &[u8], o: usize) -> Result<i32, SessionError> {
    rd_u32(b, o).map(|v| v as i32)
}
#[inline]
fn rd_i64(b: &[u8], o: usize) -> Result<i64, SessionError> {
    b.get(o..o + 8).map(|s| i64::from_le_bytes(s.try_into().unwrap())).ok_or(SessionError::BadPacket)
}

/// Write an unencrypted message (key exchange) after `MAX_HEADER` reserved bytes.
pub fn write_plain(out: &mut Vec<u8>, msg_id: i64, body: &[u8]) {
    out.clear();
    out.resize(MAX_HEADER, 0);
    out.extend_from_slice(&0i64.to_le_bytes());
    out.extend_from_slice(&msg_id.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
}

/// Body of an unencrypted message (`auth_key_id == 0`).
pub fn parse_plain(payload: &[u8]) -> Option<&[u8]> {
    if payload.len() < 20 || payload[..8] != [0; 8] {
        return None;
    }
    let len = u32::from_le_bytes(payload[16..20].try_into().unwrap()) as usize;
    payload.get(20..20 + len)
}

/// Msg id for unencrypted messages (no session yet).
pub fn plain_msg_id(clock: Clock, time_offset_s: i32, last: &mut i64) -> i64 {
    let t = clock.unix_ms + time_offset_s as i64 * 1000;
    let mut id = (t.div_euclid(1000) << 32) | (((t.rem_euclid(1000) << 32) / 1000) & !3);
    if id <= *last {
        id = *last + 4;
    }
    *last = id;
    id
}

#[cfg(test)]
mod tests;
