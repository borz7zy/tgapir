//! One connection to a datacenter: socket, transport, key exchange and session.
//!
//! The session outlives the socket: on reconnect, unanswered requests are sent again
//! under their original msg_ids.

use std::collections::VecDeque;
use std::io::{self, IoSlice, Read, Write};
use std::net::SocketAddr;

use mio::net::TcpStream;
use mio::{Interest, Registry, Token};
use mt_proto::faketls::{FakeTls, TlsError};
use mt_proto::handshake::Step;
use mt_proto::session::{parse_plain, plain_msg_id, write_plain};
use mt_proto::{
    BufMut, Bytes, Event, Handshake, KeyKind, RequestId, Session, Transport, TransportConfig, TransportError,
};

use crate::keys::{KeyInfo, Lookup};
use crate::socks::Socks5;
use crate::worker::{Addr, Ctx};
use crate::{ConnKind, ConnState, FailReason, NetEvent};

const CONNECT_TIMEOUT_MS: u64 = 10_000;
/// Happy eyeballs: start the next address after this long without an answer.
const RACE_DELAY_MS: u64 = 300;
/// A connection that stayed ready this long counts as healthy: the next failure retries at once.
const STABLE_MS: u64 = 5_000;
/// Connection attempts in flight at once.
pub(crate) const RACERS: usize = 3;
const HANDSHAKE_TIMEOUT_MS: u64 = 20_000;
/// Lifetime of PFS temporary keys (as the official apps).
const TEMP_KEY_TTL_S: i32 = 24 * 60 * 60;
/// Renew a temporary key this long before it expires.
const TEMP_KEY_RENEW_S: i32 = 5 * 60;
const PING_INTERVAL_MS: u64 = 30_000;
/// The server is asked to drop the connection after this much silence.
const PING_DISCONNECT_S: i32 = 75;
/// No byte from the server for this long: the connection is dead.
const READ_TIMEOUT_MS: u64 = 45_000;
/// Download/upload connections close after this long without requests.
const IDLE_CLOSE_MS: u64 = 60_000;
const STAGING: usize = 64 * 1024;
/// Raw (still record-wrapped) input buffer for fake-TLS connections.
const TLS_RAW: usize = 20 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// No socket and nothing to do.
    Idle,
    Connecting {
        deadline: u64,
    },
    Handshaking {
        deadline: u64,
    },
    /// Connected; another thread is creating the datacenter's key.
    WaitKey,
    /// PFS: session on a fresh temporary key, waiting for `auth.bindTempAuthKey`.
    Binding {
        deadline: u64,
    },
    Ready,
    /// Backing off until `until`.
    Waiting {
        until: u64,
    },
}

/// Fake-TLS layer of a connection through an `ee` MTProxy.
struct Tls {
    tls: FakeTls,
    /// The server hello was verified; the obfuscated stream runs inside records.
    ready: bool,
    /// Received bytes not yet unwrapped: `raw[start..end]`.
    raw: Box<[u8]>,
    start: usize,
    end: usize,
    /// Record-wrapped output, written before anything in `wq`.
    out: VecDeque<(BufMut, usize)>,
}

/// A frame larger than the staging buffer, read straight into its own buffer.
struct BigFrame {
    buf: BufMut,
    filled: usize,
}

pub(crate) struct Conn {
    pub dc: i32,
    pub kind: ConnKind,
    pub token: Token,
    pub state: State,
    sock: Option<TcpStream>,
    /// Connects in flight (happy eyeballs), with their address index; slot `i` uses
    /// token `base + 1 + i`. The first to connect becomes `sock` (token `base`).
    racers: [Option<(TcpStream, usize)>; RACERS],
    /// Addresses tried in the current round, and when to start the next one.
    race_tried: usize,
    race_next: u64,
    /// The TCP connect finished (the fake-TLS hello may still be in progress).
    tcp_up: bool,
    /// Transport settings of the address being used.
    tcfg: TransportConfig,
    /// Connected to a media-only address (or a transfer through an MTProxy).
    media: bool,
    /// The session's temporary key was made for a media address.
    session_media: bool,
    /// The datacenter is a CDN: permanent key only, anonymous init, no updates.
    cdn: bool,
    tls: Option<Tls>,
    /// SOCKS5 handshake in progress (before TLS / transport).
    socks: Option<Socks5>,
    transport: Option<Transport>,
    pub session: Option<Session>,
    hs: Option<Handshake>,
    /// The handshake in progress creates a PFS temporary key.
    hs_temp: bool,
    /// PFS: the permanent key the temporary keys are bound to.
    perm: Option<KeyInfo>,
    /// PFS: expiry of the current temporary key (server unix time; 0 without PFS).
    temp_expires: i32,
    hs_last_id: i64,
    owns_key_creation: bool,
    /// Requests that arrived before there was a session.
    waiting: VecDeque<(RequestId, Bytes)>,
    /// Decrypted input not yet cut into frames: `rbuf[..rlen]`.
    rbuf: Box<[u8]>,
    rlen: usize,
    big: Option<BigFrame>,
    wq: VecDeque<(BufMut, usize)>,
    addr_idx: usize,
    attempts: u32,
    /// When the connection last became ready (monotonic ms).
    ready_since: u64,
    last_recv: u64,
    last_ping: u64,
    last_activity: u64,
}

impl Conn {
    pub fn new(dc: i32, kind: ConnKind, token: Token) -> Self {
        Conn {
            dc,
            kind,
            token,
            state: State::Idle,
            sock: None,
            racers: [None, None, None],
            race_tried: 0,
            race_next: 0,
            tcp_up: false,
            tcfg: TransportConfig::default(),
            media: false,
            session_media: false,
            cdn: false,
            tls: None,
            socks: None,
            transport: None,
            session: None,
            hs: None,
            hs_temp: false,
            perm: None,
            temp_expires: 0,
            hs_last_id: 0,
            owns_key_creation: false,
            waiting: VecDeque::new(),
            rbuf: vec![0u8; STAGING].into_boxed_slice(),
            rlen: 0,
            big: None,
            wq: VecDeque::with_capacity(8),
            addr_idx: 0,
            attempts: 0,
            ready_since: 0,
            last_recv: 0,
            last_ping: 0,
            last_activity: 0,
        }
    }

    fn has_work(&self) -> bool {
        !self.waiting.is_empty() || self.session.as_ref().is_some_and(|s| s.in_flight() > 0)
    }

    /// Main connections stay up while the network is available (for updates).
    fn wants_connection(&self) -> bool {
        self.kind == ConnKind::Main || self.has_work()
    }

    pub fn enqueue(&mut self, ctx: &mut Ctx, req: RequestId, body: Bytes) {
        self.last_activity = ctx.clock.mono_ms;
        match &mut self.session {
            Some(s) => s.enqueue(req, body),
            None => self.waiting.push_back((req, body)),
        }
        if self.state == State::Idle && ctx.online() {
            self.open(ctx);
        } else if self.state == State::Ready {
            self.flush(ctx);
        }
    }

    pub fn cancel(&mut self, ctx: &mut Ctx, req: RequestId) -> bool {
        if let Some(i) = self.waiting.iter().position(|(r, _)| *r == req) {
            self.waiting.remove(i);
            return true;
        }
        let found = self.session.as_mut().is_some_and(|s| s.cancel(req));
        if found && self.state == State::Ready {
            self.flush(ctx);
        }
        found
    }

    pub fn fail_all(&mut self, ctx: &mut Ctx, reason: FailReason) {
        let mut reqs: Vec<RequestId> = self.waiting.drain(..).map(|(r, _)| r).collect();
        if let Some(s) = &mut self.session {
            reqs.extend(s.drain_requests());
        }
        for req in reqs {
            ctx.emit(NetEvent::Failed { req, reason });
        }
    }

    fn set_state(&mut self, ctx: &mut Ctx, st: State) {
        let old = self.state;
        self.state = st;
        let public = |s: State| match s {
            State::Idle => ConnState::Closed,
            State::Connecting { .. } => ConnState::Connecting,
            State::Handshaking { .. } | State::WaitKey | State::Binding { .. } => ConnState::Handshaking,
            State::Ready => ConnState::Ready,
            State::Waiting { .. } => ConnState::Waiting,
        };
        if public(old) != public(st) {
            ctx.emit(NetEvent::State { dc: self.dc, kind: self.kind, state: public(st) });
        }
    }

    // ----- connect -----

    pub fn open(&mut self, ctx: &mut Ctx) {
        if ctx.addresses(self.dc, self.kind).is_empty() {
            self.fail_all(ctx, FailReason::NoSuchDc);
            self.set_state(ctx, State::Idle);
            return;
        }
        self.race_tried = 0;
        let deadline = ctx.clock.mono_ms + CONNECT_TIMEOUT_MS;
        self.set_state(ctx, State::Connecting { deadline });
        self.race_next_address(ctx);
    }

    /// Start a connect to the next untried address, if there is one and a free slot.
    /// Fails the connection when nothing is left in flight.
    fn race_next_address(&mut self, ctx: &mut Ctx) {
        let addrs = ctx.addresses(self.dc, self.kind);
        // through SOCKS5 every attempt goes to the same server: no racing
        let limit = if ctx.socks().is_some() { 1 } else { addrs.len().min(8) };
        while self.race_tried < limit {
            let Some(slot) = self.racers.iter().position(Option::is_none) else { break };
            let idx = (self.addr_idx + self.race_tried) % addrs.len();
            self.race_tried += 1;
            let addr = ctx.socks().map_or(addrs[idx].addr, |(a, _)| a);
            let Ok(mut sock) = connect(addr) else { continue };
            let token = Token(self.token.0 + 1 + slot);
            if ctx.registry.register(&mut sock, token, Interest::READABLE | Interest::WRITABLE).is_err() {
                continue;
            }
            self.racers[slot] = Some((sock, idx));
            self.race_next = ctx.clock.mono_ms + RACE_DELAY_MS;
            return;
        }
        if self.racers.iter().all(Option::is_none) {
            self.fail_connection(ctx);
        }
    }

    /// An event on a racing connect.
    fn on_race_event(&mut self, ctx: &mut Ctx, slot: usize) {
        let Some((sock, _)) = &self.racers[slot] else { return };
        let failed = match sock.take_error() {
            Ok(Some(_)) | Err(_) => true,
            Ok(None) => match sock.peer_addr() {
                Ok(_) => false,
                Err(e) if e.kind() == io::ErrorKind::NotConnected => return, // still connecting
                Err(_) => true,
            },
        };
        let (mut sock, idx) = self.racers[slot].take().unwrap();
        if failed {
            let _ = ctx.registry.deregister(&mut sock);
            self.race_next_address(ctx);
            return;
        }
        // The winner: drop the others, move it to the connection's own token.
        for r in &mut self.racers {
            if let Some((mut s, _)) = r.take() {
                let _ = ctx.registry.deregister(&mut s);
            }
        }
        if ctx.registry.reregister(&mut sock, self.token, Interest::READABLE | Interest::WRITABLE).is_err() {
            let _ = ctx.registry.deregister(&mut sock);
            return self.fail_connection(ctx);
        }
        let _ = sock.set_nodelay(true);
        let addrs = ctx.addresses(self.dc, self.kind);
        let Some(Addr { addr: target, transport, media }) = addrs.get(idx).cloned() else {
            return self.fail_connection(ctx);
        };
        self.addr_idx = idx;
        self.tcfg = transport;
        self.media = media;
        // A PFS temporary key is tied to the kind of address it was made for.
        if self.perm.is_some() && self.session.is_some() && self.session_media != media {
            let mut s = self.session.take().unwrap();
            let mut reqs = s.take_requests();
            reqs.extend(self.waiting.drain(..));
            self.waiting = reqs.into();
            self.temp_expires = 0;
        }
        self.sock = Some(sock);
        match ctx.socks() {
            Some((_, auth)) => {
                self.tcp_up = true;
                let mut out = BufMut::with_capacity(64);
                self.socks = Some(Socks5::start(target, auth, &mut out));
                self.wq.push_back((out, 0));
                self.write_out(ctx);
            }
            None => self.on_tcp_connected(ctx),
        }
    }

    /// TCP is up: start the fake-TLS hello, or go straight to the transport.
    fn on_tcp_connected(&mut self, ctx: &mut Ctx) {
        self.tcp_up = true;
        if let (Some(domain), Some(secret)) = (&self.tcfg.tls_domain, &self.tcfg.secret) {
            let mut hello = BufMut::with_capacity(2048);
            let tls = FakeTls::start(secret, domain, (ctx.clock.unix_ms / 1000) as i32, &mut hello);
            let mut out = VecDeque::with_capacity(8);
            out.push_back((hello, 0));
            self.tls =
                Some(Tls { tls, ready: false, raw: vec![0u8; TLS_RAW].into_boxed_slice(), start: 0, end: 0, out });
            self.write_out(ctx);
        } else {
            self.on_connected(ctx);
        }
    }

    fn on_connected(&mut self, ctx: &mut Ctx) {
        self.cdn = ctx.is_cdn(self.dc);
        let tcfg = &self.tcfg;
        let mut opening = BufMut::with_capacity(64);
        let dc_tag = if self.media { -self.dc } else { self.dc } as i16;
        let dc_tag = if ctx.test { dc_tag.signum() * (10000 + dc_tag.abs()) } else { dc_tag };
        self.transport = Some(Transport::new(tcfg, dc_tag, &mut opening));
        self.wq.push_back((opening, 0));
        self.last_recv = ctx.clock.mono_ms;
        self.last_ping = ctx.clock.mono_ms;
        self.rlen = 0;
        self.big = None;

        if let Some(s) = &self.session {
            if s.is_bound() {
                self.become_ready(ctx);
            } else {
                // disconnected while binding: the bind goes out again
                let deadline = ctx.clock.mono_ms + HANDSHAKE_TIMEOUT_MS;
                self.set_state(ctx, State::Binding { deadline });
                self.flush(ctx);
            }
            return;
        }
        match ctx.shared.keys.lookup(self.dc, ctx.worker) {
            Lookup::Ready(k) => self.with_perm_key(ctx, k),
            Lookup::Create => {
                self.owns_key_creation = true;
                self.start_handshake(ctx, false);
            }
            Lookup::Wait => self.set_state(ctx, State::WaitKey),
        }
        self.write_out(ctx);
    }

    /// The permanent key is known: use it, or (PFS) create a temporary key to bind to it.
    /// CDN datacenters know no account, so there is nothing to bind to.
    fn with_perm_key(&mut self, ctx: &mut Ctx, k: KeyInfo) {
        if ctx.pfs && !self.cdn {
            self.perm = Some(k);
            self.start_handshake(ctx, true);
        } else {
            self.make_session(ctx, k);
            self.become_ready(ctx);
        }
    }

    /// PFS: replace the temporary key (expiring, forgotten by the server, or failed to
    /// bind). Unanswered requests move to the next session.
    fn renew_temp_key(&mut self, ctx: &mut Ctx) {
        if let Some(mut s) = self.session.take() {
            let mut reqs = s.take_requests();
            reqs.extend(self.waiting.drain(..));
            self.waiting = reqs.into();
        }
        self.temp_expires = 0;
        if self.sock.is_some() && self.transport.is_some() && self.perm.is_some() {
            self.start_handshake(ctx, true);
            self.write_out(ctx);
        } else {
            self.fail_connection(ctx);
        }
    }

    fn start_handshake(&mut self, ctx: &mut Ctx, temp: bool) {
        let kind = if temp { KeyKind::Temporary { expires_in: TEMP_KEY_TTL_S } } else { KeyKind::Permanent };
        self.hs_temp = temp;
        let hs = Handshake::new(self.dc, ctx.test, self.media, kind).with_rsa_keys(ctx.rsa_keys.clone());
        let body = hs.start();
        self.hs = Some(hs);
        self.send_plain(ctx, &body);
        let deadline = ctx.clock.mono_ms + HANDSHAKE_TIMEOUT_MS;
        self.set_state(ctx, State::Handshaking { deadline });
    }

    fn send_plain(&mut self, ctx: &mut Ctx, body: &[u8]) {
        let mut out = BufMut::with_capacity(body.len() + 64);
        write_plain(&mut out, plain_msg_id(ctx.clock, 0, &mut self.hs_last_id), body);
        let t = self.transport.as_mut().unwrap();
        let start = t.seal(&mut out);
        self.wq.push_back((out, start));
    }

    fn make_session(&mut self, ctx: &mut Ctx, k: KeyInfo) {
        let init = if self.cdn { &ctx.init_cdn } else { &ctx.init };
        let mut s = Session::new(k.key, k.salt, k.time_offset, init);
        for (req, body) in self.waiting.drain(..) {
            s.enqueue(req, body);
        }
        self.session = Some(s);
    }

    fn become_ready(&mut self, ctx: &mut Ctx) {
        // `attempts` is not reset here: a server that drops every connection right after it
        // comes up would otherwise be redialed without any delay.
        self.ready_since = ctx.clock.mono_ms;
        self.set_state(ctx, State::Ready);
        self.flush(ctx);
    }

    /// Another thread finished (or dropped) the key of our datacenter.
    pub fn on_key_changed(&mut self, ctx: &mut Ctx) {
        if self.state != State::WaitKey {
            return;
        }
        match ctx.shared.keys.lookup(self.dc, ctx.worker) {
            Lookup::Ready(k) => {
                self.with_perm_key(ctx, k);
                self.write_out(ctx);
            }
            Lookup::Create => {
                self.owns_key_creation = true;
                self.start_handshake(ctx, false);
                self.write_out(ctx);
            }
            Lookup::Wait => {}
        }
    }

    // ----- teardown -----

    fn close_socket(&mut self, ctx: &mut Ctx) {
        if let Some(mut s) = self.sock.take() {
            let _ = ctx.registry.deregister(&mut s);
        }
        for r in &mut self.racers {
            if let Some((mut s, _)) = r.take() {
                let _ = ctx.registry.deregister(&mut s);
            }
        }
        self.transport = None;
        self.tcp_up = false;
        self.tls = None;
        self.socks = None;
        self.wq.clear();
        self.rlen = 0;
        self.big = None;
        if let Some(s) = &mut self.session {
            s.on_disconnect(ctx.clock);
        }
        if self.hs.take().is_some() && self.owns_key_creation {
            ctx.shared.keys.abandon(self.dc, ctx.worker);
            ctx.key_changed(self.dc);
        }
        self.owns_key_creation = false;
    }

    /// The connection failed: back off and try the next address.
    fn fail_connection(&mut self, ctx: &mut Ctx) {
        // Only a connection that stayed up for a while resets the backoff.
        if self.state == State::Ready && ctx.clock.mono_ms.saturating_sub(self.ready_since) >= STABLE_MS {
            self.attempts = 0;
        }
        self.close_socket(ctx);
        self.addr_idx += 1;
        self.attempts += 1;
        // 0, 0.5, 1, 2, 4, 8, 16 s (capped), plus jitter.
        let base = if self.attempts <= 1 { 0 } else { (250u64 << self.attempts.min(7)).min(16_000) };
        let jitter = if base > 0 { mt_crypto::rand::below(base as u32 / 4 + 1) as u64 } else { 0 };
        let until = ctx.clock.mono_ms + base + jitter;
        self.set_state(ctx, State::Waiting { until });
    }

    /// Close without retrying (network gone, paused, idle).
    pub fn close(&mut self, ctx: &mut Ctx) {
        self.close_socket(ctx);
        self.set_state(ctx, State::Idle);
    }

    fn on_auth_key_invalid(&mut self, ctx: &mut Ctx) {
        let id = match &self.perm {
            Some(p) => Some(p.key.id_u64()),
            None => self.session.as_ref().map(|s| s.auth_key().id_u64()),
        };
        if self.cdn {
            // A CDN drops keys at will and knows no account: make a new key and send the
            // unanswered requests again instead of failing them.
            if let Some(mut s) = self.session.take() {
                let mut reqs = s.take_requests();
                reqs.extend(self.waiting.drain(..));
                self.waiting = reqs.into();
            }
        } else {
            self.fail_all(ctx, FailReason::AuthKeyInvalid);
        }
        self.session = None;
        self.perm = None;
        self.temp_expires = 0;
        if ctx.shared.keys.remove(self.dc, id) {
            ctx.key_changed(self.dc);
        }
        self.fail_connection(ctx);
    }

    // ----- I/O -----

    /// A socket event. `slot` 0 is the connection's socket; 1.. are racing connects.
    pub fn on_event(&mut self, ctx: &mut Ctx, slot: usize, readable: bool, writable: bool) {
        if slot > 0 {
            if (readable || writable) && matches!(self.state, State::Connecting { .. }) && !self.tcp_up {
                self.on_race_event(ctx, slot - 1);
            }
            return;
        }
        if readable && self.sock.is_some() {
            self.read_in(ctx);
        }
        if writable && self.sock.is_some() {
            self.write_out(ctx);
        }
    }

    /// Pack everything the session has into packets and write.
    pub fn flush(&mut self, ctx: &mut Ctx) {
        if !matches!(self.state, State::Ready | State::Binding { .. }) {
            return;
        }
        let (Some(s), Some(t)) = (&mut self.session, &mut self.transport) else { return };
        loop {
            let mut out = BufMut::with_capacity(4096);
            if !s.poll_transmit(ctx.clock, &mut out) {
                break;
            }
            let start = t.seal(&mut out);
            self.wq.push_back((out, start));
        }
        self.write_out(ctx);
    }

    fn write_out(&mut self, ctx: &mut Ctx) {
        let Some(sock) = &mut self.sock else { return };
        let q = match &mut self.tls {
            None => &mut self.wq,
            Some(t) => {
                if t.ready {
                    // One copy: the stream is cut into TLS records.
                    for (b, off) in self.wq.drain(..) {
                        let data = &b[off..];
                        let mut out = BufMut::with_capacity(data.len() + FakeTls::overhead(data.len()));
                        t.tls.wrap(data, &mut out);
                        t.out.push_back((out, 0));
                    }
                }
                &mut t.out
            }
        };
        if write_queue(sock, q).is_err() {
            self.fail_connection(ctx);
        }
    }

    /// Read decrypted-to-be stream bytes into `dst`, through the TLS layer if any.
    /// `Ok(0)` is end of stream.
    fn read_stream(sock: &mut TcpStream, tls: Option<&mut Tls>, dst: &mut [u8]) -> Result<usize, ReadErr> {
        let Some(t) = tls else {
            return sock.read(dst).map_err(ReadErr::Io);
        };
        loop {
            if t.start < t.end {
                let (c, p) = t.tls.unwrap(&t.raw[t.start..t.end], dst).map_err(ReadErr::Tls)?;
                t.start += c;
                if t.start == t.end {
                    t.start = 0;
                    t.end = 0;
                }
                if p > 0 {
                    return Ok(p);
                }
            }
            let n = sock.read(&mut t.raw[t.end..]).map_err(ReadErr::Io)?;
            if n == 0 {
                return Ok(0);
            }
            t.end += n;
        }
    }

    /// SOCKS5: run the handshake; when the tunnel is open, continue as if TCP just
    /// connected to the datacenter. Returns false if reading should stop.
    fn read_socks(&mut self, ctx: &mut Ctx) -> bool {
        let (Some(sock), Some(socks)) = (&mut self.sock, &mut self.socks) else { return false };
        let mut buf = [0u8; 300];
        let n = match sock.read(&mut buf) {
            Ok(0) => {
                self.fail_connection(ctx);
                return false;
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return false,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return true,
            Err(_) => {
                self.fail_connection(ctx);
                return false;
            }
        };
        let mut out = BufMut::with_capacity(64);
        match socks.on_data(&buf[..n], &mut out) {
            Ok(None) => {
                if !out.is_empty() {
                    self.wq.push_back((out, 0));
                    self.write_out(ctx);
                }
                self.sock.is_some()
            }
            // The server speaks only after we do, so nothing follows the reply.
            Ok(Some(_)) => {
                self.socks = None;
                self.tcp_up = false;
                self.on_tcp_connected(ctx);
                self.sock.is_some()
            }
            Err(_) => {
                self.fail_connection(ctx);
                false
            }
        }
    }

    /// Fake-TLS: collect and verify the server hello. Returns false if the connection
    /// should stop reading (closed, or still waiting).
    fn read_tls_hello(&mut self, ctx: &mut Ctx) -> bool {
        let (Some(sock), Some(t)) = (&mut self.sock, &mut self.tls) else { return false };
        let n = match sock.read(&mut t.raw[..]) {
            Ok(0) => {
                self.fail_connection(ctx);
                return false;
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return false,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return true,
            Err(_) => {
                self.fail_connection(ctx);
                return false;
            }
        };
        self.last_recv = ctx.clock.mono_ms;
        match t.tls.on_server_hello(&t.raw[..n]) {
            Ok(None) => true,
            Ok(Some(used)) => {
                // Bytes after the hello are already records.
                t.raw.copy_within(used..n, 0);
                t.start = 0;
                t.end = n - used;
                t.ready = true;
                self.on_connected(ctx);
                self.sock.is_some()
            }
            Err(_) => {
                self.fail_connection(ctx);
                false
            }
        }
    }

    fn read_in(&mut self, ctx: &mut Ctx) {
        loop {
            if self.socks.is_some() {
                if !self.read_socks(ctx) {
                    return;
                }
                continue;
            }
            if self.tls.as_ref().is_some_and(|t| !t.ready) {
                if !self.read_tls_hello(ctx) {
                    return;
                }
                continue;
            }
            // A large frame in progress reads straight into its own buffer.
            if let Some(big) = &mut self.big {
                let sock = self.sock.as_mut().unwrap();
                let total = big.buf.len();
                match Self::read_stream(sock, self.tls.as_mut(), &mut big.buf[big.filled..total]) {
                    Ok(0) => return self.fail_connection(ctx),
                    Ok(n) => {
                        let t = self.transport.as_mut().unwrap();
                        t.decrypt_incoming(&mut big.buf[big.filled..big.filled + n]);
                        big.filled += n;
                        self.last_recv = ctx.clock.mono_ms;
                        if big.filled == total {
                            let big = self.big.take().unwrap();
                            self.on_frame(ctx, big.buf);
                            if self.sock.is_none() {
                                return;
                            }
                        }
                        continue;
                    }
                    Err(ReadErr::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => return,
                    Err(ReadErr::Io(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return self.fail_connection(ctx),
                }
            }

            let start = self.rlen;
            let sock = self.sock.as_mut().unwrap();
            match Self::read_stream(sock, self.tls.as_mut(), &mut self.rbuf[start..]) {
                Ok(0) => return self.fail_connection(ctx),
                Ok(n) => {
                    self.rlen += n;
                    self.transport.as_mut().unwrap().decrypt_incoming(&mut self.rbuf[start..start + n]);
                    self.last_recv = ctx.clock.mono_ms;
                    if !self.split_frames(ctx) {
                        return;
                    }
                }
                Err(ReadErr::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(ReadErr::Io(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return self.fail_connection(ctx),
            }
        }
    }

    /// Cut complete frames out of the staging buffer. Returns false if the connection
    /// was closed while processing.
    fn split_frames(&mut self, ctx: &mut Ctx) -> bool {
        let mut off = 0;
        loop {
            let t = self.transport.as_ref().unwrap();
            let avail = &self.rbuf[off..self.rlen];
            match t.frame_len(avail) {
                Ok(None) => break,
                Ok(Some((h, len))) => {
                    if avail.len() >= h + len {
                        let mut frame = BufMut::with_capacity(len);
                        frame.extend_from_slice(&avail[h..h + len]);
                        off += h + len;
                        self.on_frame(ctx, frame);
                        if self.sock.is_none() {
                            return false;
                        }
                    } else if len > STAGING / 2 {
                        // Big frame: move what we have into its own buffer.
                        let have = avail.len() - h;
                        let mut buf = BufMut::with_capacity(len);
                        buf.resize(len, 0);
                        buf[..have].copy_from_slice(&avail[h..]);
                        self.big = Some(BigFrame { buf, filled: have });
                        off = self.rlen;
                        break;
                    } else {
                        break;
                    }
                }
                Err(TransportError::Server(-404)) => {
                    if self.perm.is_some() && self.session.is_some() {
                        // PFS: the server forgot our temporary key, not the permanent one.
                        self.renew_temp_key(ctx);
                        self.rlen = 0;
                    } else {
                        self.on_auth_key_invalid(ctx);
                    }
                    return false;
                }
                Err(_) => {
                    self.fail_connection(ctx);
                    return false;
                }
            }
        }
        // Keep the unfinished frame at the front.
        self.rbuf.copy_within(off..self.rlen, 0);
        self.rlen -= off;
        true
    }

    fn on_frame(&mut self, ctx: &mut Ctx, frame: BufMut) {
        match self.state {
            State::Handshaking { .. } => self.on_handshake_frame(ctx, frame),
            State::Ready | State::Binding { .. } => {
                let Some(s) = &mut self.session else { return };
                let n = frame.len();
                let mut events = std::mem::take(&mut ctx.events);
                let res = s.handle_packet(ctx.clock, frame, 0..n, &mut events);
                for ev in events.drain(..) {
                    self.dispatch(ctx, ev);
                }
                ctx.events = events;
                if res.is_err() {
                    // Undecryptable or malformed: the stream is out of sync.
                    return self.fail_connection(ctx);
                }
                self.flush(ctx);
            }
            _ => {}
        }
    }

    fn dispatch(&mut self, ctx: &mut Ctx, ev: Event) {
        let dc = self.dc;
        match ev {
            Event::Result { req, body } => ctx.emit(NetEvent::Result { req, body }),
            Event::RpcError { req, code, message } => ctx.emit(NetEvent::RpcError { req, code, message }),
            // Updates count only from the account's own datacenters, never from a CDN.
            Event::Update(body) => {
                if self.kind == ConnKind::Main && !self.cdn {
                    ctx.emit(NetEvent::Update { dc, body })
                }
            }
            Event::NewSession { .. } => {
                if self.kind == ConnKind::Main && !self.cdn {
                    ctx.emit(NetEvent::NewSession { dc })
                }
            }
            Event::Bound => self.become_ready(ctx),
            Event::BindFailed { message, .. } => {
                if &message[..] == b"ENCRYPTED_MESSAGE_INVALID" {
                    // The server does not know the permanent key.
                    self.on_auth_key_invalid(ctx);
                } else {
                    self.renew_temp_key(ctx);
                }
            }
            Event::Salt(_) | Event::Pong { .. } => {}
        }
    }

    fn on_handshake_frame(&mut self, ctx: &mut Ctx, frame: BufMut) {
        let Some(body) = parse_plain(&frame) else { return self.fail_connection(ctx) };
        let Some(hs) = &mut self.hs else { return };
        match hs.handle(body, ctx.clock.unix_ms / 1000) {
            Ok(Step::Send(b)) => {
                self.send_plain(ctx, &b);
                self.write_out(ctx);
            }
            Ok(Step::Done(r)) if self.hs_temp => {
                self.hs = None;
                let Some(perm) = &self.perm else { return self.fail_connection(ctx) };
                let perm_key = perm.key.clone();
                let expires_at = r.expires_at.unwrap_or(0);
                let info = KeyInfo { key: r.auth_key, salt: r.server_salt, time_offset: r.time_offset };
                self.make_session(ctx, info);
                self.session_media = self.media;
                self.temp_expires = expires_at;
                if let Some(s) = &mut self.session {
                    s.start_bind(perm_key, expires_at);
                }
                let deadline = ctx.clock.mono_ms + HANDSHAKE_TIMEOUT_MS;
                self.set_state(ctx, State::Binding { deadline });
                self.flush(ctx);
            }
            Ok(Step::Done(r)) => {
                self.hs = None;
                let key_bytes = Box::new(*r.auth_key.bytes());
                let info = KeyInfo { key: r.auth_key, salt: r.server_salt, time_offset: r.time_offset };
                ctx.shared.keys.insert(self.dc, info.clone());
                self.owns_key_creation = false;
                ctx.emit(NetEvent::AuthKey { dc: self.dc, key: key_bytes });
                ctx.emit(NetEvent::TimeOffset { dc: self.dc, offset: r.time_offset });
                ctx.key_changed(self.dc);
                self.with_perm_key(ctx, info);
                self.write_out(ctx);
            }
            Err(_) => self.fail_connection(ctx),
        }
    }

    // ----- timers -----

    /// Run timers; returns the next deadline (monotonic ms) this connection needs.
    pub fn tick(&mut self, ctx: &mut Ctx) -> Option<u64> {
        let now = ctx.clock.mono_ms;
        match self.state {
            State::Idle => {
                if self.wants_connection() && ctx.online() {
                    self.open(ctx);
                }
                None
            }
            State::Waiting { until } => {
                if !ctx.online() {
                    self.set_state(ctx, State::Idle);
                    None
                } else if now >= until {
                    if self.wants_connection() {
                        self.open(ctx);
                    } else {
                        self.set_state(ctx, State::Idle);
                    }
                    self.deadline()
                } else {
                    Some(until)
                }
            }
            State::Connecting { deadline } => {
                if now >= deadline {
                    self.fail_connection(ctx);
                } else if !self.tcp_up && now >= self.race_next && self.race_tried > 0 {
                    // no answer yet: start the next address alongside
                    self.race_next = u64::MAX;
                    self.race_next_address(ctx);
                }
                self.deadline()
            }
            State::Handshaking { deadline } => {
                if now >= deadline {
                    self.fail_connection(ctx);
                }
                self.deadline()
            }
            State::Binding { deadline } => {
                if now >= deadline {
                    self.fail_connection(ctx);
                } else if self.session.as_ref().is_some_and(|s| s.wants_transmit(ctx.clock)) {
                    self.flush(ctx);
                }
                self.deadline()
            }
            State::WaitKey => Some(now + 1000),
            State::Ready => {
                if now.saturating_sub(self.last_recv) > READ_TIMEOUT_MS {
                    self.fail_connection(ctx);
                    return self.deadline();
                }
                if self.temp_expires != 0 {
                    let offset = self.session.as_ref().map_or(0, |s| s.time_offset_s());
                    let server_now = (ctx.clock.unix_ms / 1000) as i32 + offset;
                    if server_now >= self.temp_expires - TEMP_KEY_RENEW_S {
                        self.renew_temp_key(ctx);
                        return self.deadline();
                    }
                }
                let busy = self.has_work();
                if busy {
                    self.last_activity = now;
                }
                if !busy && self.kind != ConnKind::Main && now.saturating_sub(self.last_activity) > IDLE_CLOSE_MS {
                    self.close(ctx);
                    return None;
                }
                if (self.kind == ConnKind::Main || busy) && now.saturating_sub(self.last_ping) >= PING_INTERVAL_MS {
                    self.last_ping = now;
                    if let Some(s) = &mut self.session {
                        s.ping(ctx.clock, PING_DISCONNECT_S);
                    }
                }
                if self.session.as_ref().is_some_and(|s| s.wants_transmit(ctx.clock)) {
                    self.flush(ctx);
                }
                self.deadline()
            }
        }
    }

    fn deadline(&self) -> Option<u64> {
        match self.state {
            State::Idle => None,
            State::Waiting { until } => Some(until),
            State::Connecting { deadline } if !self.tcp_up => Some(deadline.min(self.race_next)),
            State::Connecting { deadline } | State::Handshaking { deadline } => Some(deadline),
            State::Binding { deadline } => {
                Some(self.session.as_ref().and_then(Session::next_deadline).map_or(deadline, |d| d.min(deadline)))
            }
            State::WaitKey => None,
            State::Ready => {
                let mut d = self.last_recv + READ_TIMEOUT_MS + 1;
                d = d.min(self.last_ping + PING_INTERVAL_MS);
                if self.kind != ConnKind::Main {
                    d = d.min(self.last_activity + IDLE_CLOSE_MS + 1);
                }
                if let Some(a) = self.session.as_ref().and_then(Session::next_deadline) {
                    d = d.min(a);
                }
                Some(d)
            }
        }
    }

    pub fn registry_drop(&mut self, registry: &Registry) {
        if let Some(mut s) = self.sock.take() {
            let _ = registry.deregister(&mut s);
        }
        for r in &mut self.racers {
            if let Some((mut s, _)) = r.take() {
                let _ = registry.deregister(&mut s);
            }
        }
    }
}

fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
    let s = TcpStream::connect(addr)?;
    let r = socket2::SockRef::from(&s);
    r.set_tcp_nodelay(true)?;
    r.set_keepalive(true)?;
    Ok(s)
}

enum ReadErr {
    Io(io::Error),
    #[allow(dead_code)]
    Tls(TlsError),
}

/// Write as much of `q` as the socket takes (vectored, up to 16 buffers at a time).
fn write_queue(sock: &mut TcpStream, q: &mut VecDeque<(BufMut, usize)>) -> io::Result<()> {
    while !q.is_empty() {
        let mut slices: [IoSlice<'_>; 16] = [IoSlice::new(&[]); 16];
        let mut n = 0;
        for (b, off) in q.iter().take(16) {
            slices[n] = IoSlice::new(&b[*off..]);
            n += 1;
        }
        match sock.write_vectored(&slices[..n]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(mut written) => {
                while written > 0 {
                    let (b, off) = q.front_mut().unwrap();
                    let left = b.len() - *off;
                    if written >= left {
                        written -= left;
                        q.pop_front();
                    } else {
                        *off += written;
                        written = 0;
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
