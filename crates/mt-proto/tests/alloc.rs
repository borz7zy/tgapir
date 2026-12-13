//! Steady-state request/response traffic must not touch the allocator.
//!
//! A counting global allocator counts only while the client side runs
//! (enqueue, poll_transmit, handle_packet, event handling); the in-test server's own
//! allocations are excluded.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use mt_crypto::mtproto::{self as mc, AuthKey, HEADER_LEN, Side};
use mt_proto::session::Clock;
use mt_proto::transport::MAX_HEADER;
use mt_proto::*;

struct Counting;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
thread_local! { static ON: Cell<bool> = const { Cell::new(false) }; }

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if ON.try_with(Cell::get).unwrap_or(false) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if ON.try_with(Cell::get).unwrap_or(false) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn counted<T>(f: impl FnOnce() -> T) -> T {
    ON.set(true);
    let r = f();
    ON.set(false);
    r
}

#[test]
fn steady_state_is_allocation_free() {
    let key_bytes: [u8; 256] = core::array::from_fn(|i| (i * 3 + 1) as u8);
    let init = InitParams {
        api_id: 1,
        device_model: "t".into(),
        system_version: "t".into(),
        app_version: "t".into(),
        system_lang_code: "en".into(),
        lang_pack: "".into(),
        lang_code: "en".into(),
        layer: tl_types::LAYER,
    };
    let mut s = Session::new(AuthKey::from_bytes(key_bytes), 1, 0, &init);
    let skey = AuthKey::from_bytes(key_bytes);
    let mut events = Vec::with_capacity(64);
    let mut out = BufMut::with_capacity(4096);
    let mut server_id: i64 = (1_700_000_000i64 << 32) | 1;
    let body = [0x6bu8, 0x18, 0xf9, 0xc4];
    let mut ms = 0u64;

    let mut round = |count: bool, s: &mut Session, ms: &mut u64| {
        *ms += 1;
        let clock = Clock { mono_ms: *ms, unix_ms: 1_700_000_000_000 + *ms as i64 };
        let run = |f: &mut dyn FnMut()| if count { counted(f) } else { f() };

        // client: queue + send
        let mut sent = false;
        run(&mut || {
            let mut b = BufMut::with_capacity(4);
            b.extend_from_slice(&body);
            s.enqueue(*ms, b.freeze());
            sent = s.poll_transmit(clock, &mut out);
        });
        assert!(sent);

        // server (not counted): decrypt, answer every message with an rpc_result
        let mut pkt = out[MAX_HEADER..].to_vec();
        let plain = mc::decrypt(&skey, Side::Client, &mut pkt).unwrap().to_vec();
        let sid = &plain[8..16];
        let msg_id = i64::from_le_bytes(plain[16..24].try_into().unwrap());
        let inner = &plain[32..];
        let req_id = if u32::from_le_bytes(inner[..4].try_into().unwrap()) == 0x73f1f8dc {
            // container: the request is the last item
            let n = i32::from_le_bytes(inner[4..8].try_into().unwrap()) as usize;
            let mut o = 8;
            let mut last = 0;
            for _ in 0..n {
                last = i64::from_le_bytes(inner[o..o + 8].try_into().unwrap());
                let l = u32::from_le_bytes(inner[o + 12..o + 16].try_into().unwrap()) as usize;
                o += 16 + l;
            }
            last
        } else {
            msg_id
        };
        let mut res = 0xf35c6d01u32.to_le_bytes().to_vec();
        res.extend_from_slice(&req_id.to_le_bytes());
        res.extend_from_slice(&[0u8; 64]);
        server_id += 4;
        let mut p = Vec::new();
        p.extend_from_slice(&1i64.to_le_bytes());
        p.extend_from_slice(sid);
        p.extend_from_slice(&server_id.to_le_bytes());
        p.extend_from_slice(&1i32.to_le_bytes());
        p.extend_from_slice(&(res.len() as u32).to_le_bytes());
        p.extend_from_slice(&res);
        let pad = 12 + (16 - (p.len() + 12) % 16) % 16;
        p.resize(p.len() + pad, 0);
        let mut frame = BufMut::with_capacity(HEADER_LEN + p.len());
        frame.resize(HEADER_LEN, 0);
        frame.extend_from_slice(&p);
        mc::encrypt(&skey, Side::Server, &mut frame);
        let n = frame.len();

        // client: receive and consume
        run(&mut || {
            s.handle_packet(clock, frame_take(&mut frame), 0..n, &mut events).unwrap();
            for e in events.drain(..) {
                assert!(matches!(e, Event::Result { .. } | Event::Salt(_) | Event::NewSession { .. }));
            }
        });
    };

    for _ in 0..200 {
        round(false, &mut s, &mut ms);
    }
    ALLOCS.store(0, Ordering::Relaxed);
    for _ in 0..10_000 {
        round(true, &mut s, &mut ms);
    }
    let n = ALLOCS.load(Ordering::Relaxed);
    assert_eq!(n, 0, "{n} allocations in 10000 request/response rounds");
}

fn frame_take(f: &mut BufMut) -> BufMut {
    std::mem::replace(f, BufMut::with_capacity(0))
}
