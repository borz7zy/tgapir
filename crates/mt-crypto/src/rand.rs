//! CSPRNG: the OS generator, buffered per thread so per-message padding does not cost
//! a system call each time.

use std::cell::RefCell;

const BUF: usize = 4096;

struct Pool {
    buf: [u8; BUF],
    pos: usize,
}

thread_local! {
    static POOL: RefCell<Pool> = const { RefCell::new(Pool { buf: [0; BUF], pos: BUF }) };
}

fn os_fill(dst: &mut [u8]) {
    getrandom::fill(dst).expect("OS random generator failed");
}

/// Fill `dst` with cryptographically secure random bytes.
pub fn fill(dst: &mut [u8]) {
    if dst.len() >= BUF / 2 {
        return os_fill(dst);
    }
    POOL.with_borrow_mut(|p| {
        let mut off = 0;
        while off < dst.len() {
            if p.pos == BUF {
                os_fill(&mut p.buf);
                p.pos = 0;
            }
            let n = (dst.len() - off).min(BUF - p.pos);
            dst[off..off + n].copy_from_slice(&p.buf[p.pos..p.pos + n]);
            // Never hand out the same bytes twice.
            p.buf[p.pos..p.pos + n].fill(0);
            p.pos += n;
            off += n;
        }
    })
}

pub fn array<const N: usize>() -> [u8; N] {
    let mut a = [0u8; N];
    fill(&mut a);
    a
}

pub fn u64() -> u64 {
    u64::from_le_bytes(array())
}

pub fn i64() -> i64 {
    i64::from_le_bytes(array())
}

/// Uniform-enough value in `0..n` for padding lengths (n is small).
pub fn below(n: u32) -> u32 {
    (u64() % n as u64) as u32
}
