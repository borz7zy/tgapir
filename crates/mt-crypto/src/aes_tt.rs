//! Table-driven AES-256 for CPUs without AES instructions (32-bit ARM such as Krait /
//! Snapdragon 801, Cortex-A7/A9/A15).
//!
//! One 1 KiB table per direction plus rotations: on ARM the rotation is folded into the
//! `eor` operand (`eor r0, r0, r1, ror #8`), so this costs the same as the classic four
//! tables at a quarter of the cache footprint. Like OpenSSL's `aes-armv4` used by the
//! official Android client, lookups depend on secret data (not constant-time).

const fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1b)
}

const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

const fn sbox() -> [u8; 256] {
    // Generated from the multiplicative inverse + affine transform.
    let mut s = [0u8; 256];
    let mut p: u8 = 1;
    let mut q: u8 = 1;
    loop {
        // p * 3
        p = p ^ xtime(p);
        // q / 3
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if q & 0x80 != 0 {
            q ^= 0x09;
        }
        let x = q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4);
        s[p as usize] = x ^ 0x63;
        if p == 1 {
            break;
        }
    }
    s[0] = 0x63;
    s
}

const fn inv_sbox(s: &[u8; 256]) -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        inv[s[i] as usize] = i as u8;
        i += 1;
    }
    inv
}

pub(crate) const SBOX: [u8; 256] = sbox();
pub(crate) const INV_SBOX: [u8; 256] = inv_sbox(&SBOX);

const fn te() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = SBOX[i];
        t[i] = (gmul(s, 2) as u32) << 24 | (s as u32) << 16 | (s as u32) << 8 | gmul(s, 3) as u32;
        i += 1;
    }
    t
}

const fn td() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = INV_SBOX[i];
        t[i] = (gmul(s, 14) as u32) << 24 | (gmul(s, 9) as u32) << 16 | (gmul(s, 13) as u32) << 8 | gmul(s, 11) as u32;
        i += 1;
    }
    t
}

static TE: [u32; 256] = te();
static TD: [u32; 256] = td();

const ROUNDS: usize = 14;
const RK_WORDS: usize = 4 * (ROUNDS + 1);

#[inline(always)]
fn sub_word(w: u32) -> u32 {
    (SBOX[(w >> 24) as usize] as u32) << 24
        | (SBOX[(w >> 16 & 0xff) as usize] as u32) << 16
        | (SBOX[(w >> 8 & 0xff) as usize] as u32) << 8
        | SBOX[(w & 0xff) as usize] as u32
}

fn expand(key: &[u8; 32]) -> [u32; RK_WORDS] {
    let mut w = [0u32; RK_WORDS];
    for i in 0..8 {
        w[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    let mut rcon: u32 = 0x0100_0000;
    for i in 8..RK_WORDS {
        let mut t = w[i - 1];
        if i % 8 == 0 {
            t = sub_word(t.rotate_left(8)) ^ rcon;
            rcon = (xtime((rcon >> 24) as u8) as u32) << 24;
        } else if i % 8 == 4 {
            t = sub_word(t);
        }
        w[i] = w[i - 8] ^ t;
    }
    w
}

#[inline(always)]
fn te_lookup(a: u32, b: u32, c: u32, d: u32) -> u32 {
    TE[(a >> 24) as usize]
        ^ TE[(b >> 16 & 0xff) as usize].rotate_right(8)
        ^ TE[(c >> 8 & 0xff) as usize].rotate_right(16)
        ^ TE[(d & 0xff) as usize].rotate_right(24)
}

#[inline(always)]
fn td_lookup(a: u32, b: u32, c: u32, d: u32) -> u32 {
    TD[(a >> 24) as usize]
        ^ TD[(b >> 16 & 0xff) as usize].rotate_right(8)
        ^ TD[(c >> 8 & 0xff) as usize].rotate_right(16)
        ^ TD[(d & 0xff) as usize].rotate_right(24)
}

#[inline(always)]
fn last(sb: &[u8; 256], a: u32, b: u32, c: u32, d: u32) -> u32 {
    (sb[(a >> 24) as usize] as u32) << 24
        | (sb[(b >> 16 & 0xff) as usize] as u32) << 16
        | (sb[(c >> 8 & 0xff) as usize] as u32) << 8
        | sb[(d & 0xff) as usize] as u32
}

#[inline(always)]
fn load(b: &[u8; 16]) -> [u32; 4] {
    [
        u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
    ]
}

#[inline(always)]
fn store(b: &mut [u8; 16], s: [u32; 4]) {
    b[0..4].copy_from_slice(&s[0].to_be_bytes());
    b[4..8].copy_from_slice(&s[1].to_be_bytes());
    b[8..12].copy_from_slice(&s[2].to_be_bytes());
    b[12..16].copy_from_slice(&s[3].to_be_bytes());
}

pub struct Aes256Enc {
    rk: [u32; RK_WORDS],
}

impl Aes256Enc {
    pub fn new(key: &[u8; 32]) -> Self {
        Aes256Enc { rk: expand(key) }
    }

    #[inline]
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let rk = &self.rk;
        let s = load(block);
        let (mut s0, mut s1, mut s2, mut s3) = (s[0] ^ rk[0], s[1] ^ rk[1], s[2] ^ rk[2], s[3] ^ rk[3]);
        for r in 1..ROUNDS {
            let k = &rk[4 * r..4 * r + 4];
            let t0 = te_lookup(s0, s1, s2, s3) ^ k[0];
            let t1 = te_lookup(s1, s2, s3, s0) ^ k[1];
            let t2 = te_lookup(s2, s3, s0, s1) ^ k[2];
            let t3 = te_lookup(s3, s0, s1, s2) ^ k[3];
            (s0, s1, s2, s3) = (t0, t1, t2, t3);
        }
        let k = &rk[4 * ROUNDS..];
        store(
            block,
            [
                last(&SBOX, s0, s1, s2, s3) ^ k[0],
                last(&SBOX, s1, s2, s3, s0) ^ k[1],
                last(&SBOX, s2, s3, s0, s1) ^ k[2],
                last(&SBOX, s3, s0, s1, s2) ^ k[3],
            ],
        );
    }
}

pub struct Aes256Dec {
    rk: [u32; RK_WORDS],
}

impl Aes256Dec {
    pub fn new(key: &[u8; 32]) -> Self {
        let enc = expand(key);
        // Equivalent inverse cipher: reverse round order, InvMixColumns on inner rounds.
        let mut rk = [0u32; RK_WORDS];
        for r in 0..=ROUNDS {
            for j in 0..4 {
                let w = enc[4 * (ROUNDS - r) + j];
                rk[4 * r + j] = if r == 0 || r == ROUNDS {
                    w
                } else {
                    TD[SBOX[(w >> 24) as usize] as usize]
                        ^ TD[SBOX[(w >> 16 & 0xff) as usize] as usize].rotate_right(8)
                        ^ TD[SBOX[(w >> 8 & 0xff) as usize] as usize].rotate_right(16)
                        ^ TD[SBOX[(w & 0xff) as usize] as usize].rotate_right(24)
                };
            }
        }
        Aes256Dec { rk }
    }

    #[inline]
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let rk = &self.rk;
        let s = load(block);
        let (mut s0, mut s1, mut s2, mut s3) = (s[0] ^ rk[0], s[1] ^ rk[1], s[2] ^ rk[2], s[3] ^ rk[3]);
        for r in 1..ROUNDS {
            let k = &rk[4 * r..4 * r + 4];
            let t0 = td_lookup(s0, s3, s2, s1) ^ k[0];
            let t1 = td_lookup(s1, s0, s3, s2) ^ k[1];
            let t2 = td_lookup(s2, s1, s0, s3) ^ k[2];
            let t3 = td_lookup(s3, s2, s1, s0) ^ k[3];
            (s0, s1, s2, s3) = (t0, t1, t2, t3);
        }
        let k = &rk[4 * ROUNDS..];
        store(
            block,
            [
                last(&INV_SBOX, s0, s3, s2, s1) ^ k[0],
                last(&INV_SBOX, s1, s0, s3, s2) ^ k[1],
                last(&INV_SBOX, s2, s1, s0, s3) ^ k[2],
                last(&INV_SBOX, s3, s2, s1, s0) ^ k[3],
            ],
        );
    }
}

impl Drop for Aes256Enc {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.rk);
    }
}
impl Drop for Aes256Dec {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.rk);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbox_known_values() {
        assert_eq!(SBOX[0x00], 0x63);
        assert_eq!(SBOX[0x01], 0x7c);
        assert_eq!(SBOX[0x53], 0xed);
        assert_eq!(SBOX[0xff], 0x16);
        assert_eq!(INV_SBOX[0x63], 0x00);
    }

    #[test]
    fn fips197_aes256() {
        // FIPS-197 C.3
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut b: [u8; 16] = core::array::from_fn(|i| (i as u8) * 0x11);
        Aes256Enc::new(&key).encrypt_block(&mut b);
        assert_eq!(b, [0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89]);
        Aes256Dec::new(&key).decrypt_block(&mut b);
        assert_eq!(b, core::array::from_fn::<u8, 16, _>(|i| (i as u8) * 0x11));
    }
}
