//! Bitsliced AES-256 encryption for CTR keystream, generic over the machine word.
//!
//! Fixsliced AES (Adomnicai & Peyrin, <https://eprint.iacr.org/2020/1123.pdf>) as in
//! the `aes` crate's `soft/fixslice64.rs` (used under MIT, see THIRD-PARTY-NOTICES; original C code by
//! Alexandre Adomnicai), made generic over [`Word`]:
//! - `u64`: 4 blocks per call (portable; used for the key schedule and tests);
//! - `[u64; 2]`: two independent 4-block states, for testing the 8-block layout;
//! - NEON `uint64x2_t` on 32-bit ARM: the two 64-bit lanes carry two 4-block states,
//!   so one pass encrypts 8 blocks with 128-bit vector logic (no tables, constant time).

#![allow(clippy::unreadable_literal, clippy::many_single_char_names)]

use core::ops::{BitAnd, BitOr, BitXor, BitXorAssign};

pub trait Word: Copy + BitXor<Output = Self> + BitAnd<Output = Self> + BitOr<Output = Self> + BitXorAssign {
    /// Blocks one state holds (4 per 64-bit lane).
    const BLOCKS: usize;
    fn splat(x: u64) -> Self;
    fn shl(self, n: u32) -> Self;
    fn shr(self, n: u32) -> Self;
    #[inline(always)]
    fn ror(self, n: u32) -> Self {
        self.shr(n) | self.shl(64 - n)
    }
    /// Build from bitsliced 4-block states, one per lane (`lanes[l][i]`).
    fn from_lanes(lanes: &[[u64; 8]], i: usize) -> Self;
    /// Lane `l` of this word.
    fn lane(self, l: usize) -> u64;
}

impl Word for u64 {
    const BLOCKS: usize = 4;
    #[inline(always)]
    fn splat(x: u64) -> Self {
        x
    }
    #[inline(always)]
    fn shl(self, n: u32) -> Self {
        self << n
    }
    #[inline(always)]
    fn shr(self, n: u32) -> Self {
        self >> n
    }
    #[inline(always)]
    fn ror(self, n: u32) -> Self {
        self.rotate_right(n)
    }
    #[inline(always)]
    fn from_lanes(lanes: &[[u64; 8]], i: usize) -> Self {
        lanes[0][i]
    }
    #[inline(always)]
    fn lane(self, _: usize) -> u64 {
        self
    }
}

/// Two 64-bit lanes in plain Rust (reference for the NEON layout).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U64x2(pub [u64; 2]);

macro_rules! lanewise {
    ($tr:ident, $f:ident, $op:tt) => {
        impl core::ops::$tr for U64x2 {
            type Output = U64x2;
            #[inline(always)]
            fn $f(self, o: U64x2) -> U64x2 {
                U64x2([self.0[0] $op o.0[0], self.0[1] $op o.0[1]])
            }
        }
    };
}
lanewise!(BitXor, bitxor, ^);
lanewise!(BitAnd, bitand, &);
lanewise!(BitOr, bitor, |);
impl BitXorAssign for U64x2 {
    #[inline(always)]
    fn bitxor_assign(&mut self, o: U64x2) {
        *self = *self ^ o;
    }
}
impl Word for U64x2 {
    const BLOCKS: usize = 8;
    fn splat(x: u64) -> Self {
        U64x2([x, x])
    }
    fn shl(self, n: u32) -> Self {
        U64x2([self.0[0] << n, self.0[1] << n])
    }
    fn shr(self, n: u32) -> Self {
        U64x2([self.0[0] >> n, self.0[1] >> n])
    }
    fn from_lanes(lanes: &[[u64; 8]], i: usize) -> Self {
        U64x2([lanes[0][i], lanes[1][i]])
    }
    fn lane(self, l: usize) -> u64 {
        self.0[l]
    }
}

#[cfg(all(target_arch = "arm", feature = "neon-armv7"))]
pub mod neon {
    use super::Word;
    use core::arch::arm::*;
    use core::ops::{BitAnd, BitOr, BitXor, BitXorAssign};

    #[derive(Clone, Copy)]
    #[repr(transparent)]
    pub struct V(pub uint64x2_t);

    impl BitXor for V {
        type Output = V;
        #[inline(always)]
        fn bitxor(self, o: V) -> V {
            V(unsafe { veorq_u64(self.0, o.0) })
        }
    }
    impl BitAnd for V {
        type Output = V;
        #[inline(always)]
        fn bitand(self, o: V) -> V {
            V(unsafe { vandq_u64(self.0, o.0) })
        }
    }
    impl BitOr for V {
        type Output = V;
        #[inline(always)]
        fn bitor(self, o: V) -> V {
            V(unsafe { vorrq_u64(self.0, o.0) })
        }
    }
    impl BitXorAssign for V {
        #[inline(always)]
        fn bitxor_assign(&mut self, o: V) {
            *self = *self ^ o;
        }
    }
    impl Word for V {
        const BLOCKS: usize = 8;
        #[inline(always)]
        fn splat(x: u64) -> Self {
            V(unsafe { vdupq_n_u64(x) })
        }
        #[inline(always)]
        fn shl(self, n: u32) -> Self {
            V(unsafe { vshlq_u64(self.0, vdupq_n_s64(n as i64)) })
        }
        #[inline(always)]
        fn shr(self, n: u32) -> Self {
            V(unsafe { vshlq_u64(self.0, vdupq_n_s64(-(n as i64))) })
        }
        #[inline(always)]
        fn from_lanes(lanes: &[[u64; 8]], i: usize) -> Self {
            V(unsafe { vcombine_u64(vcreate_u64(lanes[0][i]), vcreate_u64(lanes[1][i])) })
        }
        #[inline(always)]
        fn lane(self, l: usize) -> u64 {
            unsafe { if l == 0 { vgetq_lane_u64::<0>(self.0) } else { vgetq_lane_u64::<1>(self.0) } }
        }
    }
}

/// AES-256 round keys in fixsliced form (for one 4-block lane).
pub type Keys = [u64; 120];

/// Encrypt `W::BLOCKS` blocks in place.
pub fn encrypt_blocks<W: Word>(rk: &[W; 120], blocks: &mut [[u8; 16]]) {
    debug_assert_eq!(blocks.len(), W::BLOCKS);
    let mut lanes = [[0u64; 8]; 2];
    for (l, chunk) in blocks.as_chunks::<4>().0.iter().enumerate() {
        bitslice(&mut lanes[l], &chunk[0], &chunk[1], &chunk[2], &chunk[3]);
    }
    let mut st: [W; 8] = core::array::from_fn(|i| W::from_lanes(&lanes, i));
    encrypt_state(rk, &mut st);
    for (l, chunk) in blocks.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let lane: [u64; 8] = core::array::from_fn(|i| st[i].lane(l));
        let out = inv_bitslice(&lane);
        chunk.copy_from_slice(&out);
    }
}

/// Spread round keys over every lane of `W`.
pub fn widen<W: Word>(rk: &Keys) -> [W; 120] {
    core::array::from_fn(|i| W::splat(rk[i]))
}

#[inline(always)]
fn encrypt_state<W: Word>(rk: &[W; 120], state: &mut [W; 8]) {
    add_round_key(state, &rk[..8]);
    let mut off = 8;
    loop {
        sub_bytes(state);
        mix_columns_1(state);
        add_round_key(state, &rk[off..off + 8]);
        off += 8;
        if off == 112 {
            break;
        }
        sub_bytes(state);
        mix_columns_2(state);
        add_round_key(state, &rk[off..off + 8]);
        off += 8;
        sub_bytes(state);
        mix_columns_3(state);
        add_round_key(state, &rk[off..off + 8]);
        off += 8;
        sub_bytes(state);
        mix_columns_0(state);
        add_round_key(state, &rk[off..off + 8]);
        off += 8;
    }
    shift_rows_2(state);
    sub_bytes(state);
    add_round_key(state, &rk[112..]);
}

#[inline(always)]
fn add_round_key<W: Word>(state: &mut [W; 8], rk: &[W]) {
    for (a, b) in state.iter_mut().zip(rk) {
        *a ^= *b;
    }
}

/// Fixsliced AES-256 key schedule.
pub fn key_schedule(key: &[u8; 32]) -> Keys {
    let mut rkeys = [0u64; 120];
    bitslice(&mut rkeys[..8], &key[..16], &key[..16], &key[..16], &key[..16]);
    bitslice(&mut rkeys[8..16], &key[16..], &key[16..], &key[16..], &key[16..]);
    let mut rk_off = 8;
    let mut rcon = 0;
    loop {
        memshift32(&mut rkeys, rk_off);
        rk_off += 8;
        sub_bytes(&mut rkeys[rk_off..rk_off + 8]);
        sub_bytes_nots(&mut rkeys[rk_off..rk_off + 8]);
        rkeys[rk_off + rcon] ^= 0x00000000f0000000;
        xor_columns(&mut rkeys, rk_off, 16, ror_distance(1, 3));
        rcon += 1;
        if rcon == 7 {
            break;
        }
        memshift32(&mut rkeys, rk_off);
        rk_off += 8;
        sub_bytes(&mut rkeys[rk_off..rk_off + 8]);
        sub_bytes_nots(&mut rkeys[rk_off..rk_off + 8]);
        xor_columns(&mut rkeys, rk_off, 16, ror_distance(0, 3));
    }
    for i in (8..104).step_by(32) {
        shift_rows_3(&mut rkeys[i..i + 8]);
        shift_rows_2(&mut rkeys[i + 8..i + 16]);
        shift_rows_1(&mut rkeys[i + 16..i + 24]);
    }
    shift_rows_3(&mut rkeys[104..112]);
    for i in 1..15 {
        sub_bytes_nots(&mut rkeys[i * 8..i * 8 + 8]);
    }
    rkeys
}

/// Bitsliced S-box (Boyar, Peralta and Calik); the 4 NOTs are moved to the key schedule.
#[inline(always)]
fn sub_bytes<W: Word>(state: &mut [W]) {
    // Scheduled using https://github.com/Ko-/aes-armcortexm/tree/public/scheduler
    // Inline "stack" comments reflect suggested stores and loads (ARM Cortex-M3 and M4)

    let u7 = state[0];
    let u6 = state[1];
    let u5 = state[2];
    let u4 = state[3];
    let u3 = state[4];
    let u2 = state[5];
    let u1 = state[6];
    let u0 = state[7];

    let y14 = u3 ^ u5;
    let y13 = u0 ^ u6;
    let y12 = y13 ^ y14;
    let t1 = u4 ^ y12;
    let y15 = t1 ^ u5;
    let t2 = y12 & y15;
    let y6 = y15 ^ u7;
    let y20 = t1 ^ u1;
    // y12 -> stack
    let y9 = u0 ^ u3;
    // y20 -> stack
    let y11 = y20 ^ y9;
    // y9 -> stack
    let t12 = y9 & y11;
    // y6 -> stack
    let y7 = u7 ^ y11;
    let y8 = u0 ^ u5;
    let t0 = u1 ^ u2;
    let y10 = y15 ^ t0;
    // y15 -> stack
    let y17 = y10 ^ y11;
    // y14 -> stack
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    // y17 -> stack
    let y19 = y10 ^ y8;
    // y10 -> stack
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let y16 = t0 ^ y11;
    // y11 -> stack
    let y21 = y13 ^ y16;
    // y13 -> stack
    let t7 = y13 & y16;
    // y16 -> stack
    let y18 = u0 ^ y16;
    let y1 = t0 ^ u7;
    let y4 = y1 ^ u3;
    // u7 -> stack
    let t5 = y4 & u7;
    let t6 = t5 ^ t2;
    let t18 = t6 ^ t16;
    let t22 = t18 ^ y19;
    let y2 = y1 ^ u0;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t20 = t11 ^ t16;
    let t24 = t20 ^ y18;
    let y5 = y1 ^ u6;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t19 = t9 ^ t14;
    let t23 = t19 ^ y21;
    let y3 = y5 ^ y8;
    // y6 <- stack
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    // y20 <- stack
    let t17 = t4 ^ y20;
    let t21 = t17 ^ t14;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t31 = t22 ^ t26;
    let t25 = t21 ^ t22;
    // y4 -> stack
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let z14 = t29 & y2;
    let z5 = t29 & y7;
    let t30 = t23 ^ t24;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;
    let t43 = t29 ^ t40;
    // y16 <- stack
    let z3 = t43 & y16;
    let tc12 = z3 ^ z5;
    // tc12 -> stack
    // y13 <- stack
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z4 = t40 & y1;
    let tc6 = z3 ^ z4;
    let t34 = t23 ^ t33;
    let t37 = t36 ^ t34;
    let t41 = t40 ^ t37;
    // y10 <- stack
    let z8 = t41 & y10;
    let z17 = t41 & y8;
    let t44 = t33 ^ t37;
    // y15 <- stack
    let z0 = t44 & y15;
    // z17 -> stack
    // y12 <- stack
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z1 = t37 & y6;
    let tc5 = z1 ^ z0;
    let tc11 = tc6 ^ tc5;
    // y4 <- stack
    let z11 = t33 & y4;
    let t42 = t29 ^ t33;
    let t45 = t42 ^ t41;
    // y17 <- stack
    let z7 = t45 & y17;
    let tc8 = z7 ^ tc6;
    // y14 <- stack
    let z16 = t45 & y14;
    // y11 <- stack
    let z6 = t42 & y11;
    let tc16 = z6 ^ tc8;
    // z14 -> stack
    // y9 <- stack
    let z15 = t42 & y9;
    let tc20 = z15 ^ tc16;
    let tc1 = z15 ^ z16;
    let tc2 = z10 ^ tc1;
    let tc21 = tc2 ^ z11;
    let tc3 = z9 ^ tc2;
    let s0 = tc3 ^ tc16;
    let s3 = tc3 ^ tc11;
    let s1 = s3 ^ tc16;
    let tc13 = z13 ^ tc1;
    // u7 <- stack
    let z2 = t33 & u7;
    let tc4 = z0 ^ z2;
    let tc7 = z12 ^ tc4;
    let tc9 = z8 ^ tc7;
    let tc10 = tc8 ^ tc9;
    // z14 <- stack
    let tc17 = z14 ^ tc10;
    let s5 = tc21 ^ tc17;
    let tc26 = tc17 ^ tc20;
    // z17 <- stack
    let s2 = tc26 ^ z17;
    // tc12 <- stack
    let tc14 = tc4 ^ tc12;
    let tc18 = tc13 ^ tc14;
    let s6 = tc10 ^ tc18;
    let s7 = z12 ^ tc18;
    let s4 = tc14 ^ s3;

    state[0] = s7;
    state[1] = s6;
    state[2] = s5;
    state[3] = s4;
    state[4] = s3;
    state[5] = s2;
    state[6] = s1;
    state[7] = s0;
}

fn sub_bytes_nots(state: &mut [u64]) {
    state[0] ^= 0xffffffffffffffff;
    state[1] ^= 0xffffffffffffffff;
    state[5] ^= 0xffffffffffffffff;
    state[6] ^= 0xffffffffffffffff;
}

#[inline(always)]
fn delta_swap_1<W: Word>(a: &mut W, shift: u32, mask: u64) {
    let t = (*a ^ a.shr(shift)) & W::splat(mask);
    *a ^= t ^ t.shl(shift);
}

#[inline(always)]
fn delta_swap_2(a: &mut u64, b: &mut u64, shift: u32, mask: u64) {
    let t = (*a ^ (*b >> shift)) & mask;
    *a ^= t;
    *b ^= t << shift;
}

fn shift_rows_1<W: Word>(state: &mut [W]) {
    for x in state.iter_mut() {
        delta_swap_1(x, 8, 0x00f000ff000f0000);
        delta_swap_1(x, 4, 0x0f0f00000f0f0000);
    }
}

#[inline(always)]
fn shift_rows_2<W: Word>(state: &mut [W]) {
    for x in state.iter_mut() {
        delta_swap_1(x, 8, 0x00ff000000ff0000);
    }
}

fn shift_rows_3<W: Word>(state: &mut [W]) {
    for x in state.iter_mut() {
        delta_swap_1(x, 8, 0x000f00ff00f00000);
        delta_swap_1(x, 4, 0x0f0f00000f0f0000);
    }
}

macro_rules! define_mix_columns {
    ($name:ident, $first:ident, $second:ident) => {
        #[inline(always)]
        #[rustfmt::skip]
        fn $name<W: Word>(state: &mut [W; 8]) {
            let [a0, a1, a2, a3, a4, a5, a6, a7] = *state;
            let (b0, b1, b2, b3, b4, b5, b6, b7) =
                ($first(a0), $first(a1), $first(a2), $first(a3), $first(a4), $first(a5), $first(a6), $first(a7));
            let (c0, c1, c2, c3, c4, c5, c6, c7) =
                (a0 ^ b0, a1 ^ b1, a2 ^ b2, a3 ^ b3, a4 ^ b4, a5 ^ b5, a6 ^ b6, a7 ^ b7);
            state[0] = b0      ^ c7 ^ $second(c0);
            state[1] = b1 ^ c0 ^ c7 ^ $second(c1);
            state[2] = b2 ^ c1      ^ $second(c2);
            state[3] = b3 ^ c2 ^ c7 ^ $second(c3);
            state[4] = b4 ^ c3 ^ c7 ^ $second(c4);
            state[5] = b5 ^ c4      ^ $second(c5);
            state[6] = b6 ^ c5      ^ $second(c6);
            state[7] = b7 ^ c6      ^ $second(c7);
        }
    };
}

define_mix_columns!(mix_columns_0, rotate_rows_1, rotate_rows_2);
define_mix_columns!(mix_columns_1, rotate_rows_and_columns_1_1, rotate_rows_and_columns_2_2);
define_mix_columns!(mix_columns_2, rotate_rows_and_columns_1_2, rotate_rows_2);
define_mix_columns!(mix_columns_3, rotate_rows_and_columns_1_3, rotate_rows_and_columns_2_2);

fn xor_columns(rkeys: &mut [u64], offset: usize, idx_xor: usize, idx_ror: u32) {
    for i in 0..8 {
        let off_i = offset + i;
        let rk = rkeys[off_i - idx_xor] ^ (0x000f000f000f000f & rkeys[off_i].rotate_right(idx_ror));
        rkeys[off_i] = rk
            ^ (0xfff0fff0fff0fff0 & (rk << 4))
            ^ (0xff00ff00ff00ff00 & (rk << 8))
            ^ (0xf000f000f000f000 & (rk << 12));
    }
}

fn bitslice(output: &mut [u64], input0: &[u8], input1: &[u8], input2: &[u8], input3: &[u8]) {
    #[rustfmt::skip]
    fn read_reordered(input: &[u8]) -> u64 {
        (u64::from(input[0x0])        ) |
        (u64::from(input[0x1]) << 0x10) |
        (u64::from(input[0x2]) << 0x20) |
        (u64::from(input[0x3]) << 0x30) |
        (u64::from(input[0x8]) << 0x08) |
        (u64::from(input[0x9]) << 0x18) |
        (u64::from(input[0xa]) << 0x28) |
        (u64::from(input[0xb]) << 0x38)
    }
    let mut t0 = read_reordered(&input0[0x00..0x0c]);
    let mut t4 = read_reordered(&input0[0x04..0x10]);
    let mut t1 = read_reordered(&input1[0x00..0x0c]);
    let mut t5 = read_reordered(&input1[0x04..0x10]);
    let mut t2 = read_reordered(&input2[0x00..0x0c]);
    let mut t6 = read_reordered(&input2[0x04..0x10]);
    let mut t3 = read_reordered(&input3[0x00..0x0c]);
    let mut t7 = read_reordered(&input3[0x04..0x10]);
    swaps(&mut t0, &mut t1, &mut t2, &mut t3, &mut t4, &mut t5, &mut t6, &mut t7);
    output[..8].copy_from_slice(&[t0, t1, t2, t3, t4, t5, t6, t7]);
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn swaps(
    t0: &mut u64,
    t1: &mut u64,
    t2: &mut u64,
    t3: &mut u64,
    t4: &mut u64,
    t5: &mut u64,
    t6: &mut u64,
    t7: &mut u64,
) {
    let m0 = 0x5555555555555555;
    delta_swap_2(t1, t0, 1, m0);
    delta_swap_2(t3, t2, 1, m0);
    delta_swap_2(t5, t4, 1, m0);
    delta_swap_2(t7, t6, 1, m0);
    let m1 = 0x3333333333333333;
    delta_swap_2(t2, t0, 2, m1);
    delta_swap_2(t3, t1, 2, m1);
    delta_swap_2(t6, t4, 2, m1);
    delta_swap_2(t7, t5, 2, m1);
    let m2 = 0x0f0f0f0f0f0f0f0f;
    delta_swap_2(t4, t0, 4, m2);
    delta_swap_2(t5, t1, 4, m2);
    delta_swap_2(t6, t2, 4, m2);
    delta_swap_2(t7, t3, 4, m2);
}

fn inv_bitslice(input: &[u64; 8]) -> [[u8; 16]; 4] {
    let [mut t0, mut t1, mut t2, mut t3, mut t4, mut t5, mut t6, mut t7] = *input;
    swaps(&mut t0, &mut t1, &mut t2, &mut t3, &mut t4, &mut t5, &mut t6, &mut t7);
    #[rustfmt::skip]
    fn write_reordered(columns: u64, output: &mut [u8]) {
        output[0x0] = (columns        ) as u8;
        output[0x1] = (columns >> 0x10) as u8;
        output[0x2] = (columns >> 0x20) as u8;
        output[0x3] = (columns >> 0x30) as u8;
        output[0x8] = (columns >> 0x08) as u8;
        output[0x9] = (columns >> 0x18) as u8;
        output[0xa] = (columns >> 0x28) as u8;
        output[0xb] = (columns >> 0x38) as u8;
    }
    let mut output = [[0u8; 16]; 4];
    write_reordered(t0, &mut output[0][0x00..0x0c]);
    write_reordered(t4, &mut output[0][0x04..0x10]);
    write_reordered(t1, &mut output[1][0x00..0x0c]);
    write_reordered(t5, &mut output[1][0x04..0x10]);
    write_reordered(t2, &mut output[2][0x00..0x0c]);
    write_reordered(t6, &mut output[2][0x04..0x10]);
    write_reordered(t3, &mut output[3][0x00..0x0c]);
    write_reordered(t7, &mut output[3][0x04..0x10]);
    output
}

fn memshift32(buffer: &mut [u64], src_offset: usize) {
    let dst_offset = src_offset + 8;
    for i in (0..8).rev() {
        buffer[dst_offset + i] = buffer[src_offset + i];
    }
}

#[inline(always)]
const fn ror_distance(rows: u32, cols: u32) -> u32 {
    (rows << 4) + (cols << 2)
}

#[inline(always)]
fn rotate_rows_1<W: Word>(x: W) -> W {
    x.ror(ror_distance(1, 0))
}

#[inline(always)]
fn rotate_rows_2<W: Word>(x: W) -> W {
    x.ror(ror_distance(2, 0))
}

#[inline(always)]
fn rotate_rows_and_columns_1_1<W: Word>(x: W) -> W {
    (x.ror(ror_distance(1, 1)) & W::splat(0x0fff0fff0fff0fff))
        | (x.ror(ror_distance(0, 1)) & W::splat(0xf000f000f000f000))
}

#[inline(always)]
fn rotate_rows_and_columns_1_2<W: Word>(x: W) -> W {
    (x.ror(ror_distance(1, 2)) & W::splat(0x00ff00ff00ff00ff))
        | (x.ror(ror_distance(0, 2)) & W::splat(0xff00ff00ff00ff00))
}

#[inline(always)]
fn rotate_rows_and_columns_1_3<W: Word>(x: W) -> W {
    (x.ror(ror_distance(1, 3)) & W::splat(0x000f000f000f000f))
        | (x.ror(ror_distance(0, 3)) & W::splat(0xfff0fff0fff0fff0))
}

#[inline(always)]
fn rotate_rows_and_columns_2_2<W: Word>(x: W) -> W {
    (x.ror(ror_distance(2, 2)) & W::splat(0x00ff00ff00ff00ff))
        | (x.ror(ror_distance(1, 2)) & W::splat(0xff00ff00ff00ff00))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockEncrypt, KeyInit};

    fn reference(key: &[u8; 32], blocks: &[[u8; 16]]) -> Vec<[u8; 16]> {
        let c = aes::Aes256::new(key.into());
        blocks
            .iter()
            .map(|b| {
                let mut x = (*b).into();
                c.encrypt_block(&mut x);
                x.into()
            })
            .collect()
    }

    fn check<W: Word>() {
        for seed in 0..32u32 {
            let key: [u8; 32] = core::array::from_fn(|i| (i as u32 * 31 + seed * 7) as u8);
            let mut blocks: Vec<[u8; 16]> =
                (0..W::BLOCKS).map(|b| core::array::from_fn(|i| (i * 13 + b * 101 + seed as usize) as u8)).collect();
            let want = reference(&key, &blocks);
            let rk = widen::<W>(&key_schedule(&key));
            encrypt_blocks(&rk, &mut blocks);
            assert_eq!(blocks, want, "seed {seed}");
        }
    }

    #[test]
    fn four_blocks_u64() {
        check::<u64>();
    }

    #[test]
    fn eight_blocks_two_lanes() {
        check::<U64x2>();
    }
}
