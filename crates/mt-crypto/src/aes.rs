//! AES-256 in the two modes MTProto uses: IGE (message encryption) and CTR
//! (obfuscated transports). Everything works in place.
//!
//! Backends: AES-NI on x86/x86_64 and ARMv8 AES on aarch64 (via the `aes` crate with
//! runtime detection), and a table-driven implementation on 32-bit ARM, where the
//! `aes` crate's constant-time fixslice code is several times slower.

#[cfg(not(any(target_arch = "arm", feature = "table-aes")))]
mod backend {
    use aes::Aes256;
    use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};

    pub struct Enc(Aes256);
    pub struct Dec(Aes256);

    impl Enc {
        #[inline]
        pub fn new(key: &[u8; 32]) -> Self {
            Enc(Aes256::new(key.into()))
        }
        #[inline]
        pub fn encrypt_block(&self, b: &mut [u8; 16]) {
            self.0.encrypt_block(b.into());
        }
        /// Encrypt independent blocks (pipelined by the hardware backends).
        #[inline]
        pub fn encrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
            // SAFETY: `aes::Block` is `GenericArray<u8, U16>`, a `#[repr(transparent)]`
            // wrapper with the size and alignment of `[u8; 16]`.
            let ga: &mut [aes::Block] =
                unsafe { core::slice::from_raw_parts_mut(blocks.as_mut_ptr().cast(), blocks.len()) };
            self.0.encrypt_blocks(ga);
        }
    }

    impl Dec {
        #[inline]
        pub fn new(key: &[u8; 32]) -> Self {
            Dec(Aes256::new(key.into()))
        }
        #[inline]
        pub fn decrypt_block(&self, b: &mut [u8; 16]) {
            self.0.decrypt_block(b.into());
        }
    }
}

#[cfg(any(target_arch = "arm", feature = "table-aes"))]
mod backend {
    use crate::aes_tt::{Aes256Dec, Aes256Enc};

    pub struct Enc(Aes256Enc);
    pub struct Dec(Aes256Dec);

    impl Enc {
        #[inline]
        pub fn new(key: &[u8; 32]) -> Self {
            Enc(Aes256Enc::new(key))
        }
        #[inline]
        pub fn encrypt_block(&self, b: &mut [u8; 16]) {
            self.0.encrypt_block(b);
        }
        #[inline]
        pub fn encrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
            for b in blocks {
                self.0.encrypt_block(b);
            }
        }
    }

    impl Dec {
        #[inline]
        pub fn new(key: &[u8; 32]) -> Self {
            Dec(Aes256Dec::new(key))
        }
        #[inline]
        pub fn decrypt_block(&self, b: &mut [u8; 16]) {
            self.0.decrypt_block(b);
        }
    }
}

pub use backend::{Dec as Aes256Dec, Enc as Aes256Enc};

#[inline(always)]
fn xor16(a: &mut [u8; 16], b: &[u8; 16]) {
    let x = u128::from_ne_bytes(*a) ^ u128::from_ne_bytes(*b);
    *a = x.to_ne_bytes();
}

#[inline(always)]
fn blocks_mut(data: &mut [u8]) -> &mut [[u8; 16]] {
    assert!(data.len().is_multiple_of(16), "IGE data must be a multiple of 16 bytes");
    let (blocks, rest) = data.as_chunks_mut::<16>();
    debug_assert!(rest.is_empty());
    blocks
}

/// AES-256-IGE encryption in place. `data.len()` must be a multiple of 16.
pub fn ige_encrypt(data: &mut [u8], key: &[u8; 32], iv: &[u8; 32]) {
    let enc = Aes256Enc::new(key);
    ige_encrypt_with(&enc, data, iv);
}

/// AES-256-IGE decryption in place. `data.len()` must be a multiple of 16.
pub fn ige_decrypt(data: &mut [u8], key: &[u8; 32], iv: &[u8; 32]) {
    let dec = Aes256Dec::new(key);
    ige_decrypt_with(&dec, data, iv);
}

#[inline]
pub fn ige_encrypt_with(enc: &Aes256Enc, data: &mut [u8], iv: &[u8; 32]) {
    let mut c_prev: [u8; 16] = iv[..16].try_into().unwrap();
    let mut p_prev: [u8; 16] = iv[16..].try_into().unwrap();
    for b in blocks_mut(data) {
        let p = *b;
        xor16(b, &c_prev);
        enc.encrypt_block(b);
        xor16(b, &p_prev);
        c_prev = *b;
        p_prev = p;
    }
}

#[inline]
pub fn ige_decrypt_with(dec: &Aes256Dec, data: &mut [u8], iv: &[u8; 32]) {
    let mut c_prev: [u8; 16] = iv[..16].try_into().unwrap();
    let mut p_prev: [u8; 16] = iv[16..].try_into().unwrap();
    for b in blocks_mut(data) {
        let c = *b;
        xor16(b, &p_prev);
        dec.decrypt_block(b);
        xor16(b, &c_prev);
        c_prev = c;
        p_prev = *b;
    }
}

const CTR_BATCH: usize = 8;

/// AES-256-CTR keystream (big-endian 128-bit counter), as used by obfuscated2.
/// Keystream is produced 8 blocks at a time so hardware backends can pipeline.
pub struct AesCtr {
    #[cfg_attr(all(target_arch = "arm", feature = "neon-armv7"), allow(dead_code))]
    enc: Aes256Enc,
    /// 32-bit ARM with NEON: bitsliced keystream, 8 blocks per pass.
    #[cfg(all(target_arch = "arm", feature = "neon-armv7"))]
    bs: Box<[crate::bitslice::neon::V; 120]>,
    counter: u128,
    ks: [[u8; 16]; CTR_BATCH],
    pos: usize,
}

impl AesCtr {
    pub fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        AesCtr {
            enc: Aes256Enc::new(key),
            #[cfg(all(target_arch = "arm", feature = "neon-armv7"))]
            bs: Box::new(crate::bitslice::widen(&crate::bitslice::key_schedule(key))),
            counter: u128::from_be_bytes(*iv),
            ks: [[0; 16]; CTR_BATCH],
            pos: CTR_BATCH * 16,
        }
    }

    #[inline]
    fn refill(&mut self) {
        for b in &mut self.ks {
            *b = self.counter.to_be_bytes();
            self.counter = self.counter.wrapping_add(1);
        }
        #[cfg(all(target_arch = "arm", feature = "neon-armv7"))]
        crate::bitslice::encrypt_blocks(&self.bs, &mut self.ks);
        #[cfg(not(all(target_arch = "arm", feature = "neon-armv7")))]
        self.enc.encrypt_blocks(&mut self.ks);
        self.pos = 0;
    }

    /// XOR the keystream into `data` in place.
    pub fn apply(&mut self, mut data: &mut [u8]) {
        const KS: usize = CTR_BATCH * 16;
        // Drain what is left of the current batch.
        if self.pos < KS {
            let n = data.len().min(KS - self.pos);
            let ks = self.ks.as_flattened();
            for (d, k) in data[..n].iter_mut().zip(&ks[self.pos..self.pos + n]) {
                *d ^= k;
            }
            self.pos += n;
            data = &mut data[n..];
        }
        // Whole batches, XORed 16 bytes at a time.
        while data.len() >= KS {
            self.refill();
            let (chunk, rest) = data.split_at_mut(KS);
            let (blocks, _) = chunk.as_chunks_mut::<16>();
            for (b, k) in blocks.iter_mut().zip(&self.ks) {
                xor16(b, k);
            }
            self.pos = KS;
            data = rest;
        }
        if !data.is_empty() {
            self.refill();
            let ks = self.ks.as_flattened();
            for (d, k) in data.iter_mut().zip(ks) {
                *d ^= k;
            }
            self.pos = data.len();
        }
    }
}

impl Drop for AesCtr {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self.ks.as_flattened_mut());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn ige_matches_openssl() {
        // Reference: OpenSSL AES_ige_encrypt.
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let iv: [u8; 32] = core::array::from_fn(|i| 100 + i as u8);
        let plain: Vec<u8> = (0..64).map(|i: u32| (i * 7 + 3) as u8).collect();
        let mut data = plain.clone();
        ige_encrypt(&mut data, &key, &iv);
        assert_eq!(
            data,
            hex(
                "b1558c09fe02f8becabd61286c912b60285bba5790d4828ea98199e7d606f40367ba8a99cffa54faa69ed9e90995e4eb67bb674b8e8584512e33bb540c0534cd"
            )
        );
        ige_decrypt(&mut data, &key, &iv);
        assert_eq!(data, plain);
    }

    #[test]
    fn table_backend_matches_hardware_backend() {
        use crate::aes_tt;
        for seed in 0..64u8 {
            let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(seed));
            let blk: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(seed).wrapping_add(7));
            let mut a = blk;
            let mut b = blk;
            Aes256Enc::new(&key).encrypt_block(&mut a);
            aes_tt::Aes256Enc::new(&key).encrypt_block(&mut b);
            assert_eq!(a, b);
            aes_tt::Aes256Dec::new(&key).decrypt_block(&mut b);
            assert_eq!(b, blk);
        }
    }

    #[test]
    fn ctr_chunking_is_transparent() {
        let key = [3u8; 32];
        let iv = [0xffu8; 16]; // counter wraps
        let data: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        let mut whole = data.clone();
        AesCtr::new(&key, &iv).apply(&mut whole);
        for split in [1usize, 15, 16, 17, 127, 128, 129, 500] {
            let mut parts = data.clone();
            let mut c = AesCtr::new(&key, &iv);
            let mut off = 0;
            while off < parts.len() {
                let end = (off + split).min(parts.len());
                c.apply(&mut parts[off..end]);
                off = end;
            }
            assert_eq!(parts, whole, "split {split}");
        }
        // first block = AES(iv)
        let mut b = iv;
        Aes256Enc::new(&key).encrypt_block(&mut b);
        let ks: Vec<u8> = whole[..16].iter().zip(&data[..16]).map(|(a, b)| a ^ b).collect();
        assert_eq!(ks, b);
    }
}
