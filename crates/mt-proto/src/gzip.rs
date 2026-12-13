//! `gzip_packed` inflation into pooled buffers.

use flate2::{Decompress, FlushDecompress, Status};

use crate::buf::BufMut;

/// Largest inflated object accepted (protects against decompression bombs).
pub const MAX_INFLATED: usize = 64 << 20;

/// Offset of the raw deflate stream inside a gzip member (RFC 1952 header).
fn deflate_start(d: &[u8]) -> Option<usize> {
    if d.len() < 18 || d[0] != 0x1f || d[1] != 0x8b || d[2] != 8 {
        return None;
    }
    let flg = d[3];
    let mut p = 10;
    if flg & 4 != 0 {
        let xlen = u16::from_le_bytes([*d.get(p)?, *d.get(p + 1)?]) as usize;
        p += 2 + xlen;
    }
    for bit in [8u8, 16] {
        if flg & bit != 0 {
            p += d.get(p..)?.iter().position(|&b| b == 0)? + 1;
        }
    }
    if flg & 2 != 0 {
        p += 2;
    }
    (p < d.len()).then_some(p)
}

/// Inflate a gzip member into a pooled buffer.
pub fn gunzip(data: &[u8]) -> Option<BufMut> {
    let start = deflate_start(data)?;
    let isize = u32::from_le_bytes(data[data.len() - 4..].try_into().ok()?) as usize;
    let hint = isize.clamp(64, MAX_INFLATED);
    let mut out = BufMut::with_capacity(hint);
    let mut z = Decompress::new(false);
    let input = &data[start..data.len() - 8];
    loop {
        let consumed = z.total_in() as usize;
        let produced = z.total_out();
        let (len, cap) = (out.len(), out.capacity());
        if len == cap {
            if len >= MAX_INFLATED {
                return None;
            }
            out.reserve(len.max(4096));
        }
        let v = out.vec();
        match z.decompress_vec(&input[consumed..], v, FlushDecompress::Finish).ok()? {
            Status::StreamEnd => return Some(out),
            Status::Ok | Status::BufError => {
                // No progress with room left in the output: the input is truncated.
                if z.total_in() as usize == consumed && z.total_out() == produced && v.len() < v.capacity() {
                    return None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn inflates() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(&data).unwrap();
        let gz = e.finish().unwrap();
        let out = gunzip(&gz).unwrap();
        assert_eq!(&out[..], &data[..]);
        assert!(gunzip(&gz[..gz.len() / 2]).is_none());
    }
}
