//! Pooled buffers.
//!
//! A [`BufMut`] is a uniquely owned, growable buffer taken from a process-wide pool;
//! [`BufMut::freeze`] turns it into a cheaply clonable [`Bytes`] without copying, and
//! slices of it ([`Bytes::slice`]) share the same storage. When the last handle drops,
//! the storage (the `Arc` and the vector's capacity) goes back to the pool, so a steady
//! stream of packets does not touch the allocator.

use std::ops::{Deref, DerefMut, Range};
use std::sync::{Arc, LazyLock};

use crossbeam_queue::ArrayQueue;

struct Class {
    cap: usize,
    q: ArrayQueue<Arc<Vec<u8>>>,
}

struct Pool {
    classes: [Class; 3],
}

static POOL: LazyLock<Pool> = LazyLock::new(|| Pool {
    classes: [
        Class { cap: 16 * 1024, q: ArrayQueue::new(256) },
        Class { cap: 160 * 1024, q: ArrayQueue::new(32) },
        Class { cap: 1088 * 1024, q: ArrayQueue::new(8) },
    ],
});

impl Pool {
    #[inline]
    fn class_for(&self, cap: usize) -> Option<&Class> {
        self.classes.iter().find(|c| cap <= c.cap)
    }

    fn take(&self, min: usize) -> Arc<Vec<u8>> {
        match self.class_for(min) {
            Some(c) => c.q.pop().unwrap_or_else(|| Arc::new(Vec::with_capacity(c.cap))),
            None => Arc::new(Vec::with_capacity(min)),
        }
    }

    fn give(&self, mut a: Arc<Vec<u8>>) {
        let Some(v) = Arc::get_mut(&mut a) else { return };
        let cap = v.capacity();
        // Only buffers that still have their class capacity go back (no shrinking games).
        if let Some(c) = self.classes.iter().find(|c| c.cap == cap) {
            v.clear();
            let _ = c.q.push(a);
        }
    }
}

/// Uniquely owned pooled buffer.
pub struct BufMut {
    inner: Option<Arc<Vec<u8>>>,
}

impl BufMut {
    /// A buffer with room for at least `cap` bytes.
    #[inline]
    pub fn with_capacity(cap: usize) -> Self {
        BufMut { inner: Some(POOL.take(cap)) }
    }

    #[inline]
    pub fn vec(&mut self) -> &mut Vec<u8> {
        // Unique by construction: no Bytes exists until `freeze`.
        Arc::get_mut(self.inner.as_mut().unwrap()).expect("BufMut is unique")
    }

    /// Make room for `extra` more bytes, moving to a larger class if needed.
    pub fn reserve(&mut self, extra: usize) {
        let need = self.len() + extra;
        if need <= self.capacity() {
            return;
        }
        let mut bigger = BufMut::with_capacity(need);
        bigger.vec().extend_from_slice(self);
        bigger.vec().reserve(extra);
        *self = bigger;
    }

    /// Share the contents without copying.
    #[inline]
    pub fn freeze(mut self) -> Bytes {
        let a = self.inner.take().unwrap();
        let len = a.len();
        Bytes { inner: Some(a), range: 0..len }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.as_ref().unwrap().capacity()
    }
}

impl Deref for BufMut {
    type Target = Vec<u8>;
    #[inline]
    fn deref(&self) -> &Vec<u8> {
        self.inner.as_ref().unwrap()
    }
}

impl DerefMut for BufMut {
    #[inline]
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        self.vec()
    }
}

impl Drop for BufMut {
    fn drop(&mut self) {
        if let Some(a) = self.inner.take() {
            POOL.give(a);
        }
    }
}

impl std::fmt::Debug for BufMut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BufMut({} bytes)", self.len())
    }
}

/// Shared, immutable view into pooled storage.
pub struct Bytes {
    inner: Option<Arc<Vec<u8>>>,
    range: Range<usize>,
}

impl Bytes {
    /// A sub-range sharing the same storage.
    #[inline]
    pub fn slice(&self, r: Range<usize>) -> Bytes {
        assert!(r.start <= r.end && r.end <= self.range.len());
        Bytes { inner: self.inner.clone(), range: self.range.start + r.start..self.range.start + r.end }
    }

    /// Copy out of the pool (e.g. a small value kept for a long time).
    pub fn copy_from_slice(s: &[u8]) -> Bytes {
        let mut b = BufMut::with_capacity(s.len());
        b.extend_from_slice(s);
        b.freeze()
    }

    /// Recover unique ownership if this is the only handle (and covers everything).
    pub fn try_into_mut(mut self) -> Result<BufMut, Bytes> {
        let Some(a) = self.inner.as_mut() else { return Err(self) };
        if self.range.start == 0 && self.range.end == a.len() && Arc::get_mut(a).is_some() {
            Ok(BufMut { inner: self.inner.take() })
        } else {
            Err(self)
        }
    }
}

impl Clone for Bytes {
    #[inline]
    fn clone(&self) -> Self {
        Bytes { inner: self.inner.clone(), range: self.range.clone() }
    }
}

impl Deref for Bytes {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        match &self.inner {
            Some(a) => &a[self.range.clone()],
            None => &[],
        }
    }
}

impl Default for Bytes {
    /// Empty, without storage.
    fn default() -> Self {
        Bytes { inner: None, range: 0..0 }
    }
}

impl AsRef<[u8]> for Bytes {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl Drop for Bytes {
    fn drop(&mut self) {
        if let Some(a) = self.inner.take() {
            POOL.give(a);
        }
    }
}

impl std::fmt::Debug for Bytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bytes({} bytes)", self.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_is_recycled() {
        let p = {
            let mut b = BufMut::with_capacity(100);
            b.extend_from_slice(b"hello");
            let f = b.freeze();
            let s = f.slice(1..4);
            assert_eq!(&*s, b"ell");
            drop(f);
            Arc::as_ptr(s.inner.as_ref().unwrap()) as usize
        };
        // The storage went back to the pool: the next take of the class reuses it.
        let mut found = false;
        let mut held = Vec::new();
        for _ in 0..300 {
            let b = BufMut::with_capacity(10);
            if Arc::as_ptr(b.inner.as_ref().unwrap()) as usize == p {
                found = true;
                assert!(b.is_empty());
                break;
            }
            held.push(b);
        }
        assert!(found);
    }

    #[test]
    fn reserve_moves_class() {
        let mut b = BufMut::with_capacity(10);
        b.extend_from_slice(&[1; 100]);
        b.reserve(200 * 1024);
        assert!(b.capacity() >= 200 * 1024 + 100);
        assert_eq!(&b[..100], &[1; 100][..]);
    }
}
