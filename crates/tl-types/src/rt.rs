//! TL runtime: zero-copy reader, append-only writer and the lazy wrappers used by
//! generated code.
//!
//! All generated types are `Copy` and borrow from the buffer they were read from (or
//! from the values the caller built them from), so neither decoding nor encoding
//! allocates.

use core::fmt;
use core::marker::PhantomData;

pub const ID_VECTOR: u32 = 0x1cb5c415;
pub const ID_BOOL_TRUE: u32 = 0x997275b5;
pub const ID_BOOL_FALSE: u32 = 0xbc799737;
pub const ID_TRUE: u32 = 0x3fedd339;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The buffer ended before the object did.
    Eof,
    /// A boxed object started with an id that its type does not have.
    UnknownConstructor { id: u32, ty: &'static str },
    /// A length prefix or count exceeds the remaining input.
    BadLength,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Eof => f.write_str("unexpected end of TL input"),
            Error::UnknownConstructor { id, ty } => write!(f, "unknown constructor {id:#010x} for {ty}"),
            Error::BadLength => f.write_str("bad TL length"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = core::result::Result<T, Error>;

/// Cursor over a TL-encoded buffer. Reads are little-endian and bounds-checked.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    #[inline]
    pub fn pos(&self) -> usize {
        self.pos
    }
    #[inline]
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    #[inline]
    pub fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }
    /// The bytes between `start` (an earlier [`pos`](Self::pos)) and the cursor.
    #[inline]
    pub fn since(&self, start: usize) -> &'a [u8] {
        &self.buf[start..self.pos]
    }
    #[inline]
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(Error::Eof);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    #[inline]
    pub fn advance(&mut self, n: usize) -> Result<()> {
        if self.remaining() < n {
            return Err(Error::Eof);
        }
        self.pos += n;
        Ok(())
    }
    #[inline]
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let s = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(s);
        Ok(a)
    }
    #[inline]
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    #[inline]
    pub fn peek_u32(&self) -> Result<u32> {
        let mut r = *self;
        r.u32()
    }
    #[inline]
    pub fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.array()?))
    }
    #[inline]
    pub fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.array()?))
    }
    #[inline]
    pub fn f64(&mut self) -> Result<f64> {
        Ok(f64::from_le_bytes(self.array()?))
    }
    #[inline]
    pub fn bool(&mut self) -> Result<bool> {
        match self.u32()? {
            ID_BOOL_TRUE => Ok(true),
            ID_BOOL_FALSE => Ok(false),
            id => Err(Error::UnknownConstructor { id, ty: "Bool" }),
        }
    }

    /// Header of a TL `string`/`bytes`: returns (payload length, header length).
    #[inline]
    fn bytes_header(&self) -> Result<(usize, usize)> {
        let b = self.rest();
        let first = *b.first().ok_or(Error::Eof)?;
        if first < 254 {
            Ok((first as usize, 1))
        } else if first == 254 {
            if b.len() < 4 {
                return Err(Error::Eof);
            }
            Ok((b[1] as usize | (b[2] as usize) << 8 | (b[3] as usize) << 16, 4))
        } else {
            Err(Error::BadLength)
        }
    }

    /// A TL `string`/`bytes`, borrowed.
    #[inline]
    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let (len, hdr) = self.bytes_header()?;
        let total = (hdr + len + 3) & !3;
        if self.remaining() < total {
            return Err(Error::Eof);
        }
        let s = &self.buf[self.pos + hdr..self.pos + hdr + len];
        self.pos += total;
        Ok(s)
    }

    #[inline]
    pub fn skip_bytes(&mut self) -> Result<()> {
        let (len, hdr) = self.bytes_header()?;
        self.advance((hdr + len + 3) & !3)
    }

    /// The vector header (`0x1cb5c415` + count) of a boxed vector.
    #[inline]
    pub fn vector_header(&mut self) -> Result<usize> {
        let id = self.u32()?;
        if id != ID_VECTOR {
            return Err(Error::UnknownConstructor { id, ty: "Vector" });
        }
        self.count()
    }

    #[inline]
    pub fn count(&mut self) -> Result<usize> {
        let n = self.i32()?;
        if n < 0 || n as usize > self.remaining() {
            return Err(Error::BadLength);
        }
        Ok(n as usize)
    }

    #[inline]
    pub fn read<T: TlRead<'a>>(&mut self) -> Result<T> {
        T::read(self)
    }
}

/// Decoding from a TL buffer without copying.
pub trait TlRead<'a>: Sized {
    fn read(r: &mut Reader<'a>) -> Result<Self>;
    /// Move past one value without building it.
    #[inline]
    fn skip(r: &mut Reader<'a>) -> Result<()> {
        Self::read(r).map(drop)
    }
    /// Size in bytes of the encoded value when every value of the type has the same size.
    const FIXED_SIZE: Option<usize> = None;
}

/// Encoding into a byte buffer. Callers reserve [`TlWrite::size`] bytes first so the
/// buffer never grows during a write; with a pooled buffer that means no allocation.
pub trait TlWrite {
    fn write(&self, out: &mut Vec<u8>);
    /// Exact encoded size in bytes.
    fn size(&self) -> usize;

    fn to_vec(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.size());
        self.write(&mut v);
        v
    }
}

/// Constructor id of a TL constructor or function.
pub trait Identifiable {
    const CONSTRUCTOR_ID: u32;
}

/// A TL function: the request body plus the type of its answer.
pub trait RemoteCall: TlWrite {
    type Return<'a>: TlRead<'a>;
}

/// Maps a generated type (named with `'static`, e.g. `enums::Updates<'static>`) to its
/// view over a buffer with any lifetime. Lets owners of a buffer name what it holds.
pub trait View: 'static {
    type Of<'a>: TlRead<'a>;
}

// ----- primitives -----

macro_rules! prim {
    ($t:ty, $f:ident, $n:expr) => {
        impl<'a> TlRead<'a> for $t {
            #[inline]
            fn read(r: &mut Reader<'a>) -> Result<Self> {
                r.$f()
            }
            #[inline]
            fn skip(r: &mut Reader<'a>) -> Result<()> {
                r.advance($n)
            }
            const FIXED_SIZE: Option<usize> = Some($n);
        }
        impl TlWrite for $t {
            #[inline]
            fn write(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_le_bytes());
            }
            #[inline]
            fn size(&self) -> usize {
                $n
            }
        }
    };
}
prim!(i32, i32, 4);
prim!(u32, u32, 4);
prim!(i64, i64, 8);
prim!(f64, f64, 8);

impl<'a> TlRead<'a> for bool {
    #[inline]
    fn read(r: &mut Reader<'a>) -> Result<Self> {
        r.bool()
    }
    const FIXED_SIZE: Option<usize> = Some(4);
}
impl TlWrite for bool {
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&if *self { ID_BOOL_TRUE } else { ID_BOOL_FALSE }.to_le_bytes());
    }
    #[inline]
    fn size(&self) -> usize {
        4
    }
}

impl<'a, const N: usize> TlRead<'a> for [u8; N] {
    #[inline]
    fn read(r: &mut Reader<'a>) -> Result<Self> {
        r.array()
    }
    #[inline]
    fn skip(r: &mut Reader<'a>) -> Result<()> {
        r.advance(N)
    }
    const FIXED_SIZE: Option<usize> = Some(N);
}
impl<const N: usize> TlWrite for [u8; N] {
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
    #[inline]
    fn size(&self) -> usize {
        N
    }
}

/// TL `string` / `bytes`. Strings are UTF-8 by protocol but are not validated on read;
/// use [`Bytes::as_str`] to check.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Bytes<'a>(pub &'a [u8]);

impl<'a> Bytes<'a> {
    #[inline]
    pub fn as_str(&self) -> core::result::Result<&'a str, core::str::Utf8Error> {
        core::str::from_utf8(self.0)
    }
    #[inline]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
    /// Encoded size of a payload of `len` bytes.
    #[inline]
    pub const fn encoded_len(len: usize) -> usize {
        let hdr = if len < 254 { 1 } else { 4 };
        (hdr + len + 3) & !3
    }
}

impl<'a> From<&'a str> for Bytes<'a> {
    fn from(s: &'a str) -> Self {
        Bytes(s.as_bytes())
    }
}
impl<'a> From<&'a [u8]> for Bytes<'a> {
    fn from(s: &'a [u8]) -> Self {
        Bytes(s)
    }
}

impl fmt::Debug for Bytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match core::str::from_utf8(self.0) {
            Ok(s) => fmt::Debug::fmt(s, f),
            Err(_) => write!(f, "bytes[{}]", self.0.len()),
        }
    }
}

impl<'a> TlRead<'a> for Bytes<'a> {
    #[inline]
    fn read(r: &mut Reader<'a>) -> Result<Self> {
        r.bytes().map(Bytes)
    }
    #[inline]
    fn skip(r: &mut Reader<'a>) -> Result<()> {
        r.skip_bytes()
    }
}

/// Write a TL `string` header + payload + padding.
#[inline]
pub fn write_bytes(out: &mut Vec<u8>, b: &[u8]) {
    let len = b.len();
    let hdr = if len < 254 {
        out.push(len as u8);
        1
    } else {
        out.extend_from_slice(&[254, len as u8, (len >> 8) as u8, (len >> 16) as u8]);
        4
    };
    out.extend_from_slice(b);
    let pad = ((hdr + len + 3) & !3) - hdr - len;
    out.extend_from_slice(&[0u8; 3][..pad]);
}

impl TlWrite for Bytes<'_> {
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        write_bytes(out, self.0)
    }
    #[inline]
    fn size(&self) -> usize {
        Bytes::encoded_len(self.0.len())
    }
}

// ----- lazy object -----

/// A boxed TL object held lazily: either the encoded bytes (after reading), or a
/// reference to a value (when building a request). Reading a struct only walks past
/// its object fields; [`Obj::get`] decodes one when it is needed.
pub enum Obj<'a, T> {
    Raw(&'a [u8], PhantomData<T>),
    Val(&'a T),
}

impl<T> Clone for Obj<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for Obj<'_, T> {}

impl<'a, T> Obj<'a, T> {
    #[inline]
    pub fn new(v: &'a T) -> Self {
        Obj::Val(v)
    }
    #[inline]
    pub fn from_raw(raw: &'a [u8]) -> Self {
        Obj::Raw(raw, PhantomData)
    }
    /// Encoded bytes, if this object was read from a buffer.
    #[inline]
    pub fn raw(&self) -> Option<&'a [u8]> {
        match self {
            Obj::Raw(b, _) => Some(b),
            Obj::Val(_) => None,
        }
    }
}

impl<'a, T: TlRead<'a> + Copy> Obj<'a, T> {
    /// Decode the object (a copy for a value given by reference).
    #[inline]
    pub fn get(&self) -> Result<T> {
        match self {
            Obj::Raw(b, _) => T::read(&mut Reader::new(b)),
            Obj::Val(v) => Ok(**v),
        }
    }
}

impl<'a, T: TlRead<'a>> TlRead<'a> for Obj<'a, T> {
    #[inline]
    fn read(r: &mut Reader<'a>) -> Result<Self> {
        let start = r.pos();
        T::skip(r)?;
        Ok(Obj::Raw(r.since(start), PhantomData))
    }
    #[inline]
    fn skip(r: &mut Reader<'a>) -> Result<()> {
        T::skip(r)
    }
}

impl<T: TlWrite> TlWrite for Obj<'_, T> {
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Obj::Raw(b, _) => out.extend_from_slice(b),
            Obj::Val(v) => v.write(out),
        }
    }
    #[inline]
    fn size(&self) -> usize {
        match self {
            Obj::Raw(b, _) => b.len(),
            Obj::Val(v) => v.size(),
        }
    }
}

impl<'a, T: TlRead<'a> + Copy + fmt::Debug> fmt::Debug for Obj<'a, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.get() {
            Ok(v) => fmt::Debug::fmt(&v, f),
            Err(e) => write!(f, "<{e}>"),
        }
    }
}

/// Any boxed object, kept as bytes (results of generic functions, `!X` arguments, updates).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RawObject<'a>(pub &'a [u8]);

impl<'a> RawObject<'a> {
    #[inline]
    pub fn constructor_id(&self) -> Option<u32> {
        Reader::new(self.0).peek_u32().ok()
    }
    /// Decode as a concrete type.
    #[inline]
    pub fn decode<T: TlRead<'a>>(&self) -> Result<T> {
        T::read(&mut Reader::new(self.0))
    }
}

impl fmt::Debug for RawObject<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RawObject({:#010x?}, {} bytes)", self.constructor_id(), self.0.len())
    }
}

impl<'a> TlRead<'a> for RawObject<'a> {
    /// Takes the rest of the buffer: a generic result is always the whole answer.
    #[inline]
    fn read(r: &mut Reader<'a>) -> Result<Self> {
        let rest = r.rest();
        r.advance(rest.len())?;
        Ok(RawObject(rest))
    }
}

impl TlWrite for RawObject<'_> {
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.0)
    }
    #[inline]
    fn size(&self) -> usize {
        self.0.len()
    }
}

/// A `!X` argument: any request, borrowed as a trait object.
#[derive(Clone, Copy)]
pub struct Query<'a>(pub &'a dyn TlWrite);

impl fmt::Debug for Query<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Query({} bytes)", self.0.size())
    }
}

impl TlWrite for Query<'_> {
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        self.0.write(out)
    }
    #[inline]
    fn size(&self) -> usize {
        self.0.size()
    }
}

// ----- vectors -----

/// Element encoding inside a vector: boxed (with constructor id) or bare.
pub trait VecElem<'a>: Sized {
    fn read_elem(r: &mut Reader<'a>) -> Result<Self>;
    fn skip_elem(r: &mut Reader<'a>) -> Result<()>;
    fn write_elem(&self, out: &mut Vec<u8>);
    fn size_elem(&self) -> usize;
    const ELEM_SIZE: Option<usize>;
}

impl<'a, T: TlRead<'a> + TlWrite> VecElem<'a> for T {
    #[inline]
    fn read_elem(r: &mut Reader<'a>) -> Result<Self> {
        T::read(r)
    }
    #[inline]
    fn skip_elem(r: &mut Reader<'a>) -> Result<()> {
        T::skip(r)
    }
    #[inline]
    fn write_elem(&self, out: &mut Vec<u8>) {
        self.write(out)
    }
    #[inline]
    fn size_elem(&self) -> usize {
        self.size()
    }
    const ELEM_SIZE: Option<usize> = T::FIXED_SIZE;
}

/// A TL vector held lazily. `BOXED` selects `Vector<T>` (with the `0x1cb5c415` header)
/// or the bare `vector<T>`.
pub enum Vector<'a, T, const BOXED: bool = true> {
    Raw { len: usize, data: &'a [u8], _t: PhantomData<T> },
    Slice(&'a [T]),
}

/// Bare `vector<T>` (no constructor id).
pub type BareVector<'a, T> = Vector<'a, T, false>;

impl<T, const B: bool> Clone for Vector<'_, T, B> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T, const B: bool> Copy for Vector<'_, T, B> {}

impl<T, const B: bool> Default for Vector<'_, T, B> {
    fn default() -> Self {
        Vector::Slice(&[])
    }
}

impl<'a, T, const B: bool> From<&'a [T]> for Vector<'a, T, B> {
    fn from(s: &'a [T]) -> Self {
        Vector::Slice(s)
    }
}
impl<'a, T, const N: usize, const B: bool> From<&'a [T; N]> for Vector<'a, T, B> {
    fn from(s: &'a [T; N]) -> Self {
        Vector::Slice(s)
    }
}

impl<'a, T, const B: bool> Vector<'a, T, B> {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Vector::Raw { len, .. } => *len,
            Vector::Slice(s) => s.len(),
        }
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<'a, T: VecElem<'a> + Copy, const B: bool> Vector<'a, T, B> {
    /// Iterate, decoding each element on the fly.
    #[inline]
    pub fn iter(&self) -> VecIter<'a, T> {
        match *self {
            Vector::Raw { len, data, .. } => VecIter::Raw { r: Reader::new(data), left: len },
            Vector::Slice(s) => VecIter::Slice(s.iter()),
        }
    }
}

pub enum VecIter<'a, T> {
    Raw { r: Reader<'a>, left: usize },
    Slice(core::slice::Iter<'a, T>),
}

impl<'a, T: VecElem<'a> + Copy> Iterator for VecIter<'a, T> {
    type Item = Result<T>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            VecIter::Raw { r, left } => {
                if *left == 0 {
                    return None;
                }
                *left -= 1;
                let v = T::read_elem(r);
                if v.is_err() {
                    *left = 0;
                }
                Some(v)
            }
            VecIter::Slice(it) => it.next().map(|v| Ok(*v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = match self {
            VecIter::Raw { left, .. } => *left,
            VecIter::Slice(it) => it.len(),
        };
        (n, Some(n))
    }
}

impl<'a, T: VecElem<'a>, const B: bool> TlRead<'a> for Vector<'a, T, B> {
    #[inline]
    fn read(r: &mut Reader<'a>) -> Result<Self> {
        let len = if B { r.vector_header()? } else { r.count()? };
        let start = r.pos();
        match T::ELEM_SIZE {
            Some(sz) => r.advance(len.checked_mul(sz).ok_or(Error::BadLength)?)?,
            None => {
                for _ in 0..len {
                    T::skip_elem(r)?;
                }
            }
        }
        Ok(Vector::Raw { len, data: r.since(start), _t: PhantomData })
    }
}

impl<'a, T: VecElem<'a>, const B: bool> TlWrite for Vector<'a, T, B> {
    fn write(&self, out: &mut Vec<u8>) {
        if B {
            out.extend_from_slice(&ID_VECTOR.to_le_bytes());
        }
        out.extend_from_slice(&(self.len() as i32).to_le_bytes());
        match self {
            Vector::Raw { data, .. } => out.extend_from_slice(data),
            Vector::Slice(s) => s.iter().for_each(|v| v.write_elem(out)),
        }
    }
    fn size(&self) -> usize {
        let hdr = if B { 8 } else { 4 };
        hdr + match self {
            Vector::Raw { data, .. } => data.len(),
            Vector::Slice(s) => match T::ELEM_SIZE {
                Some(sz) => sz * s.len(),
                None => s.iter().map(VecElem::size_elem).sum(),
            },
        }
    }
}

impl<'a, T: VecElem<'a> + Copy + fmt::Debug, const B: bool> fmt::Debug for Vector<'a, T, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut l = f.debug_list();
        for v in self.iter() {
            match v {
                Ok(v) => l.entry(&v),
                Err(e) => l.entry(&format_args!("<{e}>")),
            };
        }
        l.finish()
    }
}

// ----- helpers used by generated code -----

#[doc(hidden)]
#[inline]
pub fn read_flags(r: &mut Reader<'_>) -> Result<u32> {
    r.u32()
}

#[doc(hidden)]
#[inline]
pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[doc(hidden)]
#[inline]
pub fn opt_size<T: TlWrite>(v: &Option<T>) -> usize {
    v.as_ref().map_or(0, TlWrite::size)
}
