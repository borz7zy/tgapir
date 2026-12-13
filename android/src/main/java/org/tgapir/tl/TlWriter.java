package org.tgapir.tl;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;

/**
 * Writes TL values into a growing direct {@link ByteBuffer}. Reuse one writer per thread:
 * {@link #reset()} keeps the buffer, so steady-state serialization does not allocate.
 */
public final class TlWriter {
    /** Encodes one element of a vector. */
    public interface Item<T> {
        void write(TlWriter w, T v);
    }

    private ByteBuffer b;

    public TlWriter() { this(4096); }

    public TlWriter(int capacity) {
        b = ByteBuffer.allocateDirect(Math.max(capacity, 64)).order(ByteOrder.LITTLE_ENDIAN);
    }

    public TlWriter reset() { b.clear(); return this; }

    /** Bytes written so far. */
    public int length() { return b.position(); }

    /** The direct buffer; the data is at {@code [0, length())}. */
    public ByteBuffer buffer() { return b; }

    public byte[] toByteArray() {
        byte[] v = new byte[b.position()];
        ByteBuffer d = b.duplicate();
        d.flip();
        d.get(v);
        return v;
    }

    private void ensure(int n) {
        if (b.remaining() >= n) return;
        int cap = Math.max(b.capacity() * 2, b.position() + n);
        ByteBuffer nb = ByteBuffer.allocateDirect(cap).order(ByteOrder.LITTLE_ENDIAN);
        b.flip();
        nb.put(b);
        b = nb;
    }

    public void writeInt(int v) { ensure(4); b.putInt(v); }
    public void writeLong(long v) { ensure(8); b.putLong(v); }
    public void writeDouble(double v) { ensure(8); b.putDouble(v); }
    public void writeBool(boolean v) { writeInt(v ? TlReader.BOOL_TRUE : TlReader.BOOL_FALSE); }
    public void writeBool(Boolean v) { writeBool(v.booleanValue()); }
    public void writeInt(Integer v) { writeInt(v.intValue()); }
    public void writeLong(Long v) { writeLong(v.longValue()); }
    public void writeDouble(Double v) { writeDouble(v.doubleValue()); }

    public void writeInt128(byte[] v) { fixed(v, 16); }
    public void writeInt256(byte[] v) { fixed(v, 32); }

    private void fixed(byte[] v, int n) {
        if (v.length != n) throw new IllegalArgumentException("expected " + n + " bytes, got " + v.length);
        ensure(n);
        b.put(v);
    }

    private void lengthHeader(int len) {
        if (len > 0xffffff) throw new IllegalArgumentException("TL bytes too long: " + len);
        ensure(len + 8);
        if (len < 254) {
            b.put((byte) len);
        } else {
            b.put((byte) 254).put((byte) len).put((byte) (len >> 8)).put((byte) (len >> 16));
        }
    }

    private void padding(int len) {
        for (int p = (-((len < 254 ? 1 : 4) + len)) & 3; p > 0; p--) b.put((byte) 0);
    }

    public void writeBytes(byte[] v) { writeBytes(v, 0, v.length); }

    public void writeBytes(byte[] v, int off, int len) {
        lengthHeader(len);
        b.put(v, off, len);
        padding(len);
    }

    /** UTF-8, encoded straight into the buffer; unpaired surrogates become '?'. */
    public void writeString(String s) {
        int n = s.length(), len = 0;
        for (int i = 0; i < n; i++) {
            char c = s.charAt(i);
            if (c < 0x80) len += 1;
            else if (c < 0x800) len += 2;
            else if (Character.isHighSurrogate(c) && i + 1 < n && Character.isLowSurrogate(s.charAt(i + 1))) { len += 4; i++; }
            else if (Character.isSurrogate(c)) len += 1;
            else len += 3;
        }
        lengthHeader(len);
        for (int i = 0; i < n; i++) {
            char c = s.charAt(i);
            if (c < 0x80) {
                b.put((byte) c);
            } else if (c < 0x800) {
                b.put((byte) (0xc0 | c >> 6)).put((byte) (0x80 | (c & 0x3f)));
            } else if (Character.isHighSurrogate(c) && i + 1 < n && Character.isLowSurrogate(s.charAt(i + 1))) {
                int cp = Character.toCodePoint(c, s.charAt(++i));
                b.put((byte) (0xf0 | cp >> 18)).put((byte) (0x80 | ((cp >> 12) & 0x3f)))
                        .put((byte) (0x80 | ((cp >> 6) & 0x3f))).put((byte) (0x80 | (cp & 0x3f)));
            } else if (Character.isSurrogate(c)) {
                b.put((byte) '?');
            } else {
                b.put((byte) (0xe0 | c >> 12)).put((byte) (0x80 | ((c >> 6) & 0x3f))).put((byte) (0x80 | (c & 0x3f)));
            }
        }
        padding(len);
    }

    public void writeObject(TlObject o) { o.serialize(this); }

    public <T> void writeVector(List<T> v, Item<T> item) {
        writeInt(TlReader.VECTOR);
        writeBareVector(v, item);
    }

    public <T> void writeBareVector(List<T> v, Item<T> item) {
        int n = v.size();
        writeInt(n);
        for (int i = 0; i < n; i++) item.write(this, v.get(i));
    }

    public void writeIntVector(int[] v) { writeInt(TlReader.VECTOR); writeBareIntVector(v); }
    public void writeLongVector(long[] v) { writeInt(TlReader.VECTOR); writeBareLongVector(v); }
    public void writeDoubleVector(double[] v) { writeInt(TlReader.VECTOR); writeBareDoubleVector(v); }

    public void writeBareIntVector(int[] v) {
        ensure(4 + v.length * 4);
        b.putInt(v.length);
        for (int x : v) b.putInt(x);
    }

    public void writeBareLongVector(long[] v) {
        ensure(4 + v.length * 8);
        b.putInt(v.length);
        for (long x : v) b.putLong(x);
    }

    public void writeBareDoubleVector(double[] v) {
        ensure(4 + v.length * 8);
        b.putInt(v.length);
        for (double x : v) b.putDouble(x);
    }
}
