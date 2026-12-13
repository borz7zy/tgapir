package org.tgapir.tl;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/**
 * Reads TL values from a {@link ByteBuffer}, from its position to its limit. The buffer's
 * byte order is set to little endian and its position advances as values are read.
 */
public final class TlReader {
    static final int VECTOR = 0x1cb5c415, BOOL_TRUE = 0x997275b5, BOOL_FALSE = 0xbc799737;

    /** Decodes one element of a vector. */
    public interface Item<T> {
        T read(TlReader r);
    }

    private final ByteBuffer b;
    private char[] chars = new char[64];

    public TlReader(ByteBuffer buf) {
        b = buf;
        b.order(ByteOrder.LITTLE_ENDIAN);
    }

    public TlReader(byte[] data) {
        this(ByteBuffer.wrap(data));
    }

    public ByteBuffer buffer() { return b; }
    public int remaining() { return b.remaining(); }

    private void need(int n) {
        if (n < 0 || b.remaining() < n) throw new TlException("truncated TL data", 0);
    }

    public int readInt() { need(4); return b.getInt(); }
    public long readLong() { need(8); return b.getLong(); }
    public double readDouble() { need(8); return b.getDouble(); }

    public boolean readBool() {
        int id = readInt();
        if (id == BOOL_TRUE) return true;
        if (id == BOOL_FALSE) return false;
        throw TlException.unknown(id, "Bool");
    }

    public byte[] readInt128() { return fixed(16); }
    public byte[] readInt256() { return fixed(32); }

    private byte[] fixed(int n) {
        need(n);
        byte[] v = new byte[n];
        b.get(v);
        return v;
    }

    /** Length of a {@code bytes}/{@code string} value; consumes the header. */
    private int lengthHeader() {
        need(1);
        int len = b.get() & 0xff;
        int head = 1;
        if (len == 254) {
            need(3);
            len = (b.get() & 0xff) | (b.get() & 0xff) << 8 | (b.get() & 0xff) << 16;
            head = 4;
        } else if (len == 255) {
            throw new TlException("bad bytes length", 0);
        }
        need(len + ((-(head + len)) & 3));
        return len;
    }

    private void skipPadding(int head, int len) {
        b.position(b.position() + ((-(head + len)) & 3));
    }

    public byte[] readBytes() {
        int len = lengthHeader();
        byte[] v = new byte[len];
        b.get(v);
        skipPadding(len >= 254 ? 4 : 1, len);
        return v;
    }

    /** UTF-8 string; malformed sequences become U+FFFD. */
    public String readString() {
        int len = lengthHeader();
        if (chars.length < len) chars = new char[Math.max(len, chars.length * 2)];
        char[] c = chars;
        int n = 0, end = b.position() + len;
        while (b.position() < end) {
            int x = b.get() & 0xff;
            if (x < 0x80) {
                c[n++] = (char) x;
                continue;
            }
            int extra, cp;
            if (x >= 0xc2 && x < 0xe0) { extra = 1; cp = x & 0x1f; }
            else if (x >= 0xe0 && x < 0xf0) { extra = 2; cp = x & 0x0f; }
            else if (x >= 0xf0 && x < 0xf5) { extra = 3; cp = x & 0x07; }
            else { c[n++] = '�'; continue; }
            int i = 0;
            for (; i < extra && b.position() < end; i++) {
                int y = b.get(b.position()) & 0xff;
                if ((y & 0xc0) != 0x80) break;
                b.get();
                cp = cp << 6 | (y & 0x3f);
            }
            if (i < extra || (extra == 2 && (cp < 0x800 || (cp >= 0xd800 && cp < 0xe000)))
                    || (extra == 3 && (cp < 0x10000 || cp > 0x10ffff))) {
                c[n++] = '�';
            } else if (cp >= 0x10000) {
                cp -= 0x10000;
                c[n++] = (char) (0xd800 + (cp >> 10));
                c[n++] = (char) (0xdc00 + (cp & 0x3ff));
            } else {
                c[n++] = (char) cp;
            }
        }
        skipPadding(len >= 254 ? 4 : 1, len);
        return new String(c, 0, n);
    }

    private int count() {
        int n = readInt();
        // every element takes at least 4 bytes
        if (n < 0 || n > b.remaining() / 4) throw new TlException("bad vector length " + n, 0);
        return n;
    }

    private int vectorHeader() {
        int id = readInt();
        if (id != VECTOR) throw TlException.unknown(id, "Vector");
        return count();
    }

    public <T> List<T> readVector(Item<T> item) { return items(vectorHeader(), item); }
    public <T> List<T> readBareVector(Item<T> item) { return items(count(), item); }

    private <T> List<T> items(int n, Item<T> item) {
        ArrayList<T> v = new ArrayList<>(n);
        for (int i = 0; i < n; i++) v.add(item.read(this));
        return v;
    }

    public int[] readIntVector() { return ints(vectorHeader()); }
    public int[] readBareIntVector() { return ints(count()); }
    public long[] readLongVector() { return longs(vectorHeader()); }
    public long[] readBareLongVector() { return longs(count()); }
    public double[] readDoubleVector() { return doubles(vectorHeader()); }
    public double[] readBareDoubleVector() { return doubles(count()); }

    private int[] ints(int n) {
        int[] v = new int[n];
        for (int i = 0; i < n; i++) v[i] = readInt();
        return v;
    }

    private long[] longs(int n) {
        need(n * 8);
        long[] v = new long[n];
        for (int i = 0; i < n; i++) v[i] = b.getLong();
        return v;
    }

    private double[] doubles(int n) {
        need(n * 8);
        double[] v = new double[n];
        for (int i = 0; i < n; i++) v[i] = b.getDouble();
        return v;
    }

}
