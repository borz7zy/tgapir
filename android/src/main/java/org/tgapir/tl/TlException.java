package org.tgapir.tl;

/** Malformed or unknown TL data. */
public final class TlException extends RuntimeException {
    /** Constructor id that could not be decoded, or 0. */
    public final int constructor;

    public TlException(String message, int constructor) {
        super(message);
        this.constructor = constructor;
    }

    public static TlException unknown(int id, String type) {
        return new TlException(String.format("unknown constructor 0x%08x for %s", id, type), id);
    }
}
