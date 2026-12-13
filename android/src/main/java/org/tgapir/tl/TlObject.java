package org.tgapir.tl;

/** A TL constructor or function. */
public abstract class TlObject {
    /** Constructor id. */
    public abstract int constructor();

    /** Writes the boxed object (constructor id, then the fields). */
    public abstract void serialize(TlWriter w);

    @Override
    public String toString() {
        String n = Api.nameOf(constructor());
        return n != null ? n : String.format("0x%08x", constructor());
    }
}
