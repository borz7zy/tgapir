package org.tgapir.tl;

/** A request whose answer decodes to {@code R}. */
public abstract class TlFunction<R> extends TlObject {
    /** Decodes the answer (the body of {@code rpc_result}). */
    public abstract R readResult(TlReader r);
}
