package org.tgapir;

import java.nio.ByteBuffer;
import java.util.HashMap;
import java.util.Map;

import org.tgapir.tl.Api;
import org.tgapir.tl.TlException;
import org.tgapir.tl.TlFunction;
import org.tgapir.tl.TlReader;
import org.tgapir.tl.TlWriter;

/**
 * Typed layer over {@link NativeClient}: requests are generated {@link Api} functions and
 * answers arrive decoded. Callbacks run on a native thread; hand work off quickly.
 *
 * <pre>
 * long id = client.invoke(2, NativeClient.KIND_MAIN, new Api.TL_help_getConfig(), new TlClient.Result&lt;Api.Config&gt;() {
 *     public void onResult(Api.Config c) { ... }
 *     public void onError(int code, String message) { ... }
 * });
 * </pre>
 */
public final class TlClient implements AutoCloseable {
    /** Answer of one request. Exactly one method is called. */
    public interface Result<R> {
        void onResult(R result);

        /** {@code rpc_error} (e.g. 420 "FLOOD_WAIT_7"), or code -1 if the answer could not be decoded. */
        void onError(int code, String message);

        /** The request ended without an answer ({@code NativeClient.FAIL_*}). */
        default void onFailed(int reason) { onError(-2, "FAILED_" + reason); }
    }

    /** Everything that is not an answer. Methods have empty defaults. */
    public interface Listener {
        /** {@code Updates} pushed by the server. Gaps (pts/seq) are the host's to handle. */
        default void onUpdates(int dc, Api.Updates updates) {}

        /** An unsolicited object that is not {@code Updates}, or could not be decoded. */
        default void onUnknown(int dc, int constructor, RuntimeException error) {}

        /** A new permanent auth key for {@code dc}: store it to stay logged in. */
        default void onAuthKey(int dc, byte[] key) {}

        default void onState(int dc, int kind, int state) {}

        /** The server created a new session: fetch the update difference. */
        default void onNewSession(int dc) {}
    }

    private static final class Pending {
        final TlFunction<?> function;
        final Result<?> result;

        Pending(TlFunction<?> function, Result<?> result) {
            this.function = function;
            this.result = result;
        }
    }

    private static final ThreadLocal<TlWriter> WRITER = new ThreadLocal<TlWriter>() {
        @Override protected TlWriter initialValue() { return new TlWriter(); }
    };

    private final NativeClient raw;
    private final Map<Long, Pending> pending = new HashMap<>();

    private TlClient(NativeClient.Params p, Map<Integer, byte[]> authKeys, final Listener listener) {
        raw = NativeClient.create(p, authKeys, new NativeClient.Callback() {
            @Override public void onResult(long req, ByteBuffer body, long frame) {
                Pending q = take(req);
                try {
                    if (q != null) deliver(q, body);
                } finally {
                    NativeClient.release(frame);
                }
            }

            @Override public void onError(long req, int code, String message) {
                Pending q = take(req);
                if (q != null) q.result.onError(code, message);
            }

            @Override public void onFailed(long req, int reason) {
                Pending q = take(req);
                if (q != null) q.result.onFailed(reason);
            }

            @Override public void onUpdate(int dc, ByteBuffer body, long frame) {
                int id = body.remaining() >= 4 ? body.order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt(body.position()) : 0;
                Api.Updates u = null;
                RuntimeException error = null;
                try {
                    u = Api.Updates.read(new TlReader(body));
                } catch (RuntimeException e) {
                    error = e;
                } finally {
                    NativeClient.release(frame);
                }
                if (u != null) listener.onUpdates(dc, u);
                else listener.onUnknown(dc, id, error);
            }

            @Override public void onAuthKey(int dc, byte[] key) { listener.onAuthKey(dc, key); }
            @Override public void onState(int dc, int kind, int state) { listener.onState(dc, kind, state); }
            @Override public void onNewSession(int dc) { listener.onNewSession(dc); }
        });
    }

    /** Start a client; see {@link NativeClient#create}. */
    public static TlClient create(NativeClient.Params p, Map<Integer, byte[]> authKeys, Listener listener) {
        return new TlClient(p, authKeys, listener != null ? listener : new Listener() {});
    }

    /** The untyped client, for raw requests, proxies and network state. */
    public NativeClient raw() { return raw; }

    /**
     * Serialize and send {@code f} to datacenter {@code dc} over a connection of {@code kind}
     * ({@code NativeClient.KIND_*}). Returns the request id, for {@link #cancel}.
     */
    public <R> long invoke(int dc, int kind, TlFunction<R> f, Result<R> result) {
        TlWriter w = WRITER.get().reset();
        f.serialize(w);
        synchronized (pending) {
            long id = raw.invoke(dc, kind, w.buffer(), 0, w.length());
            if (id == 0) throw new IllegalStateException("tgapir: client is closed");
            pending.put(id, new Pending(f, result));
            return id;
        }
    }

    /** Cancel a request: its {@link Result#onFailed} is called with {@code FAIL_CANCELLED}. */
    public void cancel(long req) { raw.cancel(req); }

    private Pending take(long req) {
        synchronized (pending) {
            return pending.remove(req);
        }
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static void deliver(Pending q, ByteBuffer body) {
        Object value;
        try {
            TlReader r = new TlReader(body);
            value = q.function.readResult(r);
        } catch (RuntimeException e) {
            int id = e instanceof TlException ? ((TlException) e).constructor : 0;
            q.result.onError(-1, "TL_DECODE " + (id != 0 ? Api.nameOf(id) + " " : "") + e.getMessage());
            return;
        }
        ((Result) q.result).onResult(value);
    }

    @Override
    public void close() {
        raw.close();
        synchronized (pending) {
            pending.clear();
        }
    }
}
