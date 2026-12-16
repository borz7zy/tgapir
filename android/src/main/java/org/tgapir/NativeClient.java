package org.tgapir;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Telegram API transport (MTProto 2.0) implemented in Rust.
 *
 * <p>Every method is non-blocking: it only queues work for the native reactor threads.
 * Answers arrive on {@link Callback}, called on a native thread; hand them off quickly.
 *
 * <p>The client keeps no storage: persist the keys given to {@link Callback#onAuthKey}
 * yourself and pass them back to {@link #create} on the next start.
 *
 * <p>Result and update buffers are direct {@link ByteBuffer}s over native memory
 * (little-endian TL). They stay valid until {@link #release(long)} is called with the
 * frame handle passed alongside; call it exactly once per frame, and do not touch the
 * buffer afterwards.
 */
public final class NativeClient implements AutoCloseable {
    static {
        System.loadLibrary("tgapir");
    }

    /** Connection kinds. */
    public static final int KIND_MAIN = 0, KIND_DOWNLOAD = 1, KIND_UPLOAD = 2;
    /** Connection states for {@link Callback#onState}. */
    public static final int STATE_CONNECTING = 0, STATE_HANDSHAKING = 1, STATE_READY = 2, STATE_WAITING = 3, STATE_CLOSED = 4;
    /** Reasons for {@link Callback#onFailed}. */
    public static final int FAIL_CANCELLED = 0, FAIL_SHUTDOWN = 1, FAIL_AUTH_KEY_INVALID = 2, FAIL_NO_SUCH_DC = 3;

    public interface Callback {
        /** TL-encoded answer of request {@code req}. Release {@code frame} when done. */
        void onResult(long req, ByteBuffer body, long frame);
        /** {@code rpc_error} for request {@code req} (e.g. 420 "FLOOD_WAIT_7"). */
        void onError(long req, int code, String message);
        /** The request ended without an answer (see FAIL_*). */
        void onFailed(long req, int reason);
        /** Update (or other unsolicited object) from datacenter {@code dc}. Release {@code frame}. */
        void onUpdate(int dc, ByteBuffer body, long frame);
        /** A new permanent auth key for {@code dc} (256 bytes): store it to stay logged in. */
        void onAuthKey(int dc, byte[] key);
        void onState(int dc, int kind, int state);
        /** The server created a new session: fetch the update difference. */
        void onNewSession(int dc);
    }

    /** Init parameters for {@code initConnection}. */
    public static final class Params {
        public int apiId;
        public String deviceModel = "Android", systemVersion = String.valueOf(System.getProperty("os.version")), appVersion = "1.0";
        public String systemLangCode = "en", langPack = "", langCode = "en";
        public boolean testServers;
        /** Reactor threads; 0 = automatic. */
        public int workers;
    }

    /** Registry id of the native client (not a pointer); 0 once closed. */
    private volatile long handle;

    private NativeClient(long handle) {
        this.handle = handle;
    }

    /**
     * Start a client.
     *
     * @param authKeys known keys as {@code dc -> 256-byte key} pairs, may be empty
     */
    public static NativeClient create(Params p, java.util.Map<Integer, byte[]> authKeys, Callback cb) {
        byte[] packed = null;
        if (authKeys != null && !authKeys.isEmpty()) {
            ByteBuffer b = ByteBuffer.allocate(authKeys.size() * 260).order(ByteOrder.LITTLE_ENDIAN);
            for (java.util.Map.Entry<Integer, byte[]> e : authKeys.entrySet()) {
                if (e.getValue().length != 256) throw new IllegalArgumentException("auth key must be 256 bytes");
                b.putInt(e.getKey()).put(e.getValue());
            }
            packed = b.array();
        }
        long h = nCreate(p.apiId, p.deviceModel, p.systemVersion, p.appVersion, p.systemLangCode,
                p.langPack, p.langCode, p.testServers, p.workers, packed, cb);
        if (h == 0) throw new IllegalStateException("tgapir: failed to start");
        return new NativeClient(h);
    }

    /** Send a TL-serialized request from a direct buffer. Returns the request id, or 0 if the client is closed. */
    public long invoke(int dc, int kind, ByteBuffer direct, int offset, int length) {
        return nInvoke(handle, dc, kind, direct, offset, length);
    }

    /** Send a TL-serialized request from an array. Returns the request id. */
    public long invoke(int dc, int kind, byte[] body) {
        return nInvokeBytes(handle, dc, kind, body, 0, body.length);
    }

    public void cancel(long req) { nCancel(handle, req); }
    public void setNetworkAvailable(boolean available) { nSetNetwork(handle, available); }
    public void pause() { nPause(handle); }
    public void resume() { nResume(handle); }
    /**
     * MTProxy. {@code secret} as in tg://proxy links, hex or base64: 16 bytes (plain), "dd" + 16 bytes
     * (padded) or "ee" + 16 bytes + domain (fake-TLS). {@code host} may be a name: it is resolved off the
     * calling thread, and until then nothing connects directly. {@code host == null} disables the proxy.
     */
    public boolean setProxy(String host, int port, String secret) { return nSetProxy(handle, host, port, secret); }

    /** SOCKS5 proxy; {@code user == null} for no authentication. Disable with {@code setProxy(null, 0, null)}. */
    public boolean setSocksProxy(String host, int port, String user, String password) {
        return nSetSocksProxy(handle, host, port, user, password);
    }
    /** {@link #setDcOptions} flags. */
    public static final int DC_MEDIA_ONLY = 1, DC_CDN = 2;

    /**
     * Replace datacenter addresses (from help.getConfig, CDN entries included).
     * {@code flags}: {@link #DC_MEDIA_ONLY}, {@link #DC_CDN}. CDN datacenters get their own key
     * (see {@link #setCdnKeys}), no PFS or authorization, and never deliver updates.
     */
    public void setDcOptions(int[] ids, String[] ips, int[] ports, int[] flags) { nSetDcs(handle, ids, ips, ports, flags); }
    /**
     * RSA keys of the CDN datacenters: the {@code public_key} PEM strings of help.getCdnConfig.
     * Needed before upload.getCdnFile. Returns how many keys were accepted.
     */
    public int setCdnKeys(String[] pem) { return nSetCdnKeys(handle, pem); }
    /**
     * Decrypt a push notification. {@code secret} is the 256-byte key passed to
     * account.registerDevice, {@code p} the payload's "p" field (base64url).
     * Returns the UTF-8 JSON, or null if the payload is not for this key or is damaged.
     */
    public static byte[] decryptPush(byte[] secret, String p) { return nDecryptPush(secret, p); }
    /** {@code A} and {@code M1} of inputCheckPasswordSRP. */
    public static final class SrpAnswer {
        /** 256 bytes. */
        public final byte[] a;
        /** 32 bytes. */
        public final byte[] m1;

        SrpAnswer(byte[] a, byte[] m1) {
            this.a = a;
            this.m1 = m1;
        }
    }

    /**
     * 2FA: compute {@code A} and {@code M1} for auth.checkPassword (with {@code srp_id} of
     * account.password) for the KDF passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow.
     * Arguments are its {@code salt1, salt2, g, p} and account.password's {@code srp_B};
     * {@code password} is UTF-8 and may be wiped by the caller afterwards.
     *
     * <p>Blocks for ~100 000 PBKDF2 rounds: call it off the UI thread.
     * Returns null if the server's parameters are unsafe (bad prime, g or srp_B).
     */
    public static SrpAnswer srpAnswer(byte[] password, byte[] salt1, byte[] salt2, int g, byte[] p, byte[] srpB) {
        byte[] r = nSrpAnswer(password, salt1, salt2, g, p, srpB);
        if (r == null) return null;
        return new SrpAnswer(java.util.Arrays.copyOfRange(r, 0, 256), java.util.Arrays.copyOfRange(r, 256, 288));
    }

    public void resetAuthKey(int dc) { nResetAuthKey(handle, dc); }
    /** Give back a result/update frame. */
    public static void release(long frame) { nRelease(frame); }
    /** TL layer of the compiled schema. */
    public static int layer() { return nLayer(); }

    @Override
    public synchronized void close() {
        if (handle != 0) {
            nDestroy(handle);
            handle = 0;
        }
    }

    private static native long nCreate(int apiId, String deviceModel, String systemVersion, String appVersion,
            String systemLangCode, String langPack, String langCode, boolean test, int workers, byte[] authKeys, Callback cb);
    private static native void nDestroy(long h);
    private static native long nInvoke(long h, int dc, int kind, ByteBuffer buf, int off, int len);
    private static native long nInvokeBytes(long h, int dc, int kind, byte[] buf, int off, int len);
    private static native void nCancel(long h, long req);
    private static native void nSetNetwork(long h, boolean available);
    private static native void nPause(long h);
    private static native void nResume(long h);
    private static native boolean nSetProxy(long h, String host, int port, String secret);
    private static native boolean nSetSocksProxy(long h, String host, int port, String user, String password);
    private static native void nSetDcs(long h, int[] ids, String[] ips, int[] ports, int[] flags);
    private static native int nSetCdnKeys(long h, String[] pem);
    private static native byte[] nDecryptPush(byte[] secret, String p);
    private static native byte[] nSrpAnswer(byte[] password, byte[] salt1, byte[] salt2, int g, byte[] p, byte[] srpB);
    private static native void nResetAuthKey(long h, int dc);
    private static native void nRelease(long frame);
    private static native int nLayer();
}
