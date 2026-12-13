package org.tgapir;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Desktop JVM check of the JNI layer: help.getConfig on the test servers. */
public class LiveCheck {
    static String required(String name) {
        String v = System.getenv(name);
        if (v == null || v.isEmpty()) throw new IllegalStateException("set " + name + " (from my.telegram.org)");
        return v;
    }

    public static void main(String[] args) throws Exception {
        NativeClient.Params p = new NativeClient.Params();
        p.apiId = Integer.parseInt(required("TG_API_ID"));
        p.deviceModel = "tgapir LiveCheck";
        p.testServers = true;
        CountDownLatch done = new CountDownLatch(1);
        final long[] got = new long[2];
        NativeClient c = NativeClient.create(p, null, new NativeClient.Callback() {
            public void onResult(long req, ByteBuffer body, long frame) {
                body.order(ByteOrder.LITTLE_ENDIAN);
                got[0] = body.getInt(0) & 0xffffffffL;
                got[1] = body.remaining();
                NativeClient.release(frame);
                done.countDown();
            }
            public void onError(long req, int code, String message) {
                System.out.println("error " + code + " " + message);
                done.countDown();
            }
            public void onFailed(long req, int reason) { System.out.println("failed " + reason); done.countDown(); }
            public void onUpdate(int dc, ByteBuffer body, long frame) { NativeClient.release(frame); }
            public void onAuthKey(int dc, byte[] key) { System.out.println("auth key for dc" + dc + " (" + key.length + " bytes)"); }
            public void onState(int dc, int kind, int state) { System.out.println("dc" + dc + " kind " + kind + " state " + state); }
            public void onNewSession(int dc) { System.out.println("new session dc" + dc); }
        });
        // help.getConfig#c4f9186b
        byte[] req = {(byte) 0x6b, (byte) 0x18, (byte) 0xf9, (byte) 0xc4};
        ByteBuffer direct = ByteBuffer.allocateDirect(4);
        direct.put(req).flip();
        long t0 = System.nanoTime();
        c.invoke(2, NativeClient.KIND_MAIN, direct, 0, 4);
        if (!done.await(30, TimeUnit.SECONDS)) throw new AssertionError("timeout");
        System.out.printf("layer %d, help.getConfig -> constructor %08x, %d bytes in %d ms%n",
                NativeClient.layer(), got[0], got[1], (System.nanoTime() - t0) / 1_000_000);
        if (got[0] != 0xcc1a241eL) throw new AssertionError("expected config#cc1a241e");
        c.close();
    }
}
