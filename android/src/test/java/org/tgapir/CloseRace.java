package org.tgapir;

import java.nio.ByteBuffer;
import java.util.concurrent.atomic.AtomicLong;

/** Calls from many threads racing close(): must never crash the VM. Run with -Xcheck:jni. */
public class CloseRace {
    public static void main(String[] args) throws Exception {
        NativeClient.Callback cb = new NativeClient.Callback() {
            public void onResult(long req, ByteBuffer body, long frame) { NativeClient.release(frame); }
            public void onError(long req, int code, String message) {}
            public void onFailed(long req, int reason) {}
            public void onUpdate(int dc, ByteBuffer body, long frame) { NativeClient.release(frame); }
            public void onAuthKey(int dc, byte[] key) {}
            public void onState(int dc, int kind, int state) {}
            public void onNewSession(int dc) {}
        };
        AtomicLong calls = new AtomicLong(), zeros = new AtomicLong();
        for (int round = 0; round < 30; round++) {
            NativeClient.Params p = new NativeClient.Params();
            p.apiId = 1;
            p.testServers = true;
            final NativeClient c = NativeClient.create(p, null, cb);
            Thread[] ts = new Thread[8];
            for (int i = 0; i < ts.length; i++) {
                ts[i] = new Thread(() -> {
                    ByteBuffer req = ByteBuffer.allocateDirect(4);
                    req.putInt(0, 0x1fb33026);
                    long end = System.nanoTime() + 50_000_000;
                    while (System.nanoTime() < end) {
                        long id = c.invoke(2, NativeClient.KIND_MAIN, req, 0, 4);
                        calls.incrementAndGet();
                        if (id == 0) zeros.incrementAndGet();
                        c.cancel(id);
                        c.setNetworkAvailable(true);
                    }
                });
                ts[i].start();
            }
            Thread.sleep(10);
            c.close();
            for (Thread t : ts) t.join();
        }
        System.out.println("ok: " + calls.get() + " calls, " + zeros.get() + " after close");
    }
}
