package org.tgapir;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.tgapir.tl.Api;
import org.tgapir.tl.TlFunction;

/** Typed requests through TlClient on the test servers: help.getConfig, help.getNearestDc. */
public class TlLiveCheck {
    static String required(String name) {
        String v = System.getenv(name);
        if (v == null || v.isEmpty()) throw new IllegalStateException("set " + name + " (from my.telegram.org)");
        return v;
    }

    static <R> R call(TlClient c, TlFunction<R> f) throws InterruptedException {
        CountDownLatch done = new CountDownLatch(1);
        AtomicReference<Object> out = new AtomicReference<>();
        c.invoke(2, NativeClient.KIND_MAIN, f, new TlClient.Result<R>() {
            public void onResult(R r) { out.set(r); done.countDown(); }
            public void onError(int code, String message) { out.set(new RuntimeException(code + " " + message)); done.countDown(); }
        });
        if (!done.await(30, TimeUnit.SECONDS)) throw new AssertionError("timeout");
        if (out.get() instanceof RuntimeException) throw (RuntimeException) out.get();
        @SuppressWarnings("unchecked") R r = (R) out.get();
        return r;
    }

    public static void main(String[] args) throws Exception {
        NativeClient.Params p = new NativeClient.Params();
        p.apiId = Integer.parseInt(required("TG_API_ID"));
        p.deviceModel = "tgapir TlLiveCheck";
        p.testServers = true;
        try (TlClient c = TlClient.create(p, null, null)) {
            long t0 = System.nanoTime();
            Api.TL_config cfg = (Api.TL_config) call(c, new Api.TL_help_getConfig());
            System.out.printf("help.getConfig in %d ms: this_dc=%d test_mode=%b dc_options=%d me_url_prefix=%s%n",
                    (System.nanoTime() - t0) / 1_000_000, cfg.thisDc, cfg.testMode, cfg.dcOptions.size(), cfg.meUrlPrefix);
            for (Api.DcOption o : cfg.dcOptions) {
                Api.TL_dcOption d = (Api.TL_dcOption) o;
                System.out.printf("  dc%d %s:%d%s%s%n", d.id, d.ipAddress, d.port, d.ipv6 ? " ipv6" : "", d.mediaOnly ? " media" : "");
            }
            Api.TL_nearestDc n = (Api.TL_nearestDc) call(c, new Api.TL_help_getNearestDc());
            System.out.printf("help.getNearestDc: country=%s this_dc=%d nearest_dc=%d%n", n.country, n.thisDc, n.nearestDc);

            int count = 50;
            CountDownLatch all = new CountDownLatch(count);
            t0 = System.nanoTime();
            for (int i = 0; i < count; i++) {
                c.invoke(2, NativeClient.KIND_MAIN, new Api.TL_help_getNearestDc(), new TlClient.Result<Api.NearestDc>() {
                    public void onResult(Api.NearestDc r) { all.countDown(); }
                    public void onError(int code, String message) { System.out.println("error " + code + " " + message); all.countDown(); }
                });
            }
            if (!all.await(30, TimeUnit.SECONDS)) throw new AssertionError("timeout");
            System.out.printf("%d pipelined typed requests in %d ms%n", count, (System.nanoTime() - t0) / 1_000_000);
            if (cfg.thisDc != 2 || !cfg.testMode) throw new AssertionError("unexpected config");
        }
    }
}
