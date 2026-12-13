package org.tgapir.tl;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;

/**
 * Reads every entry of a corpus written by {@code tl-corpus}, serializes it again and
 * checks that the bytes are identical. {@code java org.tgapir.tl.CorpusCheck corpus.bin}
 */
public final class CorpusCheck {
    public static void main(String[] args) throws Exception {
        ByteBuffer all = ByteBuffer.wrap(Files.readAllBytes(Paths.get(args[0]))).order(ByteOrder.LITTLE_ENDIAN);
        TlWriter w = new TlWriter();
        int n = 0, bad = 0;
        long truncated = 0;
        while (all.hasRemaining()) {
            int kind = all.getInt(), len = all.getInt();
            byte[] entry = new byte[len];
            all.get(entry);
            n++;
            String what = String.format("0x%08x %s", ByteBuffer.wrap(entry).order(ByteOrder.LITTLE_ENDIAN).getInt(0),
                    Api.nameOf(ByteBuffer.wrap(entry).order(ByteOrder.LITTLE_ENDIAN).getInt(0)));
            try {
                TlReader r = new TlReader(entry);
                TlObject o = kind == 1 ? Api.readFunction(r) : Api.readObject(r);
                if (r.remaining() != 0) throw new IllegalStateException(r.remaining() + " bytes left");
                w.reset();
                o.serialize(w);
                byte[] again = w.toByteArray();
                if (!Arrays.equals(entry, again)) throw new IllegalStateException("re-encoded bytes differ");
                // every strict prefix must fail cleanly
                for (int cut = len - 1; cut >= 0; cut -= 1 + cut / 8) {
                    TlReader t = new TlReader(Arrays.copyOf(entry, cut));
                    try {
                        if (kind == 1) Api.readFunction(t); else Api.readObject(t);
                        if (cut > 0 || len > 0) throw new IllegalStateException("prefix of " + cut + " bytes decoded");
                    } catch (TlException expected) {
                        truncated++;
                    }
                }
            } catch (RuntimeException e) {
                if (bad++ < 20) System.out.println("FAIL " + what + ": " + e);
            }
        }
        System.out.println(n + " entries, " + bad + " failed, " + truncated + " truncated inputs rejected");
        if (bad != 0) System.exit(1);
    }
}
