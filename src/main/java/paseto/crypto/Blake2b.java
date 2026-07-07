package paseto.crypto;

import java.util.Arrays;

/**
 * BLAKE2b (RFC 7693), one-shot, supporting a key and a variable output length.
 *
 * <p>PASETO v4.local uses BLAKE2b both as a keyed KDF (to derive the encryption
 * key/nonce and the auth key) and as the MAC over the pre-auth encoding. The JDK
 * has no BLAKE2b provider, so it is implemented here to keep the extension free
 * of third-party runtime dependencies. Validated against the official PASETO v4
 * test vectors.</p>
 */
public final class Blake2b {

    private static final long[] IV = {
            0x6a09e667f3bcc908L, 0xbb67ae8584caa73bL, 0x3c6ef372fe94f82bL, 0xa54ff53a5f1d36f1L,
            0x510e527fade682d1L, 0x9b05688c2b3e6c1fL, 0x1f83d9abfb41bd6bL, 0x5be0cd19137e2179L
    };

    private static final byte[][] SIGMA = {
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
            {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
            {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
            {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
            {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
            {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
            {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
            {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
            {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
            {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
            {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3}
    };

    private Blake2b() {
    }

    /** One-shot keyed BLAKE2b. {@code key} may be empty; {@code outLen} is 1..64. */
    public static byte[] digest(byte[] key, byte[] message, int outLen) {
        if (outLen < 1 || outLen > 64) {
            throw new IllegalArgumentException("BLAKE2b output length must be 1..64");
        }
        long[] h = IV.clone();
        h[0] ^= 0x01010000L ^ ((long) key.length << 8) ^ outLen;

        long t = 0;
        byte[] data = message;
        int offset = 0;

        if (key.length > 0) {
            byte[] keyBlock = new byte[128];
            System.arraycopy(key, 0, keyBlock, 0, key.length);
            if (data.length == 0) {
                compress(h, keyBlock, 0, 128, true);
                return extract(h, outLen);
            }
            compress(h, keyBlock, 0, 128, false);
            t = 128;
        }

        while (data.length - offset > 128) {
            t += 128;
            compress(h, data, offset, t, false);
            offset += 128;
        }
        int rem = data.length - offset;
        byte[] last = new byte[128];
        System.arraycopy(data, offset, last, 0, rem);
        t += rem;
        compress(h, last, 0, t, true);
        return extract(h, outLen);
    }

    private static void compress(long[] h, byte[] block, int off, long t, boolean last) {
        long[] m = new long[16];
        for (int i = 0; i < 16; i++) {
            m[i] = leLong(block, off + i * 8);
        }
        long[] v = new long[16];
        System.arraycopy(h, 0, v, 0, 8);
        System.arraycopy(IV, 0, v, 8, 8);
        v[12] ^= t;             // low 64 bits of the counter
        // v[13] ^= 0 (high 64 bits are zero for our message sizes)
        if (last) {
            v[14] ^= 0xFFFFFFFFFFFFFFFFL;
        }
        for (int r = 0; r < 12; r++) {
            byte[] s = SIGMA[r];
            g(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for (int i = 0; i < 8; i++) {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }

    private static void g(long[] v, int a, int b, int c, int d, long x, long y) {
        v[a] = v[a] + v[b] + x;
        v[d] = Long.rotateRight(v[d] ^ v[a], 32);
        v[c] = v[c] + v[d];
        v[b] = Long.rotateRight(v[b] ^ v[c], 24);
        v[a] = v[a] + v[b] + y;
        v[d] = Long.rotateRight(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];
        v[b] = Long.rotateRight(v[b] ^ v[c], 63);
    }

    private static long leLong(byte[] b, int off) {
        long r = 0;
        for (int i = 7; i >= 0; i--) {
            r = (r << 8) | (b[off + i] & 0xFFL);
        }
        return r;
    }

    private static byte[] extract(long[] h, int outLen) {
        byte[] out = new byte[64];
        for (int i = 0; i < 8; i++) {
            long w = h[i];
            for (int j = 0; j < 8; j++) {
                out[i * 8 + j] = (byte) (w & 0xFF);
                w >>>= 8;
            }
        }
        return Arrays.copyOfRange(out, 0, outLen);
    }
}
