package paseto.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;

/**
 * XChaCha20 stream cipher (the raw, unauthenticated variant used by PASETO
 * v4.local). The 24-byte nonce is handled by deriving a subkey with HChaCha20
 * and then running the JDK's RFC&nbsp;7539 ChaCha20 with a constructed 12-byte
 * nonce, so the bulk keystream comes from a vetted provider while only the small
 * HChaCha20 core is implemented here.
 */
public final class XChaCha20 {

    private static final int[] SIGMA = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};

    private XChaCha20() {
    }

    /** XOR {@code input} with the XChaCha20 keystream for (key32, nonce24), counter 0. */
    public static byte[] xor(byte[] key32, byte[] nonce24, byte[] input) throws Exception {
        byte[] subKey = hChaCha20(key32, Arrays.copyOfRange(nonce24, 0, 16));
        byte[] chachaNonce = new byte[12]; // 0x00000000 || nonce24[16:24]
        System.arraycopy(nonce24, 16, chachaNonce, 4, 8);

        Cipher c = Cipher.getInstance("ChaCha20");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(subKey, "ChaCha20"),
                new ChaCha20ParameterSpec(chachaNonce, 0));
        return c.doFinal(input);
    }

    /** HChaCha20: derive a 32-byte subkey from a 32-byte key and 16-byte nonce. */
    static byte[] hChaCha20(byte[] key32, byte[] nonce16) {
        int[] s = new int[16];
        s[0] = SIGMA[0]; s[1] = SIGMA[1]; s[2] = SIGMA[2]; s[3] = SIGMA[3];
        for (int i = 0; i < 8; i++) {
            s[4 + i] = leInt(key32, i * 4);
        }
        for (int i = 0; i < 4; i++) {
            s[12 + i] = leInt(nonce16, i * 4);
        }
        for (int i = 0; i < 10; i++) { // 10 double rounds = 20 rounds
            quarter(s, 0, 4, 8, 12);
            quarter(s, 1, 5, 9, 13);
            quarter(s, 2, 6, 10, 14);
            quarter(s, 3, 7, 11, 15);
            quarter(s, 0, 5, 10, 15);
            quarter(s, 1, 6, 11, 12);
            quarter(s, 2, 7, 8, 13);
            quarter(s, 3, 4, 9, 14);
        }
        byte[] out = new byte[32];
        int[] words = {s[0], s[1], s[2], s[3], s[12], s[13], s[14], s[15]};
        for (int i = 0; i < 8; i++) {
            putLeInt(out, i * 4, words[i]);
        }
        return out;
    }

    private static void quarter(int[] s, int a, int b, int c, int d) {
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] ^ s[a], 16);
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] ^ s[c], 12);
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] ^ s[a], 8);
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] ^ s[c], 7);
    }

    private static int leInt(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16) | ((b[off + 3] & 0xFF) << 24);
    }

    private static void putLeInt(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16);
        b[off + 3] = (byte) (v >>> 24);
    }
}
