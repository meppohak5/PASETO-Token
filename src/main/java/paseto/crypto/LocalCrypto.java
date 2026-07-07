package paseto.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * PASETO {@code v4.local} — authenticated encryption using XChaCha20 for
 * confidentiality and keyed BLAKE2b for integrity, with keys derived from the
 * shared symmetric key via BLAKE2b. Implemented on {@link XChaCha20} and
 * {@link Blake2b}; validated against the official PASETO v4 test vectors.
 */
public final class LocalCrypto {

    private static final byte[] HEADER = "v4.local.".getBytes(StandardCharsets.UTF_8);
    private static final byte[] INFO_ENC = "paseto-encryption-key".getBytes(StandardCharsets.UTF_8);
    private static final byte[] INFO_AUTH = "paseto-auth-key-for-aead".getBytes(StandardCharsets.UTF_8);
    private static final SecureRandom RNG = new SecureRandom();

    private LocalCrypto() {
    }

    /** Encrypt with a fresh random nonce (the normal path). */
    public static String v4Encrypt(byte[] key, String message, String footer, String implicit)
            throws Exception {
        byte[] nonce = new byte[32];
        RNG.nextBytes(nonce);
        return v4Encrypt(key, message, footer, implicit, nonce);
    }

    /** Encrypt with a caller-supplied nonce (used for test-vector validation). */
    public static String v4Encrypt(byte[] key, String message, String footer,
                                   String implicit, byte[] nonce) throws Exception {
        byte[] m = message.getBytes(StandardCharsets.UTF_8);
        byte[] f = (footer == null ? "" : footer).getBytes(StandardCharsets.UTF_8);
        byte[] i = (implicit == null ? "" : implicit).getBytes(StandardCharsets.UTF_8);

        byte[] tmp = Blake2b.digest(key, concat(INFO_ENC, nonce), 56);
        byte[] ek = Arrays.copyOfRange(tmp, 0, 32);
        byte[] n2 = Arrays.copyOfRange(tmp, 32, 56);
        byte[] ak = Blake2b.digest(key, concat(INFO_AUTH, nonce), 32);

        byte[] c = XChaCha20.xor(ek, n2, m);
        byte[] preAuth = Pae.encode(HEADER, nonce, c, f, i);
        byte[] tag = Blake2b.digest(ak, preAuth, 32);

        byte[] body = concat(concat(nonce, c), tag);
        StringBuilder sb = new StringBuilder("v4.local.").append(B64.encode(body));
        if (f.length > 0) {
            sb.append('.').append(B64.encode(f));
        }
        return sb.toString();
    }

    /** Decrypt a v4.local token, returning the plaintext message, or throwing on auth failure. */
    public static String v4Decrypt(byte[] key, String token, String implicit) throws Exception {
        String[] parts = token.split("\\.");
        if (parts.length < 3 || !parts[0].equals("v4") || !parts[1].equals("local")) {
            throw new IllegalArgumentException("Not a v4.local token");
        }
        byte[] body = B64.decode(parts[2]);
        byte[] f = (parts.length == 4) ? B64.decode(parts[3]) : new byte[0];
        byte[] i = (implicit == null ? "" : implicit).getBytes(StandardCharsets.UTF_8);

        if (body.length < 32 + 32) {
            throw new IllegalArgumentException("v4.local payload too short");
        }
        byte[] nonce = Arrays.copyOfRange(body, 0, 32);
        byte[] c = Arrays.copyOfRange(body, 32, body.length - 32);
        byte[] tag = Arrays.copyOfRange(body, body.length - 32, body.length);

        byte[] tmp = Blake2b.digest(key, concat(INFO_ENC, nonce), 56);
        byte[] ek = Arrays.copyOfRange(tmp, 0, 32);
        byte[] n2 = Arrays.copyOfRange(tmp, 32, 56);
        byte[] ak = Blake2b.digest(key, concat(INFO_AUTH, nonce), 32);

        byte[] preAuth = Pae.encode(HEADER, nonce, c, f, i);
        byte[] expected = Blake2b.digest(ak, preAuth, 32);
        if (!MessageDigest.isEqual(expected, tag)) {
            throw new SecurityException("v4.local authentication failed (wrong key or tampered token)");
        }
        byte[] m = XChaCha20.xor(ek, n2, c);
        return new String(m, StandardCharsets.UTF_8);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
