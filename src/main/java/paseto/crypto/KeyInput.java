package paseto.crypto;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * Accepts key material in any of the shapes a tester realistically has on hand
 * and normalises it for the crypto layer:
 *
 * <ul>
 *   <li><b>Raw hex</b> &mdash; e.g. a 32-byte Ed25519 public key.</li>
 *   <li><b>PASERK</b> &mdash; the PASETO key serialisation, such as
 *       {@code k4.public.<base64url>}, {@code k4.secret.<base64url>},
 *       {@code k3.public.<base64url>} (compressed P-384), {@code k1.public.<base64url>}.</li>
 *   <li><b>PEM</b> &mdash; standard {@code PUBLIC KEY} / {@code PRIVATE KEY} /
 *       {@code RSA PRIVATE KEY} / {@code EC PRIVATE KEY} blocks.</li>
 * </ul>
 *
 * <p>This means a user can paste whatever the target exposes (a PASERK from a
 * keyset, a PEM from docs, or raw hex from a test vector) without pre-converting.</p>
 */
public final class KeyInput {

    private KeyInput() {
    }

    private static boolean isPaserk(String s, String... types) {
        String t = s.trim();
        for (String type : types) {
            if (t.startsWith(type)) {
                return true;
            }
        }
        return false;
    }

    private static byte[] paserkBody(String s) {
        String t = s.trim();
        int last = t.lastIndexOf('.');
        return B64.decode(t.substring(last + 1));
    }

    private static boolean looksHex(String s) {
        String t = s.trim();
        return t.matches("(?i)[0-9a-f]+") && (t.length() % 2 == 0);
    }

    // ------------------------------------------------------------- Ed25519 (v2/v4)

    /** 32-byte Ed25519 public key from raw hex, {@code k2/k4.public} PASERK, or PEM. */
    public static byte[] ed25519Public(String key) throws Exception {
        String k = key.trim();
        if (isPaserk(k, "k2.public.", "k4.public.")) {
            return paserkBody(k);
        }
        if (k.contains("BEGIN ")) {
            byte[] spki = pemDer(k);
            return Arrays.copyOfRange(spki, spki.length - 32, spki.length);
        }
        if (looksHex(k)) {
            return HexFormat.of().parseHex(k);
        }
        throw new IllegalArgumentException("Unrecognised Ed25519 public key format");
    }

    /** 32-byte Ed25519 seed from raw hex (32 or 64 bytes), {@code k2/k4.secret} PASERK, or PKCS8 PEM. */
    public static byte[] ed25519Seed(String key) throws Exception {
        String k = key.trim();
        byte[] raw;
        if (isPaserk(k, "k2.secret.", "k4.secret.")) {
            raw = paserkBody(k);
        } else if (k.contains("BEGIN ")) {
            byte[] pkcs8 = pemDer(k);
            raw = Arrays.copyOfRange(pkcs8, pkcs8.length - 32, pkcs8.length);
        } else if (looksHex(k)) {
            raw = HexFormat.of().parseHex(k);
        } else {
            throw new IllegalArgumentException("Unrecognised Ed25519 secret key format");
        }
        // PASETO secret keys are seed(32)||public(32); take the seed.
        return (raw.length > 32) ? Arrays.copyOfRange(raw, 0, 32) : raw;
    }

    // ------------------------------------------------------------------ RSA (v1)

    public static PublicKey rsaPublic(String key) throws Exception {
        String k = key.trim();
        if (isPaserk(k, "k1.public.")) {
            return PublicCrypto.publicKeyFromDer(paserkBody(k), "RSA");
        }
        return PublicCrypto.publicKeyFromPem(k, "RSA");
    }

    public static PrivateKey rsaPrivate(String key) throws Exception {
        String k = key.trim();
        if (isPaserk(k, "k1.secret.")) {
            return PublicCrypto.rsaPrivateKeyFromDer(paserkBody(k));
        }
        return PublicCrypto.rsaPrivateKeyFromPem(k);
    }

    // ---------------------------------------------------------------- EC P-384 (v3)

    public static PublicKey ecPublic(String key) throws Exception {
        String k = key.trim();
        if (isPaserk(k, "k3.public.")) {
            return PublicCrypto.ecPublicKeyFromCompressed(paserkBody(k), "secp384r1");
        }
        if (k.contains("BEGIN ")) {
            return PublicCrypto.publicKeyFromPem(k, "EC");
        }
        if (looksHex(k)) {
            // raw compressed point (0x02/0x03 || X)
            return PublicCrypto.ecPublicKeyFromCompressed(HexFormat.of().parseHex(k), "secp384r1");
        }
        throw new IllegalArgumentException("Unrecognised EC public key format");
    }

    public static PrivateKey ecPrivate(String key) throws Exception {
        String k = key.trim();
        if (isPaserk(k, "k3.secret.")) {
            return PublicCrypto.ecPrivateKeyFromScalar(paserkBody(k), "secp384r1");
        }
        return PublicCrypto.ecPrivateKeyFromPem(k, "secp384r1");
    }

    /** Public key needed to build the v3 pre-auth when signing. */
    public static PublicKey ecPublicForSigning(String key) throws Exception {
        String k = key.trim();
        if (isPaserk(k, "k3.secret.")) {
            // Derive Q = d*G from the scalar.
            return PublicCrypto.ecPublicFromScalar(paserkBody(k), "secp384r1");
        }
        return PublicCrypto.ecPublicKeyFromSec1(k, "secp384r1");
    }

    // ---------------------------------------------------------- symmetric (local)

    /**
     * Resolve a 32-byte symmetric key for {@code local} tokens from any of:
     * a {@code k4.local.<base64url>} PASERK, 64 hex characters, or a raw 32-byte
     * passphrase (e.g. {@code this_is_a_shared_32_byte_secret!}).
     */
    public static byte[] symmetricKey(String key) {
        String k = key.trim();
        byte[] raw;
        if (isPaserk(k, "k1.local.", "k2.local.", "k3.local.", "k4.local.")) {
            raw = paserkBody(k);
        } else if (looksHex(k) && k.length() == 64) {
            raw = HexFormat.of().parseHex(k);
        } else {
            raw = key.getBytes(java.nio.charset.StandardCharsets.UTF_8); // raw passphrase (not trimmed)
        }
        if (raw.length != 32) {
            throw new IllegalArgumentException(
                    "Symmetric key must be 32 bytes (got " + raw.length
                            + "). Provide a k4.local PASERK, 64 hex chars, or a 32-byte passphrase.");
        }
        return raw;
    }

    private static byte[] pemDer(String pem) {
        String body = pem.replaceAll("-----BEGIN [^-]+-----", "")
                .replaceAll("-----END [^-]+-----", "")
                .replaceAll("\\s", "");
        return java.util.Base64.getDecoder().decode(body);
    }
}
