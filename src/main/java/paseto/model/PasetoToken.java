package paseto.model;

import paseto.crypto.B64;
import paseto.crypto.KeyInput;
import paseto.crypto.LocalCrypto;
import paseto.crypto.Pae;
import paseto.crypto.PublicCrypto;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * A parsed PASETO token: {@code version.purpose.payload[.footer]}.
 *
 * <p>The model always decodes the structural parts (version, purpose, footer and,
 * for {@code public} tokens, the human-readable claims). Cryptographic operations
 * (verify / re-sign) are supported for the {@code public} purpose across all four
 * PASETO versions; the implementation is validated against the official PASETO
 * test vectors.</p>
 *
 * <p>For {@code local} (encrypted) tokens the payload is not human-readable without
 * the symmetric key, so the model exposes the nonce and ciphertext+tag layout for
 * inspection.</p>
 */
public final class PasetoToken {

    public enum Purpose {LOCAL, PUBLIC}

    private final String version;      // v1..v4
    private final Purpose purpose;
    private final byte[] rawPayload;   // decoded payload bytes
    private final byte[] footer;       // decoded footer bytes (may be empty)
    private final boolean valid;
    private final String parseError;

    // Derived for public tokens:
    private byte[] message;            // the signed message (== claims JSON bytes)
    private byte[] signature;          // trailing signature bytes

    private PasetoToken(String version, Purpose purpose, byte[] rawPayload,
                        byte[] footer, boolean valid, String parseError) {
        this.version = version;
        this.purpose = purpose;
        this.rawPayload = rawPayload;
        this.footer = footer;
        this.valid = valid;
        this.parseError = parseError;
    }

    // ---------------------------------------------------------------- parsing

    public static PasetoToken parse(String token) {
        try {
            String[] parts = token.trim().split("\\.");
            if (parts.length < 3 || parts.length > 4) {
                return invalid("A PASETO has 3 or 4 dot-separated parts");
            }
            String ver = parts[0];
            if (!ver.matches("v[1-4]")) {
                return invalid("Unknown version: " + ver);
            }
            Purpose purpose;
            switch (parts[1]) {
                case "local": purpose = Purpose.LOCAL; break;
                case "public": purpose = Purpose.PUBLIC; break;
                default: return invalid("Unknown purpose: " + parts[1]);
            }
            byte[] payload = B64.decode(parts[2]);
            byte[] foot = (parts.length == 4) ? B64.decode(parts[3]) : new byte[0];

            PasetoToken t = new PasetoToken(ver, purpose, payload, foot, true, null);
            if (purpose == Purpose.PUBLIC) {
                int sigLen = signatureLength(ver);
                if (payload.length < sigLen) {
                    return invalid("Payload too short for a " + ver + " signature");
                }
                t.message = Arrays.copyOfRange(payload, 0, payload.length - sigLen);
                t.signature = Arrays.copyOfRange(payload, payload.length - sigLen, payload.length);
            }
            return t;
        } catch (Exception e) {
            return invalid(e.getMessage());
        }
    }

    private static PasetoToken invalid(String why) {
        return new PasetoToken(null, null, null, null, false, why);
    }

    public static int signatureLength(String version) {
        switch (version) {
            case "v1": return 256; // RSA-PSS, 2048-bit
            case "v3": return 96;  // ECDSA P-384, r||s
            default:   return 64;  // Ed25519 (v2, v4)
        }
    }

    /** Nonce length for the local purpose (used for structural display). */
    public static int nonceLength(String version) {
        return "v2".equals(version) ? 24 : 32;
    }

    // ------------------------------------------------------------- accessors

    public boolean isValid() {
        return valid;
    }

    public String getParseError() {
        return parseError;
    }

    public String getVersion() {
        return version;
    }

    public Purpose getPurpose() {
        return purpose;
    }

    public boolean isPublic() {
        return purpose == Purpose.PUBLIC;
    }

    public boolean hasFooter() {
        return footer != null && footer.length > 0;
    }

    public String getFooterString() {
        return footer == null ? "" : B64.str(footer);
    }

    /** Claims JSON for public tokens (the readable message); empty for local. */
    public String getClaims() {
        if (isPublic() && message != null) {
            return B64.str(message);
        }
        return "";
    }

    public String getSignatureHex() {
        return signature == null ? "" : HexFormat.of().formatHex(signature);
    }

    /** For local tokens: the leading nonce, hex-encoded. */
    public String getNonceHex() {
        if (isPublic() || rawPayload == null) {
            return "";
        }
        int n = Math.min(nonceLength(version), rawPayload.length);
        return HexFormat.of().formatHex(Arrays.copyOfRange(rawPayload, 0, n));
    }

    /** For local tokens: the ciphertext+tag after the nonce, hex-encoded. */
    public String getCiphertextHex() {
        if (isPublic() || rawPayload == null) {
            return "";
        }
        int n = Math.min(nonceLength(version), rawPayload.length);
        return HexFormat.of().formatHex(Arrays.copyOfRange(rawPayload, n, rawPayload.length));
    }

    // ------------------------------------------------------- pre-auth (PAE)

    private byte[] header() {
        return B64.utf8(version + "." + (isPublic() ? "public" : "local") + ".");
    }

    /**
     * Build the PAE pre-authentication blob for verifying/signing this token's
     * message with the given footer and implicit assertion.
     * v3 uniquely binds the compressed public key as the first element.
     */
    private byte[] pae(byte[] msg, byte[] foot, byte[] implicit, byte[] compressedPk) {
        switch (version) {
            case "v1":
            case "v2":
                return Pae.encode(header(), msg, foot);
            case "v3":
                return Pae.encode(compressedPk, header(), msg, foot, implicit);
            case "v4":
                return Pae.encode(header(), msg, foot, implicit);
            default:
                throw new IllegalStateException("unsupported version " + version);
        }
    }

    // ------------------------------------------------------- verify / sign

    /**
     * Verify the signature of this (public) token.
     *
     * @param key      key material (raw hex for v2/v4, PEM for v1/v3)
     * @param implicit implicit assertion string (v3/v4 only; may be empty)
     */
    public boolean verify(String key, String implicit) throws Exception {
        requirePublic();
        byte[] foot = footer;
        byte[] imp = B64.utf8(implicit == null ? "" : implicit);
        switch (version) {
            case "v2":
            case "v4": {
                byte[] pub = KeyInput.ed25519Public(key);
                return PublicCrypto.ed25519Verify(pub, pae(message, foot, imp, null), signature);
            }
            case "v1": {
                PublicKey pub = KeyInput.rsaPublic(key);
                return PublicCrypto.rsaPssVerify(pub, pae(message, foot, imp, null), signature);
            }
            case "v3": {
                PublicKey pub = KeyInput.ecPublic(key);
                byte[] pk = PublicCrypto.compressedPoint(pub, 48);
                return PublicCrypto.ecdsaP384Verify(pub, pae(message, foot, imp, pk), signature);
            }
            default:
                return false;
        }
    }

    /**
     * Re-sign a (possibly modified) public token, returning a fresh token string.
     *
     * @param key         signing key (raw hex seed for v2/v4, PEM for v1/v3)
     * @param newClaims   claims JSON to sign as the message
     * @param newFooter   footer string (may be empty)
     * @param implicit    implicit assertion (v3/v4; may be empty)
     */
    public String reSign(String key, String newClaims, String newFooter, String implicit)
            throws Exception {
        requirePublic();
        return signPublic(version, key, newClaims, newFooter, implicit);
    }

    /**
     * Build a {@code public} token of the given version from scratch by signing
     * the supplied claims. Lets the tool emit any version/purpose regardless of
     * the intercepted token's type (e.g. for purpose-confusion testing).
     */
    public static String signPublic(String version, String key, String claims,
                                    String footer, String implicit) throws Exception {
        byte[] msg = B64.utf8(claims == null ? "" : claims);
        byte[] foot = B64.utf8(footer == null ? "" : footer);
        byte[] imp = B64.utf8(implicit == null ? "" : implicit);
        byte[] hdr = B64.utf8(version + ".public.");
        byte[] sig;
        switch (version) {
            case "v2":
                sig = PublicCrypto.ed25519Sign(KeyInput.ed25519Seed(key), Pae.encode(hdr, msg, foot));
                break;
            case "v4":
                sig = PublicCrypto.ed25519Sign(KeyInput.ed25519Seed(key), Pae.encode(hdr, msg, foot, imp));
                break;
            case "v1":
                sig = PublicCrypto.rsaPssSign(KeyInput.rsaPrivate(key), Pae.encode(hdr, msg, foot));
                break;
            case "v3": {
                PublicKey pub = KeyInput.ecPublicForSigning(key);
                byte[] pk = PublicCrypto.compressedPoint(pub, 48);
                sig = PublicCrypto.ecdsaP384Sign(KeyInput.ecPrivate(key), Pae.encode(pk, hdr, msg, foot, imp));
                break;
            }
            default:
                throw new IllegalStateException("unsupported version " + version);
        }
        return assembleStatic(version, msg, sig, foot);
    }

    private static String assembleStatic(String version, byte[] msg, byte[] sig, byte[] foot) {
        byte[] payload = new byte[msg.length + sig.length];
        System.arraycopy(msg, 0, payload, 0, msg.length);
        System.arraycopy(sig, 0, payload, msg.length, sig.length);
        StringBuilder sb = new StringBuilder(version).append(".public.").append(B64.encode(payload));
        if (foot.length > 0) {
            sb.append('.').append(B64.encode(foot));
        }
        return sb.toString();
    }

    /**
     * Rebuild the token with edited claims/footer but the <em>original</em>
     * signature left untouched. The result is a deliberately tampered token: a
     * correctly implemented server must reject it, so sending it answers the key
     * question "does the server actually verify the signature?" &mdash; and it
     * needs no key at all.
     */
    public String rebuildKeepingSignature(String newClaims, String newFooter) {
        requirePublic();
        byte[] msg = B64.utf8(newClaims == null ? "" : newClaims);
        byte[] foot = B64.utf8(newFooter == null ? "" : newFooter);
        return assemble(msg, signature, foot);
    }

    private String assemble(byte[] msg, byte[] sig, byte[] foot) {
        byte[] payload = new byte[msg.length + sig.length];
        System.arraycopy(msg, 0, payload, 0, msg.length);
        System.arraycopy(sig, 0, payload, msg.length, sig.length);
        StringBuilder sb = new StringBuilder();
        sb.append(version).append('.').append("public").append('.').append(B64.encode(payload));
        if (foot.length > 0) {
            sb.append('.').append(B64.encode(foot));
        }
        return sb.toString();
    }

    private void requirePublic() {
        if (!isPublic()) {
            throw new IllegalStateException("cryptographic ops apply to 'public' tokens only");
        }
    }

    // --------------------------------------------------------- local (encrypted)

    /** Decrypt a {@code local} token's claims with the symmetric key (v4 only). */
    public String decryptLocal(String key, String implicit) throws Exception {
        requireLocalV4();
        byte[] k = KeyInput.symmetricKey(key);
        // Reassemble the exact token string this model came from.
        String token = "v4.local." + B64.encode(rawPayload)
                + (hasFooter() ? "." + B64.encode(footer) : "");
        return LocalCrypto.v4Decrypt(k, token, implicit);
    }

    /** Re-encrypt edited claims into a fresh {@code local} token (v4 only). */
    public String reEncryptLocal(String key, String newClaims, String newFooter, String implicit)
            throws Exception {
        requireLocalV4();
        byte[] k = KeyInput.symmetricKey(key);
        return LocalCrypto.v4Encrypt(k, newClaims, newFooter, implicit);
    }

    /** Build a brand-new {@code v4.local} token from scratch. */
    public static String buildLocalV4(String key, String claims, String footer, String implicit)
            throws Exception {
        byte[] k = KeyInput.symmetricKey(key);
        return LocalCrypto.v4Encrypt(k, claims, footer, implicit);
    }

    private void requireLocalV4() {
        if (isPublic()) {
            throw new IllegalStateException("encryption applies to 'local' tokens only");
        }
        if (!"v4".equals(version)) {
            throw new IllegalStateException(
                    "Local encryption is currently implemented for v4.local only (this is "
                            + version + ".local).");
        }
    }
}
