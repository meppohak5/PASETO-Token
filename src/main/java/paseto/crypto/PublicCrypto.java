package paseto.crypto;

import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Verification and signing for PASETO {@code public} tokens.
 *
 * <p>All logic is implemented against the JDK's own crypto providers (JDK 15+ for
 * Ed25519), so no third-party cryptographic library is bundled. Supported:</p>
 * <ul>
 *   <li>v1 &mdash; RSASSA-PSS, SHA-384 / MGF1-SHA-384 / 48-byte salt (2048-bit key)</li>
 *   <li>v2 &mdash; Ed25519</li>
 *   <li>v3 &mdash; ECDSA over P-384 with SHA-384 (public key given as PEM/DER)</li>
 *   <li>v4 &mdash; Ed25519</li>
 * </ul>
 *
 * <p>Signature sizes: Ed25519 = 64 bytes; ECDSA-P384 in PASETO uses the raw
 * {@code r||s} form (96 bytes); RSA-PSS = 256 bytes for a 2048-bit key.</p>
 */
public final class PublicCrypto {

    public static final int ED25519_SIG_LEN = 64;
    public static final int V3_SIG_LEN = 96; // r(48) || s(48)

    // DER prefixes for wrapping raw 32-byte Ed25519 keys.
    private static final byte[] ED_PUB_PREFIX =
            HexFormat.of().parseHex("302a300506032b6570032100");
    private static final byte[] ED_PRIV_PREFIX =
            HexFormat.of().parseHex("302e020100300506032b657004220420");

    private PublicCrypto() {
    }

    // ---------------------------------------------------------------- Ed25519

    private static PublicKey ed25519Public(byte[] raw32) throws Exception {
        byte[] der = concat(ED_PUB_PREFIX, raw32);
        return KeyFactory.getInstance("Ed25519")
                .generatePublic(new X509EncodedKeySpec(der));
    }

    private static PrivateKey ed25519Private(byte[] seed32) throws Exception {
        byte[] der = concat(ED_PRIV_PREFIX, seed32);
        return KeyFactory.getInstance("Ed25519")
                .generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    /** Ed25519 (v2 / v4). {@code m2} is the PAE-encoded pre-auth blob. */
    public static boolean ed25519Verify(byte[] pub32, byte[] m2, byte[] sig) throws Exception {
        Signature s = Signature.getInstance("Ed25519");
        s.initVerify(ed25519Public(pub32));
        s.update(m2);
        return s.verify(sig);
    }

    public static byte[] ed25519Sign(byte[] seed32, byte[] m2) throws Exception {
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(ed25519Private(seed32));
        s.update(m2);
        return s.sign();
    }

    // --------------------------------------------------------------- RSA-PSS (v1)

    private static final PSSParameterSpec V1_PSS = new PSSParameterSpec(
            "SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1);

    public static boolean rsaPssVerify(PublicKey pub, byte[] m2, byte[] sig) throws Exception {
        Signature s = Signature.getInstance("RSASSA-PSS");
        s.setParameter(V1_PSS);
        s.initVerify(pub);
        s.update(m2);
        return s.verify(sig);
    }

    public static byte[] rsaPssSign(PrivateKey priv, byte[] m2) throws Exception {
        Signature s = Signature.getInstance("RSASSA-PSS");
        s.setParameter(V1_PSS);
        s.initSign(priv);
        s.update(m2);
        return s.sign();
    }

    // -------------------------------------------------------------- ECDSA (v3)

    /** Verify v3: PASETO uses raw r||s; the JDK's P1363 format consumes it directly. */
    public static boolean ecdsaP384Verify(PublicKey pub, byte[] m2, byte[] rawSig) throws Exception {
        Signature s = Signature.getInstance("SHA384withECDSAinP1363Format");
        s.initVerify(pub);
        s.update(m2);
        return s.verify(rawSig);
    }

    public static byte[] ecdsaP384Sign(PrivateKey priv, byte[] m2) throws Exception {
        Signature s = Signature.getInstance("SHA384withECDSAinP1363Format");
        s.initSign(priv);
        s.update(m2);
        return s.sign();
    }

    /**
     * Build an EC public key from a compressed SEC1 point (0x02/0x03 || X).
     * NIST P-384 has p ≡ 3 (mod 4), so the modular square root is a single
     * exponentiation: y = (x³ + a·x + b)^((p+1)/4) mod p.
     */
    public static PublicKey ecPublicKeyFromCompressed(byte[] compressed, String curve) throws Exception {
        java.security.AlgorithmParameters ap = java.security.AlgorithmParameters.getInstance("EC");
        ap.init(new java.security.spec.ECGenParameterSpec(curve));
        java.security.spec.ECParameterSpec spec =
                ap.getParameterSpec(java.security.spec.ECParameterSpec.class);

        java.security.spec.EllipticCurve ec = spec.getCurve();
        java.security.spec.ECFieldFp field = (java.security.spec.ECFieldFp) ec.getField();
        java.math.BigInteger p = field.getP();
        java.math.BigInteger a = ec.getA();
        java.math.BigInteger b = ec.getB();

        int coord = (compressed.length - 1);
        java.math.BigInteger x =
                new java.math.BigInteger(1, Arrays.copyOfRange(compressed, 1, 1 + coord));
        java.math.BigInteger rhs = x.pow(3).add(a.multiply(x)).add(b).mod(p);
        java.math.BigInteger y = rhs.modPow(p.add(java.math.BigInteger.ONE)
                .divide(java.math.BigInteger.valueOf(4)), p);

        boolean wantOdd = (compressed[0] & 1) == 1;
        if (y.testBit(0) != wantOdd) {
            y = p.subtract(y);
        }
        java.security.spec.ECPoint w = new java.security.spec.ECPoint(x, y);
        return KeyFactory.getInstance("EC")
                .generatePublic(new java.security.spec.ECPublicKeySpec(w, spec));
    }

    /**
     * Recover the EC public key embedded in a SEC1 ({@code EC PRIVATE KEY}) PEM.
     * OpenSSL-generated EC private keys carry the public point in the optional
     * {@code [1] publicKey} field; PASETO v3 re-signing needs it for the pre-auth.
     */
    public static PublicKey ecPublicKeyFromSec1(String pem, String curve) throws Exception {
        byte[] der = pemBody(pem);
        int i = indexOf(der, (byte) 0xA1);           // [1] context tag
        if (i < 0) {
            throw new IllegalArgumentException("private key does not embed a public point");
        }
        i++;                                          // skip 0xA1
        i += lengthBytes(der, i);                     // skip context length
        if (der[i++] != 0x03) {                       // BIT STRING
            throw new IllegalArgumentException("malformed EC public point");
        }
        int blen = der[i++] & 0xFF;                   // BIT STRING length
        i++;                                          // unused-bits byte (0x00)
        byte[] point = Arrays.copyOfRange(der, i, i + blen - 1); // 0x04 || X || Y
        int coord = (point.length - 1) / 2;
        java.math.BigInteger x = new java.math.BigInteger(1, Arrays.copyOfRange(point, 1, 1 + coord));
        java.math.BigInteger y = new java.math.BigInteger(1, Arrays.copyOfRange(point, 1 + coord, point.length));

        java.security.AlgorithmParameters ap = java.security.AlgorithmParameters.getInstance("EC");
        ap.init(new java.security.spec.ECGenParameterSpec(curve));
        java.security.spec.ECParameterSpec spec =
                ap.getParameterSpec(java.security.spec.ECParameterSpec.class);
        java.security.spec.ECPoint w = new java.security.spec.ECPoint(x, y);
        return KeyFactory.getInstance("EC")
                .generatePublic(new java.security.spec.ECPublicKeySpec(w, spec));
    }

    private static int indexOf(byte[] arr, byte b) {
        for (int i = 0; i < arr.length; i++) {
            if (arr[i] == b) {
                return i;
            }
        }
        return -1;
    }

    /**
     * Compressed SEC1 encoding of an EC public point (0x02/0x03 || X).
     * PASETO v3 binds this into the pre-authentication encoding.
     */
    public static byte[] compressedPoint(PublicKey pub, int coordLen) {
        java.security.interfaces.ECPublicKey ec = (java.security.interfaces.ECPublicKey) pub;
        java.security.spec.ECPoint w = ec.getW();
        byte prefix = w.getAffineY().testBit(0) ? (byte) 0x03 : (byte) 0x02;
        byte[] x = w.getAffineX().toByteArray();
        byte[] out = new byte[1 + coordLen];
        out[0] = prefix;
        copyRight(x, out, 1, coordLen);
        return out;
    }

    // --------------------------------------------------------- key parsing (PEM)

    public static PublicKey publicKeyFromPem(String pem, String algo) throws Exception {
        byte[] der = pemBody(pem);
        return KeyFactory.getInstance(algo).generatePublic(new X509EncodedKeySpec(der));
    }

    /** Build a public key straight from DER (X.509 SubjectPublicKeyInfo), e.g. a PASERK body. */
    public static PublicKey publicKeyFromDer(byte[] der, String algo) throws Exception {
        return KeyFactory.getInstance(algo).generatePublic(new X509EncodedKeySpec(der));
    }

    /** RSA private key from DER, accepting either PKCS#8 or PKCS#1 encodings. */
    public static PrivateKey rsaPrivateKeyFromDer(byte[] der) throws Exception {
        KeyFactory kf = KeyFactory.getInstance("RSA");
        try {
            return kf.generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (Exception pkcs8Failed) {
            return kf.generatePrivate(new PKCS8EncodedKeySpec(wrapPkcs1AsPkcs8(der)));
        }
    }

    /** EC private key from a raw scalar (e.g. a {@code k3.secret} PASERK body). */
    public static PrivateKey ecPrivateKeyFromScalar(byte[] scalar, String curve) throws Exception {
        java.security.spec.ECParameterSpec spec = ecParams(curve);
        java.math.BigInteger d = new java.math.BigInteger(1, scalar);
        return KeyFactory.getInstance("EC")
                .generatePrivate(new java.security.spec.ECPrivateKeySpec(d, spec));
    }

    /** Derive the EC public key Q = d·G from a private scalar (needed for v3 re-sign pre-auth). */
    public static PublicKey ecPublicFromScalar(byte[] scalar, String curve) throws Exception {
        java.security.spec.ECParameterSpec spec = ecParams(curve);
        java.security.spec.EllipticCurve ec = spec.getCurve();
        java.math.BigInteger p = ((java.security.spec.ECFieldFp) ec.getField()).getP();
        java.math.BigInteger a = ec.getA();
        java.math.BigInteger d = new java.math.BigInteger(1, scalar);
        java.security.spec.ECPoint q = scalarMultiply(d, spec.getGenerator(), a, p);
        return KeyFactory.getInstance("EC")
                .generatePublic(new java.security.spec.ECPublicKeySpec(q, spec));
    }

    private static java.security.spec.ECParameterSpec ecParams(String curve) throws Exception {
        java.security.AlgorithmParameters ap = java.security.AlgorithmParameters.getInstance("EC");
        ap.init(new java.security.spec.ECGenParameterSpec(curve));
        return ap.getParameterSpec(java.security.spec.ECParameterSpec.class);
    }

    // Affine short-Weierstrass point arithmetic over F_p (double-and-add).
    private static java.security.spec.ECPoint scalarMultiply(
            java.math.BigInteger k, java.security.spec.ECPoint g,
            java.math.BigInteger a, java.math.BigInteger p) {
        java.security.spec.ECPoint result = java.security.spec.ECPoint.POINT_INFINITY;
        java.security.spec.ECPoint addend = g;
        for (int i = 0; i < k.bitLength(); i++) {
            if (k.testBit(i)) {
                result = pointAdd(result, addend, a, p);
            }
            addend = pointAdd(addend, addend, a, p);
        }
        return result;
    }

    private static java.security.spec.ECPoint pointAdd(
            java.security.spec.ECPoint p1, java.security.spec.ECPoint p2,
            java.math.BigInteger a, java.math.BigInteger p) {
        if (p1 == java.security.spec.ECPoint.POINT_INFINITY) {
            return p2;
        }
        if (p2 == java.security.spec.ECPoint.POINT_INFINITY) {
            return p1;
        }
        java.math.BigInteger x1 = p1.getAffineX(), y1 = p1.getAffineY();
        java.math.BigInteger x2 = p2.getAffineX(), y2 = p2.getAffineY();
        java.math.BigInteger lambda;
        if (x1.equals(x2)) {
            if (y1.add(y2).mod(p).signum() == 0) {
                return java.security.spec.ECPoint.POINT_INFINITY; // P + (-P)
            }
            // doubling: (3x1^2 + a) / (2 y1)
            java.math.BigInteger num = x1.pow(2).multiply(java.math.BigInteger.valueOf(3)).add(a);
            java.math.BigInteger den = y1.multiply(java.math.BigInteger.TWO);
            lambda = num.multiply(den.modInverse(p)).mod(p);
        } else {
            lambda = y2.subtract(y1).multiply(x2.subtract(x1).modInverse(p)).mod(p);
        }
        java.math.BigInteger x3 = lambda.pow(2).subtract(x1).subtract(x2).mod(p);
        java.math.BigInteger y3 = lambda.multiply(x1.subtract(x3)).subtract(y1).mod(p);
        return new java.security.spec.ECPoint(x3, y3);
    }

    public static PrivateKey privateKeyFromPem(String pem, String algo) throws Exception {
        byte[] der = pemBody(pem);
        return KeyFactory.getInstance(algo).generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    /**
     * Load an RSA private key from PEM, accepting both PKCS#8
     * ({@code -----BEGIN PRIVATE KEY-----}) and PKCS#1
     * ({@code -----BEGIN RSA PRIVATE KEY-----}) encodings.
     */
    public static PrivateKey rsaPrivateKeyFromPem(String pem) throws Exception {
        byte[] der = pemBody(pem);
        if (pem.contains("BEGIN RSA PRIVATE KEY")) {
            der = wrapPkcs1AsPkcs8(der);
        }
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    // rsaEncryption AlgorithmIdentifier: SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }
    private static final byte[] RSA_ALG_ID = HexFormat.of()
            .parseHex("300d06092a864886f70d0101010500");

    private static byte[] wrapPkcs1AsPkcs8(byte[] pkcs1) {
        byte[] version = {0x02, 0x01, 0x00};                 // INTEGER 0
        byte[] octet = derTagged((byte) 0x04, pkcs1);        // OCTET STRING { pkcs1 }
        byte[] inner = concat(concat(version, RSA_ALG_ID), octet);
        return derTagged((byte) 0x30, inner);                // SEQUENCE
    }

    /** Wrap {@code content} in a DER TLV with the given tag and a definite length. */
    private static byte[] derTagged(byte tag, byte[] content) {
        byte[] len = derLength(content.length);
        byte[] out = new byte[1 + len.length + content.length];
        out[0] = tag;
        System.arraycopy(len, 0, out, 1, len.length);
        System.arraycopy(content, 0, out, 1 + len.length, content.length);
        return out;
    }

    private static byte[] derLength(int n) {
        if (n < 0x80) {
            return new byte[]{(byte) n};
        }
        int bytes = (Integer.toBinaryString(n).length() + 7) / 8;
        byte[] out = new byte[1 + bytes];
        out[0] = (byte) (0x80 | bytes);
        for (int i = 0; i < bytes; i++) {
            out[1 + bytes - 1 - i] = (byte) (n & 0xFF);
            n >>>= 8;
        }
        return out;
    }

    /**
     * Load an EC private key from PEM, accepting PKCS#8
     * ({@code -----BEGIN PRIVATE KEY-----}) and SEC1
     * ({@code -----BEGIN EC PRIVATE KEY-----}). SEC1 keys are rebuilt using the
     * supplied curve name (PASETO v3 uses {@code secp384r1}).
     */
    public static PrivateKey ecPrivateKeyFromPem(String pem, String curve) throws Exception {
        byte[] der = pemBody(pem);
        KeyFactory kf = KeyFactory.getInstance("EC");
        if (!pem.contains("BEGIN EC PRIVATE KEY")) {
            return kf.generatePrivate(new PKCS8EncodedKeySpec(der));
        }
        java.math.BigInteger d = sec1Scalar(der);
        java.security.AlgorithmParameters ap = java.security.AlgorithmParameters.getInstance("EC");
        ap.init(new java.security.spec.ECGenParameterSpec(curve));
        java.security.spec.ECParameterSpec spec =
                ap.getParameterSpec(java.security.spec.ECParameterSpec.class);
        return kf.generatePrivate(new java.security.spec.ECPrivateKeySpec(d, spec));
    }

    /** Extract the private scalar d from a SEC1 ECPrivateKey DER structure. */
    private static java.math.BigInteger sec1Scalar(byte[] der) {
        int i = 0;
        if (der[i++] != 0x30) {
            throw new IllegalArgumentException("bad SEC1 key");
        }
        i += lengthBytes(der, i);          // skip SEQUENCE length
        // version INTEGER
        i++;                               // tag 0x02
        int vlen = der[i++] & 0xFF;
        i += vlen;
        // privateKey OCTET STRING == d
        if (der[i++] != 0x04) {
            throw new IllegalArgumentException("SEC1: expected private-key octet string");
        }
        int dlen = der[i++] & 0xFF;
        byte[] d = Arrays.copyOfRange(der, i, i + dlen);
        return new java.math.BigInteger(1, d);
    }

    /** Number of bytes consumed by a DER length field starting at {@code off}. */
    private static int lengthBytes(byte[] der, int off) {
        int first = der[off] & 0xFF;
        return (first < 0x80) ? 1 : 1 + (first & 0x7F);
    }

    private static byte[] pemBody(String pem) {
        String body = pem.replaceAll("-----BEGIN [^-]+-----", "")
                .replaceAll("-----END [^-]+-----", "")
                .replaceAll("\\s", "");
        return Base64.getDecoder().decode(body);
    }

    // ------------------------------------------------------------ DER<->raw ECDSA

    private static byte[] rawToDer(byte[] raw) {
        int n = raw.length / 2;
        byte[] r = trimLeadingZeros(Arrays.copyOfRange(raw, 0, n));
        byte[] sPart = trimLeadingZeros(Arrays.copyOfRange(raw, n, raw.length));
        byte[] rEnc = derInt(r);
        byte[] sEnc = derInt(sPart);
        int len = rEnc.length + sEnc.length;
        byte[] out = new byte[2 + len];
        out[0] = 0x30;
        out[1] = (byte) len;
        System.arraycopy(rEnc, 0, out, 2, rEnc.length);
        System.arraycopy(sEnc, 0, out, 2 + rEnc.length, sEnc.length);
        return out;
    }

    private static byte[] derToRaw(byte[] der, int coordLen) {
        // SEQUENCE { INTEGER r, INTEGER s }
        int idx = 2;
        if ((der[1] & 0x80) != 0) {
            idx = 2 + (der[1] & 0x7F);
        }
        idx++; // skip INTEGER tag
        int rLen = der[idx++] & 0xFF;
        byte[] r = Arrays.copyOfRange(der, idx, idx + rLen);
        idx += rLen;
        idx++; // skip INTEGER tag
        int sLen = der[idx++] & 0xFF;
        byte[] sPart = Arrays.copyOfRange(der, idx, idx + sLen);
        byte[] out = new byte[coordLen * 2];
        copyRight(r, out, 0, coordLen);
        copyRight(sPart, out, coordLen, coordLen);
        return out;
    }

    private static void copyRight(byte[] src, byte[] dst, int off, int len) {
        byte[] t = trimLeadingZeros(src);
        System.arraycopy(t, 0, dst, off + (len - t.length), t.length);
    }

    private static byte[] derInt(byte[] v) {
        boolean pad = (v.length > 0) && ((v[0] & 0x80) != 0);
        int len = v.length + (pad ? 1 : 0);
        byte[] out = new byte[2 + len];
        out[0] = 0x02;
        out[1] = (byte) len;
        int off = 2;
        if (pad) {
            out[off++] = 0x00;
        }
        System.arraycopy(v, 0, out, off, v.length);
        return out;
    }

    private static byte[] trimLeadingZeros(byte[] b) {
        int i = 0;
        while (i < b.length - 1 && b[i] == 0) {
            i++;
        }
        return Arrays.copyOfRange(b, i, b.length);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
