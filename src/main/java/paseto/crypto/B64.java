package paseto.crypto;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** URL-safe, unpadded Base64 as required by PASETO ("base64url"). */
public final class B64 {

    private static final Base64.Encoder ENC = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DEC = Base64.getUrlDecoder();

    private B64() {
    }

    public static String encode(byte[] data) {
        return ENC.encodeToString(data);
    }

    public static byte[] decode(String s) {
        // The URL decoder tolerates missing padding; strip any stray padding just in case.
        String cleaned = s.replace("=", "").trim();
        return DEC.decode(cleaned);
    }

    public static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    public static String str(byte[] b) {
        return new String(b, StandardCharsets.UTF_8);
    }
}
