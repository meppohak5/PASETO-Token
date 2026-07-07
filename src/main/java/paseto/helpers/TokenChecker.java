package paseto.helpers;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Recognises PASETO tokens. A PASETO looks like
 * {@code version.purpose.payload} with an optional {@code .footer}, where
 * version is {@code v1}-{@code v4}, purpose is {@code local} or {@code public},
 * and the remaining parts are URL-safe Base64.
 */
public final class TokenChecker {

    /** URL-safe Base64 (unpadded) character class. */
    private static final String B64URL = "[A-Za-z0-9_-]+";

    public static final Pattern PASETO_PATTERN = Pattern.compile(
            "v[1-4]\\.(?:local|public)\\." + B64URL + "(?:\\." + B64URL + ")?");

    private TokenChecker() {
    }

    public static boolean isValidPaseto(String candidate) {
        if (candidate == null) {
            return false;
        }
        String c = candidate.trim();
        return PASETO_PATTERN.matcher(c).matches();
    }

    /**
     * Find the first PASETO token embedded anywhere in the given text, or
     * {@code null} if there is none. Used to spot tokens inside cookies or bodies.
     */
    public static String findToken(String haystack) {
        if (haystack == null) {
            return null;
        }
        Matcher m = PASETO_PATTERN.matcher(haystack);
        return m.find() ? m.group() : null;
    }
}
