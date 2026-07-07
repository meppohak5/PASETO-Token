package paseto.helpers;

/**
 * A tiny, allocation-light JSON pretty-printer used purely for display.
 *
 * <p>It re-indents structurally without fully parsing, and is deliberately
 * tolerant: any input (including malformed or hostile token content) is echoed
 * back rather than throwing. It respects string literals and escape sequences so
 * braces inside strings are not treated as structure.</p>
 */
public final class JsonPretty {

    private static final String INDENT = "  ";

    private JsonPretty() {
    }

    public static String format(String json) {
        if (json == null || json.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder(json.length() + 32);
        int depth = 0;
        boolean inString = false;
        boolean escape = false;
        for (int i = 0; i < json.length(); i++) {
            char c = json.charAt(i);
            if (inString) {
                out.append(c);
                if (escape) {
                    escape = false;
                } else if (c == '\\') {
                    escape = true;
                } else if (c == '"') {
                    inString = false;
                }
                continue;
            }
            switch (c) {
                case '"':
                    inString = true;
                    out.append(c);
                    break;
                case '{':
                case '[':
                    out.append(c);
                    depth++;
                    newline(out, depth);
                    break;
                case '}':
                case ']':
                    depth = Math.max(0, depth - 1);
                    newline(out, depth);
                    out.append(c);
                    break;
                case ',':
                    out.append(c);
                    newline(out, depth);
                    break;
                case ':':
                    out.append(": ");
                    break;
                case ' ':
                case '\n':
                case '\r':
                case '\t':
                    // collapse existing whitespace between tokens
                    break;
                default:
                    out.append(c);
            }
        }
        return out.toString();
    }

    private static void newline(StringBuilder out, int depth) {
        out.append('\n');
        for (int i = 0; i < depth; i++) {
            out.append(INDENT);
        }
    }

    /**
     * Strip insignificant whitespace (that outside string literals), producing
     * compact JSON. Used before signing/encrypting so tokens are as small as the
     * canonical form and match other PASETO libraries' output. Tolerant of
     * non-JSON input, which is returned trimmed.
     */
    public static String minify(String json) {
        if (json == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(json.length());
        boolean inString = false;
        boolean escape = false;
        for (int i = 0; i < json.length(); i++) {
            char c = json.charAt(i);
            if (inString) {
                out.append(c);
                if (escape) {
                    escape = false;
                } else if (c == '\\') {
                    escape = true;
                } else if (c == '"') {
                    inString = false;
                }
                continue;
            }
            if (c == '"') {
                inString = true;
                out.append(c);
            } else if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
                // drop structural whitespace
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }
}
