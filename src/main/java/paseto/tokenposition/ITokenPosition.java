package paseto.tokenposition;

import burp.api.montoya.http.message.HttpMessage;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

/**
 * Locates a PASETO token within an HTTP message and can write a modified token
 * back into the same position. Mirrors the token-position abstraction used by
 * JWT4B so that new carrier locations can be added without touching the editors.
 *
 * <p>Concrete strategies are tried in order by
 * {@link #find(HttpMessage, boolean)}; the first that reports
 * {@link #positionFound()} wins.</p>
 */
public abstract class ITokenPosition {

    protected final HttpMessage httpMessage;
    protected final boolean isRequest;
    protected String token;

    protected ITokenPosition(HttpMessage httpMessage, boolean isRequest) {
        this.httpMessage = httpMessage;
        this.isRequest = isRequest;
    }

    public abstract boolean positionFound();

    public abstract HttpRequest getRequest();

    public abstract HttpResponse getResponse();

    /** The located token, or {@code null} if none was found. */
    public String getToken() {
        return token;
    }

    /** Replace the located token with {@code newToken} for the getRequest/getResponse output. */
    public abstract void replaceToken(String newToken);

    protected String replacementToken = null;

    /**
     * Try each known carrier location and return the first that contains a
     * PASETO, or {@code null} if the message carries none.
     */
    public static ITokenPosition find(HttpMessage message, boolean isRequest) {
        ITokenPosition[] candidates = {
                new AuthorizationBearerHeader(message, isRequest),
                new CookiePosition(message, isRequest),
                new BodyPosition(message, isRequest)
        };
        for (ITokenPosition c : candidates) {
            if (c.positionFound()) {
                return c;
            }
        }
        return null;
    }
}
