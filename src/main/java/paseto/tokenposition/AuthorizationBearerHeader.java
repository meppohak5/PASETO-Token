package paseto.tokenposition;

import burp.api.montoya.http.message.HttpMessage;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import paseto.helpers.TokenChecker;

/**
 * PASETO carried in an {@code Authorization: Bearer <token>} request header
 * (the most common location for bearer tokens).
 */
public class AuthorizationBearerHeader extends ITokenPosition {

    private static final String HEADER = "Authorization";
    private static final String KEYWORD = "Bearer";

    public AuthorizationBearerHeader(HttpMessage message, boolean isRequest) {
        super(message, isRequest);
    }

    @Override
    public boolean positionFound() {
        if (!isRequest || !(httpMessage instanceof HttpRequest)) {
            return false;
        }
        HttpRequest request = (HttpRequest) httpMessage;
        if (!request.hasHeader(HEADER)) {
            return false;
        }
        String value = request.headerValue(HEADER);
        if (value == null) {
            return false;
        }
        String stripped = value.trim();
        if (stripped.regionMatches(true, 0, KEYWORD, 0, KEYWORD.length())) {
            stripped = stripped.substring(KEYWORD.length()).trim();
        }
        if (TokenChecker.isValidPaseto(stripped)) {
            this.token = stripped;
            return true;
        }
        return false;
    }

    @Override
    public void replaceToken(String newToken) {
        this.replacementToken = newToken;
    }

    @Override
    public HttpRequest getRequest() {
        HttpRequest request = (HttpRequest) httpMessage;
        String value = (replacementToken != null) ? KEYWORD + " " + replacementToken : null;
        return (value == null) ? request : request.withUpdatedHeader(HEADER, value);
    }

    @Override
    public HttpResponse getResponse() {
        return null;
    }
}
