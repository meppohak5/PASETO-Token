package paseto.tokenposition;

import burp.api.montoya.http.message.HttpMessage;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import paseto.helpers.TokenChecker;

/**
 * PASETO carried inside a {@code Cookie} request header or a {@code Set-Cookie}
 * response header. The extension only rewrites the token substring, leaving the
 * rest of the cookie intact.
 */
public class CookiePosition extends ITokenPosition {

    private String originalHeaderValue;
    private String headerName;

    public CookiePosition(HttpMessage message, boolean isRequest) {
        super(message, isRequest);
    }

    @Override
    public boolean positionFound() {
        String header = isRequest ? "Cookie" : "Set-Cookie";
        String value = headerValue(header);
        if (value == null) {
            return false;
        }
        String found = TokenChecker.findToken(value);
        if (found != null) {
            this.token = found;
            this.originalHeaderValue = value;
            this.headerName = header;
            return true;
        }
        return false;
    }

    private String headerValue(String name) {
        if (isRequest && httpMessage instanceof HttpRequest) {
            HttpRequest r = (HttpRequest) httpMessage;
            return r.hasHeader(name) ? r.headerValue(name) : null;
        }
        if (!isRequest && httpMessage instanceof HttpResponse) {
            HttpResponse r = (HttpResponse) httpMessage;
            return r.hasHeader(name) ? r.headerValue(name) : null;
        }
        return null;
    }

    @Override
    public void replaceToken(String newToken) {
        this.replacementToken = newToken;
    }

    @Override
    public HttpRequest getRequest() {
        if (!isRequest || replacementToken == null) {
            return (HttpRequest) httpMessage;
        }
        String updated = originalHeaderValue.replace(token, replacementToken);
        return ((HttpRequest) httpMessage).withUpdatedHeader(headerName, updated);
    }

    @Override
    public HttpResponse getResponse() {
        if (isRequest || replacementToken == null) {
            return (httpMessage instanceof HttpResponse) ? (HttpResponse) httpMessage : null;
        }
        String updated = originalHeaderValue.replace(token, replacementToken);
        return ((HttpResponse) httpMessage).withUpdatedHeader(headerName, updated);
    }
}
