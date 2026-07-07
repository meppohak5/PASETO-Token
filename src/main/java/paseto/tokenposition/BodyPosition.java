package paseto.tokenposition;

import burp.api.montoya.http.message.HttpMessage;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import paseto.helpers.TokenChecker;

/**
 * PASETO embedded anywhere in the message body (for example inside a JSON field
 * or a form parameter). The token substring is located and replaced verbatim,
 * so surrounding JSON / form structure is preserved.
 */
public class BodyPosition extends ITokenPosition {

    private String originalBody;

    public BodyPosition(HttpMessage message, boolean isRequest) {
        super(message, isRequest);
    }

    @Override
    public boolean positionFound() {
        String body = bodyString();
        if (body == null || body.isEmpty()) {
            return false;
        }
        String found = TokenChecker.findToken(body);
        if (found != null) {
            this.token = found;
            this.originalBody = body;
            return true;
        }
        return false;
    }

    private String bodyString() {
        if (isRequest && httpMessage instanceof HttpRequest) {
            return ((HttpRequest) httpMessage).bodyToString();
        }
        if (!isRequest && httpMessage instanceof HttpResponse) {
            return ((HttpResponse) httpMessage).bodyToString();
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
        String updated = originalBody.replace(token, replacementToken);
        return ((HttpRequest) httpMessage).withBody(updated);
    }

    @Override
    public HttpResponse getResponse() {
        if (isRequest || replacementToken == null) {
            return (httpMessage instanceof HttpResponse) ? (HttpResponse) httpMessage : null;
        }
        String updated = originalBody.replace(token, replacementToken);
        return ((HttpResponse) httpMessage).withBody(updated);
    }
}
