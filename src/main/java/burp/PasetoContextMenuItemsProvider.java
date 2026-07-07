package burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import paseto.helpers.JsonPretty;
import paseto.model.PasetoToken;
import paseto.tokenposition.ITokenPosition;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;

/**
 * Adds a "Decode PASETO" right-click item. When the current message (or the
 * user's text selection) contains a PASETO, the decoded structure is written to
 * the extension's output log for quick inspection.
 */
public class PasetoContextMenuItemsProvider implements ContextMenuItemsProvider {

    private final MontoyaApi api;

    public PasetoContextMenuItemsProvider(MontoyaApi api) {
        this.api = api;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        String token = extractToken(event);
        if (token == null) {
            return null;
        }
        List<Component> items = new ArrayList<>();
        JMenuItem decode = new JMenuItem("Decode PASETO");
        decode.addActionListener(e -> logDecoded(token));
        items.add(decode);
        return items;
    }

    private String extractToken(ContextMenuEvent event) {
        try {
            for (HttpRequestResponse rr : event.selectedRequestResponses()) {
                ITokenPosition pos = rr.request() != null ? ITokenPosition.find(rr.request(), true) : null;
                if (pos == null && rr.hasResponse()) {
                    pos = ITokenPosition.find(rr.response(), false);
                }
                if (pos != null) {
                    return pos.getToken();
                }
            }
        } catch (Exception ignored) {
            // Treat all message content as untrusted; never break the menu.
        }
        return null;
    }

    private void logDecoded(String token) {
        try {
            PasetoToken t = PasetoToken.parse(token);
            StringBuilder sb = new StringBuilder();
            sb.append("=== PASETO ===\n");
            if (!t.isValid()) {
                sb.append("Invalid: ").append(t.getParseError()).append('\n');
            } else {
                sb.append("version: ").append(t.getVersion()).append('\n');
                sb.append("purpose: ").append(t.getPurpose().name().toLowerCase()).append('\n');
                if (t.isPublic()) {
                    sb.append("claims:\n").append(JsonPretty.format(t.getClaims())).append('\n');
                    sb.append("signature (hex): ").append(t.getSignatureHex()).append('\n');
                } else {
                    sb.append("nonce (hex): ").append(t.getNonceHex()).append('\n');
                    sb.append("ciphertext+tag (hex): ").append(t.getCiphertextHex()).append('\n');
                }
                if (t.hasFooter()) {
                    sb.append("footer: ").append(t.getFooterString()).append('\n');
                }
            }
            api.logging().logToOutput(sb.toString());
        } catch (Exception ex) {
            api.logging().logToError("PASETO decode failed", ex);
        }
    }
}
