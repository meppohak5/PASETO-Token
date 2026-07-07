package paseto.controllers;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;
import paseto.gui.PasetoViewTab;
import paseto.model.PasetoToken;
import paseto.tokenposition.ITokenPosition;

import javax.swing.JOptionPane;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.Color;
import java.awt.Component;

/**
 * Provides a "PASETO" tab in Burp's HTTP request/response editors. When a
 * message carries a PASETO token the tab decodes it and offers signature
 * verification and re-signing (for {@code public} tokens).
 *
 * <p>One instance handles either requests or responses (selected via
 * {@code isRequest}); Burp creates instances through {@code PasetoEditorProvider}.
 * The controller keeps only the <em>current</em> request/response reference,
 * refreshed on every {@code setRequestResponse}, to stay friendly to large
 * projects.</p>
 */
public class PasetoEditorController
        implements ExtensionProvidedHttpRequestEditor, ExtensionProvidedHttpResponseEditor {

    private static final Color GREEN = new Color(0x2E, 0x7D, 0x32);
    private static final Color RED = new Color(0xC6, 0x28, 0x28);
    private static final Color GREY = Color.GRAY;

    private final MontoyaApi api;
    private final boolean isRequest;
    private final PasetoViewTab view = new PasetoViewTab();

    private HttpRequestResponse current;
    private ITokenPosition position;
    private PasetoToken original;
    private String rebuiltToken;   // non-null once the user re-signs / tampers
    private boolean modified;
    private boolean populating;     // true while populate() writes into the UI

    public PasetoEditorController(MontoyaApi api, boolean isRequest) {
        this.api = api;
        this.isRequest = isRequest;
        wire();
    }

    // ------------------------------------------------------------------ wiring

    private final java.awt.event.ActionListener selectorListener = e -> reconfigureForSelection();

    private void wire() {
        view.getVerifyButton().addActionListener(e -> onVerify());
        view.getSignButton().addActionListener(e -> onReSign());
        view.getStripFooterButton().addActionListener(e -> onStripFooter());
        view.getDecryptButton().addActionListener(e -> onDecrypt());
        view.getEncryptButton().addActionListener(e -> onEncrypt());
        view.addSelectorListener(selectorListener);
        view.addClaimsDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { markDirty(); }
            public void removeUpdate(DocumentEvent e) { markDirty(); }
            public void changedUpdate(DocumentEvent e) { markDirty(); }
        });
    }

    /** React to the Version / Purpose selectors: swap the control set and labels. */
    private void reconfigureForSelection() {
        boolean pub = view.isPublicSelected();
        // If the claims area still holds the "encrypted structure" placeholder,
        // clear it so the user can type/paste claims for the token they want to emit.
        if (view.getClaims().startsWith("Encrypted (local) token")) {
            populating = true;
            try {
                view.setClaims("");
                view.setClaimsEditable(true);
            } finally {
                populating = false;
            }
        }
        view.setMode(pub);
        if (pub) {
            view.setKeyLabel("Signing key for '" + view.getSelectedVersion()
                    + ".public'  [PASERK / PEM / hex]:");
            view.relabelSignButton("Sign & inject");
        } else {
            view.setKeyLabel("Symmetric key for '" + view.getSelectedVersion()
                    + ".local'  [k4.local PASERK / 64 hex / 32-byte passphrase]:");
            view.relabelEncryptButton("Encrypt & inject");
        }
        view.setLocalControlsEnabled(!pub);
        view.setCryptoControlsEnabled(pub);
        view.setStatus("Output set to " + view.getSelectedVersion() + "." + view.getSelectedPurpose()
                + ". Provide a key and Sign/Encrypt to inject.", GREY);
    }

    private void markDirty() {
        if (populating) {
            return; // ignore programmatic setText during populate()
        }
        // Only the public "keep original signature" tamper applies on live edit,
        // and only when we're actually emitting a public token. When emitting local,
        // the user rebuilds explicitly with Encrypt (which needs the key).
        try {
            if (original != null && original.isPublic() && view.isPublicSelected()) {
                String claims = view.getClaims(); // WYSIWYG
                rebuiltToken = original.rebuildKeepingSignature(claims, view.getFooter());
                modified = true;
                view.setStatus("Edited (original signature KEPT - tampered). "
                        + "Send to test if the server verifies; or Re-sign with a key for a valid token.", RED);
            }
        } catch (Exception ex) {
            view.setStatus("Edit error: " + safeMsg(ex), RED);
        }
    }

    private void onVerify() {
        try {
            if (original == null || !original.isValid()) {
                view.setStatus("No valid token to verify", GREY);
                return;
            }
            if (!original.isPublic()) {
                view.setStatus("Verification applies to 'public' tokens; this is 'local' (encrypted)", GREY);
                return;
            }
            boolean ok = original.verify(view.getKey(), view.getImplicit());
            if (ok) {
                view.setStatus("Signature VALID for the supplied key", GREEN);
            } else {
                view.setStatus("Signature INVALID for the supplied key", RED);
            }
        } catch (Exception ex) {
            view.setStatus("Verify error: " + safeMsg(ex), RED);
        }
    }

    private void onReSign() {
        try {
            String claims = claimsForOutput();
            if (claims == null) {
                view.setStatus("No claims to sign - decrypt the local token first.", GREY);
                return;
            }
            String token = PasetoToken.signPublic(view.getSelectedVersion(),
                    view.getKey(), claims, view.getFooter(), view.getImplicit());
            rebuiltToken = token;
            modified = true;
            view.setStatus("Signed as " + view.getSelectedVersion()
                    + ".public. Token will be injected into the message.", GREEN);
        } catch (Exception ex) {
            view.setStatus("Sign error: " + safeMsg(ex), RED);
        }
    }

    /** The claims to emit exactly as shown (WYSIWYG); null if the box holds the local placeholder. */
    private String claimsForOutput() {
        String c = view.getClaims();
        if (!c.trim().startsWith("{")) {
            return null; // e.g. the "Encrypted (local) token..." placeholder
        }
        return c; // byte-for-byte what the user sees - no reformatting
    }

    /**
     * Attack helper: remove the footer but keep the original signature, producing
     * a token whose footer binding no longer matches. A correctly implemented
     * server must reject it; a vulnerable one may accept it.
     */
    private void onStripFooter() {
        if (original == null || !original.isValid()) {
            return;
        }
        String tok = currentTokenString();
        String[] parts = tok.split("\\.");
        if (parts.length < 4) {
            view.setStatus("Token has no footer to strip", GREY);
            return;
        }
        rebuiltToken = parts[0] + "." + parts[1] + "." + parts[2];
        modified = true;
        view.setFooter("");
        view.setStatus("Footer stripped (signature left intact) - tampered token ready", RED);
    }

    private String currentTokenString() {
        return rebuiltToken != null ? rebuiltToken : (position != null ? position.getToken() : "");
    }

    private boolean decrypted;

    /** Decrypt a local token with the symmetric key and reveal its claims for editing. */
    private void onDecrypt() {
        try {
            if (original == null || original.isPublic()) {
                view.setStatus("Decryption applies to 'local' tokens only", GREY);
                return;
            }
            String claims = original.decryptLocal(view.getKey(), view.getImplicit());
            populating = true;
            try {
                view.setClaims(claims);
                view.setClaimsEditable(true);
            } finally {
                populating = false;
            }
            decrypted = true;
            view.setStatus("Decrypted. Edit the claims, then Encrypt to forge a new token.", GREEN);
        } catch (Exception ex) {
            view.setStatus("Decrypt failed: " + safeMsg(ex), RED);
        }
    }

    /** Encrypt the current claims into a fresh local token and inject it into the message. */
    private void onEncrypt() {
        try {
            if (!"v4".equals(view.getSelectedVersion())) {
                view.setStatus("Local encryption is implemented for v4.local only.", GREY);
                return;
            }
            String claims = claimsForOutput();
            if (claims == null) {
                view.setStatus("No claims to encrypt - type JSON claims (or Decrypt a local token first).", RED);
                return;
            }
            if (view.getKey().trim().isEmpty()) {
                view.setStatus("Enter the 32-byte symmetric key first.", RED);
                return;
            }
            String token = PasetoToken.buildLocalV4(
                    view.getKey(), claims, view.getFooter(), view.getImplicit());
            rebuiltToken = token;
            modified = true;
            view.setStatus("Encrypted as v4.local - forged token WILL be injected on send.", GREEN);
        } catch (Exception ex) {
            view.setStatus("Encrypt failed: " + safeMsg(ex), RED);
        }
    }

    // ----------------------------------------------------- editor lifecycle

    @Override
    public void setRequestResponse(HttpRequestResponse requestResponse) {
        this.current = requestResponse;
        this.rebuiltToken = null;
        this.modified = false;

        this.position = locate(requestResponse);
        String token = position != null ? position.getToken() : null;
        this.original = token != null ? PasetoToken.parse(token) : null;
        populate();
    }

    private ITokenPosition locate(HttpRequestResponse rr) {
        if (rr == null) {
            return null;
        }
        if (isRequest) {
            return rr.request() == null ? null : ITokenPosition.find(rr.request(), true);
        }
        return rr.hasResponse() ? ITokenPosition.find(rr.response(), false) : null;
    }

    private void populate() {
        populating = true;
        try {
            populateInner();
        } finally {
            populating = false;
        }
    }

    private void populateInner() {
        decrypted = false;
        if (original == null || !original.isValid()) {
            view.setTypeText("(no PASETO found)");
            view.setClaims("");
            view.setFooter("");
            view.setStatus(" ", GREY);
            view.setCryptoControlsEnabled(false);
            view.setLocalControlsEnabled(false);
            return;
        }
        view.setTypeText(original.getVersion() + "." + original.getPurpose().name().toLowerCase());
        view.setFooter(original.getFooterString());
        view.setSelectors(original.getVersion(),
                original.isPublic() ? "public" : "local", selectorListener);
        view.setMode(original.isPublic());
        if (original.isPublic()) {
            view.setKeyLabel("Public key (verify) / secret key (re-sign)  [PASERK / PEM / hex]:");
            view.setClaims(original.getClaims());
            view.setClaimsEditable(true);
            view.setCryptoControlsEnabled(true);
            view.setStatus("Public token. Edit claims then Send (keeps signature = tamper test), "
                    + "or add a key and Verify / Re-sign.", GREY);
        } else {
            view.setKeyLabel("Symmetric key  [k4.local PASERK / 64 hex chars / 32-byte passphrase]:");
            view.setClaimsEditable(false);
            view.setLocalControlsEnabled(true);
            String body = "Encrypted (local) token - claims are hidden without the key.\n\n"
                    + "nonce (hex):\n" + original.getNonceHex() + "\n\n"
                    + "ciphertext + tag (hex):\n" + original.getCiphertextHex();
            view.setClaims(body);
            boolean canCrypt = "v4".equals(original.getVersion());
            view.setStatus(canCrypt
                    ? "Local token. Paste the symmetric key and Decrypt; edit claims; Encrypt to forge."
                    : "Local " + original.getVersion() + " decode only; encryption implemented for v4.local.",
                    GREY);
        }
    }

    @Override
    public boolean isEnabledFor(HttpRequestResponse requestResponse) {
        try {
            return locate(requestResponse) != null;
        } catch (Exception e) {
            return false; // never let malformed traffic break tab selection
        }
    }

    @Override
    public String caption() {
        return "PASETO";
    }

    @Override
    public Component uiComponent() {
        return view;
    }

    @Override
    public Selection selectedData() {
        String sel = view.getSelectedText();
        if (sel == null || sel.isEmpty()) {
            return null;
        }
        return Selection.selection(ByteArray.byteArray(sel));
    }

    @Override
    public boolean isModified() {
        return modified;
    }

    // ------------------------------------------------------- message output

    @Override
    public HttpRequest getRequest() {
        HttpRequest req = current != null ? current.request() : null;
        if (!isRequest || position == null || rebuiltToken == null || req == null) {
            return req;
        }
        position.replaceToken(rebuiltToken);
        return position.getRequest();
    }

    @Override
    public HttpResponse getResponse() {
        HttpResponse resp = (current != null && current.hasResponse()) ? current.response() : null;
        if (isRequest || position == null || rebuiltToken == null || resp == null) {
            return resp;
        }
        position.replaceToken(rebuiltToken);
        return position.getResponse();
    }

    // --------------------------------------------------------------- helpers

    private String safeMsg(Throwable t) {
        String m = t.getMessage();
        return (m == null || m.isEmpty()) ? t.getClass().getSimpleName() : m;
    }

    @SuppressWarnings("unused")
    private void warn(String msg) {
        JOptionPane.showMessageDialog(
                api.userInterface().swingUtils().suiteFrame(), msg, "PASETO",
                JOptionPane.WARNING_MESSAGE);
    }
}
