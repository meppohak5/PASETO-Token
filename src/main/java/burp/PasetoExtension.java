package burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;

import java.util.ArrayList;
import java.util.List;

/**
 * PASETO Tokens &mdash; a Burp Suite extension for decoding and manipulating
 * Platform-Agnostic Security Tokens (PASETO).
 *
 * <p>Registers a request/response editor tab that recognises PASETO tokens in
 * the Authorization header, cookies or the body, decodes them, and (for the
 * {@code public} purpose) verifies signatures and re-signs edited claims across
 * PASETO v1&ndash;v4. All cryptography uses the JDK's own providers, so the
 * extension bundles no third-party runtime dependencies and works fully
 * offline.</p>
 *
 * @author Mayur Patil
 */
public class PasetoExtension implements BurpExtension {

    private final List<Registration> registrations = new ArrayList<>();

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("PASETO Tokens");

        PasetoEditorProvider editorProvider = new PasetoEditorProvider(api);
        registrations.add(api.userInterface().registerHttpRequestEditorProvider(editorProvider));
        registrations.add(api.userInterface().registerHttpResponseEditorProvider(editorProvider));
        registrations.add(api.userInterface()
                .registerContextMenuItemsProvider(new PasetoContextMenuItemsProvider(api)));

        // Clean unload: deregister everything we added.
        api.extension().registerUnloadingHandler(() -> {
            for (Registration r : registrations) {
                if (r != null && r.isRegistered()) {
                    r.deregister();
                }
            }
            registrations.clear();
            api.logging().logToOutput("PASETO Tokens unloaded cleanly.");
        });

        api.logging().logToOutput(
                "PASETO Tokens loaded. Decodes v1-v4 local/public tokens; "
                        + "verifies and re-signs public tokens (Ed25519, ECDSA-P384, RSA-PSS). "
                        + "Author: Mayur Patil.");
    }
}
