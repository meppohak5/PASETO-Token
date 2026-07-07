package burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;
import burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider;
import burp.api.montoya.ui.editor.extension.HttpResponseEditorProvider;
import paseto.controllers.PasetoEditorController;

/**
 * Supplies the PASETO request and response editor tabs to Burp. A fresh
 * controller is created per editor instance so each tab keeps its own state.
 */
public class PasetoEditorProvider
        implements HttpRequestEditorProvider, HttpResponseEditorProvider {

    private final MontoyaApi api;

    public PasetoEditorProvider(MontoyaApi api) {
        this.api = api;
    }

    @Override
    public ExtensionProvidedHttpRequestEditor provideHttpRequestEditor(EditorCreationContext ctx) {
        return new PasetoEditorController(api, true);
    }

    @Override
    public ExtensionProvidedHttpResponseEditor provideHttpResponseEditor(EditorCreationContext ctx) {
        return new PasetoEditorController(api, false);
    }
}
