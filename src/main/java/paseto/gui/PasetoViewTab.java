package paseto.gui;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;

/**
 * The editor panel shown inside Burp's request/response editors. It renders the
 * decoded PASETO (version, purpose, claims, footer) and exposes controls to
 * verify the signature and to re-sign edited claims.
 *
 * <p>The panel is intentionally passive: all behaviour is wired by
 * {@code PasetoEditorController}, which listens for edits and button presses.
 * GUI elements are created lazily on the Event Dispatch Thread by Burp.</p>
 */
public class PasetoViewTab extends JPanel {

    private final JLabel typeLabel = new JLabel(" ");
    private final javax.swing.JComboBox<String> versionCombo =
            new javax.swing.JComboBox<>(new String[]{"v1", "v2", "v3", "v4"});
    private final javax.swing.JComboBox<String> purposeCombo =
            new javax.swing.JComboBox<>(new String[]{"public", "local"});
    private final JTextArea claimsArea = monoArea();
    private final JTextArea prettyArea = monoArea();
    private final JTextField footerField = new JTextField();
    private final JTextField implicitField = new JTextField();
    private final JTextArea keyArea = monoArea();
    private final JButton verifyButton = new JButton("Verify signature");
    private final JButton signButton = new JButton("Re-sign token");
    private final JButton stripFooterButton = new JButton("Strip footer");
    private final JButton decryptButton = new JButton("Decrypt (local)");
    private final JButton encryptButton = new JButton("Encrypt (local)");
    private final JLabel statusLabel = new JLabel(" ");
    private final JLabel keyLabel = new JLabel("Public key (verify) / secret key (re-sign):");

    public PasetoViewTab() {
        super(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        build();
    }

    private static JTextArea monoArea() {
        JTextArea a = new JTextArea();
        a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        a.setLineWrap(true);
        a.setWrapStyleWord(false);
        return a;
    }

    private void build() {
        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        typeLabel.setFont(typeLabel.getFont().deriveFont(Font.BOLD, 13f));
        top.add(new JLabel("Detected:"));
        top.add(typeLabel);
        top.add(new JLabel("   Emit as:"));
        top.add(versionCombo);
        top.add(purposeCombo);
        add(top, BorderLayout.NORTH);

        JPanel center = new JPanel();
        center.setLayout(new BoxLayout(center, BoxLayout.Y_AXIS));

        center.add(labelled("Claims / message  (Edit = exactly what gets signed/encrypted):"));
        prettyArea.setEditable(false);
        javax.swing.JTabbedPane claimsTabs = new javax.swing.JTabbedPane();
        claimsTabs.addTab("Edit (raw)", new JScrollPane(claimsArea));
        claimsTabs.addTab("Pretty", new JScrollPane(prettyArea));
        claimsTabs.setPreferredSize(new Dimension(560, 240));
        // Refresh the read-only Pretty view from the live edit text on tab switch.
        claimsTabs.addChangeListener(e -> {
            if (claimsTabs.getSelectedIndex() == 1) {
                prettyArea.setText(paseto.helpers.JsonPretty.format(claimsArea.getText()));
                prettyArea.setCaretPosition(0);
            }
        });
        center.add(claimsTabs);

        center.add(Box.createVerticalStrut(6));
        JPanel meta = new JPanel(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(2, 2, 2, 2);
        g.fill = GridBagConstraints.HORIZONTAL;
        g.gridx = 0; g.gridy = 0; g.weightx = 0;
        meta.add(new JLabel("Footer:"), g);
        g.gridx = 1; g.weightx = 1;
        meta.add(footerField, g);
        g.gridx = 0; g.gridy = 1; g.weightx = 0;
        meta.add(new JLabel("Implicit assertion (v3/v4):"), g);
        g.gridx = 1; g.weightx = 1;
        meta.add(implicitField, g);
        center.add(meta);

        center.add(Box.createVerticalStrut(6));
        center.add(labelledComp(keyLabel));
        JScrollPane keyScroll = new JScrollPane(keyArea);
        keyScroll.setPreferredSize(new Dimension(560, 110));
        center.add(keyScroll);

        add(center, BorderLayout.CENTER);

        JPanel bottom = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        bottom.add(verifyButton);
        bottom.add(signButton);
        bottom.add(stripFooterButton);
        bottom.add(decryptButton);
        bottom.add(encryptButton);
        bottom.add(statusLabel);
        add(bottom, BorderLayout.SOUTH);
    }

    private JPanel labelled(String text) {
        return labelledComp(new JLabel(text));
    }

    private JPanel labelledComp(JComponent c) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        p.add(c);
        return p;
    }

    // ----------------------------------------------------- accessors for controller

    public void setTypeText(String s) {
        typeLabel.setText(s);
    }

    public void setStatus(String s, Color color) {
        statusLabel.setText(s);
        statusLabel.setForeground(color);
    }

    public String getClaims() {
        return claimsArea.getText();
    }

    public void setClaims(String s) {
        claimsArea.setText(s);
        claimsArea.setCaretPosition(0);
    }

    public void setClaimsEditable(boolean editable) {
        claimsArea.setEditable(editable);
    }

    public String getFooter() {
        return footerField.getText();
    }

    public void setFooter(String s) {
        footerField.setText(s);
    }

    public String getImplicit() {
        return implicitField.getText();
    }

    public String getKey() {
        return keyArea.getText();
    }

    public JTextArea getClaimsArea() {
        return claimsArea;
    }

    public JButton getVerifyButton() {
        return verifyButton;
    }

    public JButton getSignButton() {
        return signButton;
    }

    public JButton getStripFooterButton() {
        return stripFooterButton;
    }

    public JButton getDecryptButton() {
        return decryptButton;
    }

    public JButton getEncryptButton() {
        return encryptButton;
    }

    /** Show/enable the public-token controls, hide the local ones (and vice-versa). */
    public void setMode(boolean isPublic) {
        verifyButton.setVisible(isPublic);
        signButton.setVisible(isPublic);
        stripFooterButton.setVisible(isPublic);
        decryptButton.setVisible(!isPublic);
        encryptButton.setVisible(!isPublic);
    }

    public String getSelectedText() {
        String s = claimsArea.getSelectedText();
        return s == null ? "" : s;
    }

    public void addClaimsDocumentListener(DocumentListener l) {
        claimsArea.getDocument().addDocumentListener(l);
        footerField.getDocument().addDocumentListener(l);
    }

    public void setCryptoControlsEnabled(boolean enabled) {
        verifyButton.setEnabled(enabled);
        signButton.setEnabled(enabled);
        keyArea.setEnabled(enabled);
        implicitField.setEnabled(enabled);
    }

    public void setLocalControlsEnabled(boolean enabled) {
        decryptButton.setEnabled(enabled);
        encryptButton.setEnabled(enabled);
        keyArea.setEnabled(enabled);
        implicitField.setEnabled(enabled);
    }

    public void setKeyLabel(String text) {
        keyLabel.setText(text);
    }

    public String getSelectedVersion() {
        return (String) versionCombo.getSelectedItem();
    }

    public String getSelectedPurpose() {
        return (String) purposeCombo.getSelectedItem();
    }

    public boolean isPublicSelected() {
        return "public".equals(getSelectedPurpose());
    }

    /** Set the selectors without firing their listeners (used during populate). */
    public void setSelectors(String version, String purpose, java.awt.event.ActionListener l) {
        versionCombo.removeActionListener(l);
        purposeCombo.removeActionListener(l);
        versionCombo.setSelectedItem(version);
        purposeCombo.setSelectedItem(purpose);
        versionCombo.addActionListener(l);
        purposeCombo.addActionListener(l);
    }

    public void addSelectorListener(java.awt.event.ActionListener l) {
        versionCombo.addActionListener(l);
        purposeCombo.addActionListener(l);
    }

    public void relabelSignButton(String text) {
        signButton.setText(text);
    }

    public void relabelEncryptButton(String text) {
        encryptButton.setText(text);
    }
}
