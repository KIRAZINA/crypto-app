package com.project021.demo1.controller;

import java.io.File;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.project021.demo1.model.User;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.UserService;
import com.project021.demo1.service.UserService.PasswordChangeResult;
import com.project021.demo1.service.VaultService;
import com.project021.demo1.utils.KeyWrapContext;
import com.project021.demo1.utils.SessionTimeoutManager;
import com.project021.demo1.utils.ViewNavigator;

import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.geometry.Insets;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextArea;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import javafx.stage.Window;

public class MainController {

    @FXML private TextArea inputTextArea;
    @FXML private TextArea outputTextArea;
    @FXML private ComboBox<String> algorithmComboBox;
    @FXML private Button logoutButton;
    @FXML private Button fileEncryptionButton;
    @FXML private Button changePasswordButton;
    @FXML private Button myPublicKeyButton;
    @FXML private Button exportVaultButton;
    @FXML private VBox recipientKeyPane;
    @FXML private TextArea recipientPemTextArea;
    @FXML private Label recipientFingerprintLabel;

    private User currentUser;
    private SecretKey masterKey;

    private SecretKey aesKey;
    private KeyPair rsaKeyPair;
    private SecretKey blowfishKey;

    private SessionTimeoutManager sessionTimeoutManager;
    private long sessionEpoch;

    private static final String AES = "AES";
    private static final String RSA = "RSA";
    private static final String BLOWFISH = "Blowfish";
    private static final String HYBRID = "Hybrid (Recipient RSA)";

    private static final Logger logger = LoggerFactory.getLogger(MainController.class);

    private final CryptoService cryptoService;
    private final ViewNavigator navigator;
    private final UserService userService;
    private final VaultService vaultService;
    private final ExecutorService executorService;
    private final Duration sessionTimeout;

    public MainController(CryptoService cryptoService, ViewNavigator navigator) {
        this(cryptoService, navigator, null, null, SessionTimeoutManager.DEFAULT_TIMEOUT);
    }

    public MainController(CryptoService cryptoService, ViewNavigator navigator,
                          UserService userService, ExecutorService executorService) {
        this(cryptoService, navigator, userService, executorService,
                SessionTimeoutManager.DEFAULT_TIMEOUT);
    }

    public MainController(CryptoService cryptoService, ViewNavigator navigator,
                          UserService userService, ExecutorService executorService,
                          Duration sessionTimeout) {
        this(cryptoService, navigator, userService, executorService, null, sessionTimeout);
    }

    public MainController(CryptoService cryptoService, ViewNavigator navigator,
                          UserService userService, ExecutorService executorService,
                          VaultService vaultService) {
        this(cryptoService, navigator, userService, executorService, vaultService,
                SessionTimeoutManager.DEFAULT_TIMEOUT);
    }

    public MainController(CryptoService cryptoService, ViewNavigator navigator,
                          UserService userService, ExecutorService executorService,
                          VaultService vaultService, Duration sessionTimeout) {
        this.cryptoService = Objects.requireNonNull(cryptoService, "CryptoService cannot be null");
        this.navigator = Objects.requireNonNull(navigator, "ViewNavigator cannot be null");
        this.userService = userService;
        this.vaultService = vaultService;
        this.executorService = executorService;
        this.sessionTimeout = Objects.requireNonNull(sessionTimeout, "Session timeout cannot be null");
    }

    @FXML
    public void initialize() {
        algorithmComboBox.getItems().addAll(AES, RSA, BLOWFISH, HYBRID);
        algorithmComboBox.getSelectionModel().selectFirst();
        algorithmComboBox.getSelectionModel().selectedItemProperty().addListener(
                (observable, oldValue, newValue) -> applyHybridPaneVisibility(newValue));
        applyHybridPaneVisibility(algorithmComboBox.getValue());
        if (recipientPemTextArea != null) {
            recipientPemTextArea.textProperty().addListener(
                    (observable, oldValue, newValue) -> updateRecipientFingerprint());
        }
    }

    private void applyHybridPaneVisibility(String selectedAlgorithm) {
        if (recipientKeyPane == null) {
            return;
        }
        boolean hybrid = HYBRID.equals(selectedAlgorithm);
        recipientKeyPane.setVisible(hybrid);
        recipientKeyPane.setManaged(hybrid);
    }

    private void updateRecipientFingerprint() {
        if (recipientFingerprintLabel == null || recipientPemTextArea == null) {
            return;
        }
        String pem = recipientPemTextArea.getText();
        if (pem == null || pem.isBlank()) {
            recipientFingerprintLabel.setText("");
            return;
        }
        try {
            PublicKey recipientKey = cryptoService.importPublicKeyFromPem(pem);
            recipientFingerprintLabel.setText("Recipient fingerprint: "
                    + cryptoService.computePublicKeyFingerprint(recipientKey));
        } catch (RuntimeException e) {
            recipientFingerprintLabel.setText("Invalid PEM: " + e.getMessage());
        }
    }

    @FXML
    private void handleFileEncryption() {
        if (currentUser == null || masterKey == null) {
            showError("Session not initialized. Please log in again.");
            return;
        }
        try {
            User sessionUser = currentUser;
            // The file screen owns its copy of the master key so clearing it on
            // navigation/close cannot invalidate this controller's key.
            SecretKey fileViewMasterKey = copySecretKey(masterKey);
            // Likewise hand over an independent RSA key pair copy so the file
            // screen can decrypt hybrid (.henc) files and clear its own copy
            // on session end without touching this screen's pair.
            KeyPair fileViewRsaKeyPair = copyKeyPair(rsaKeyPair);
            Stage stage = (Stage) fileEncryptionButton.getScene().getWindow();
            navigator.switchScene(stage, ViewNavigator.FILE_ENCRYPT_VIEW,
                    "Crypto App - File Encryption",
                    (FileEncryptController controller) ->
                            controller.initSession(sessionUser, fileViewMasterKey, fileViewRsaKeyPair));
            // The file view owns the active session now; stop this screen's
            // inactivity timer so it cannot fire against a detached scene.
            stopSessionTimeout();
        } catch (Exception e) {
            logger.error("Error opening file encryption", e);
            showError("Error opening file encryption: " + e.getMessage());
        }
    }

    public void initSession(User user, SecretKey masterKey) {
        this.currentUser = Objects.requireNonNull(user, "User cannot be null");
        this.masterKey = Objects.requireNonNull(masterKey, "Master key cannot be null");
        this.sessionEpoch++;
        logger.info("Logged in as: {}", user.getUsername());
        try {
            decryptAndLoadUserKeys();
        } catch (Exception e) {
            logger.error("Failed to load user keys", e);
            showError("Failed to load user keys: " + e.getMessage());
        }
        startSessionTimeout();
    }
    
    private void decryptAndLoadUserKeys() throws Exception {
        // Decrypt AES Key
        String encryptedAES = currentUser.getEncryptedAESKey();
        if (encryptedAES == null || encryptedAES.isEmpty()) {
            throw new IllegalStateException("AES key not found for user");
        }
        byte[] aesKeyBytes = decryptUserKey(encryptedAES, masterKey,
                KeyWrapContext.aesKey(currentUser.getUsername()));
        try {
            this.aesKey = new SecretKeySpec(aesKeyBytes, "AES");
        } finally {
            wipeBytes(aesKeyBytes);
        }

        // Decrypt Blowfish Key
        String encryptedBlowfish = currentUser.getEncryptedBlowfishKey();
        if (encryptedBlowfish == null || encryptedBlowfish.isEmpty()) {
            throw new IllegalStateException("Blowfish key not found for user");
        }
        byte[] blowfishKeyBytes = decryptUserKey(encryptedBlowfish, masterKey,
                KeyWrapContext.blowfishKey(currentUser.getUsername()));
        try {
            this.blowfishKey = new SecretKeySpec(blowfishKeyBytes, "Blowfish");
        } finally {
            wipeBytes(blowfishKeyBytes);
        }

        // Decrypt RSA Keys
        String encryptedRSAPublic = currentUser.getEncryptedRSAPublicKey();
        String encryptedRSAPrivate = currentUser.getEncryptedRSAPrivateKey();
        if (encryptedRSAPublic == null || encryptedRSAPublic.isEmpty() ||
            encryptedRSAPrivate == null || encryptedRSAPrivate.isEmpty()) {
            throw new IllegalStateException("RSA keys not found for user");
        }
        byte[] rsaPublicBytes = decryptUserKey(encryptedRSAPublic, masterKey,
                KeyWrapContext.rsaPublicKey(currentUser.getUsername()));
        byte[] rsaPrivateBytes = decryptUserKey(encryptedRSAPrivate, masterKey,
                KeyWrapContext.rsaPrivateKey(currentUser.getUsername()));

        try {
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            RSAPublicKey publicKey = (RSAPublicKey) keyFactory.generatePublic(new X509EncodedKeySpec(rsaPublicBytes));
            RSAPrivateKey privateKey = (RSAPrivateKey) keyFactory.generatePrivate(new PKCS8EncodedKeySpec(rsaPrivateBytes));
            this.rsaKeyPair = new KeyPair(publicKey, privateKey);
        } finally {
            wipeBytes(rsaPublicBytes, rsaPrivateBytes);
        }
    }

    private static void wipeBytes(byte[]... buffers) {
        for (byte[] buffer : buffers) {
            if (buffer != null) {
                Arrays.fill(buffer, (byte) 0);
            }
        }
    }

    /**
     * Unwraps a key bound to its user/purpose. Accounts created before Sprint 3
     * have no AAD on their wrapped keys, so an authentication failure triggers a
     * one-time legacy unwrap without AAD.
     */
    private byte[] decryptUserKey(String encryptedKey, SecretKey masterKey, byte[] aad)
            throws Exception {
        try {
            return cryptoService.decryptWithMasterKey(encryptedKey, masterKey, aad);
        } catch (AEADBadTagException e) {
            logger.info("Wrapped key has no AAD binding; using legacy unwrap path");
            return cryptoService.decryptWithMasterKey(encryptedKey, masterKey);
        }
    }

    /**
     * Opens the change-password dialog and submits the work to the managed
     * database executor. Both PBKDF2 derivations and the SQLite transaction run
     * off the JavaFX Application Thread.
     */
    @FXML
    private void handleChangePassword() {
        if (currentUser == null || masterKey == null) {
            showError("Session not initialized. Please log in again.");
            return;
        }
        if (userService == null || executorService == null) {
            showError("Password change is unavailable in this session.");
            return;
        }

        ChangePasswordForm form = createChangePasswordForm();
        Optional<ButtonType> result = form.dialog().showAndWait();
        if (result.isEmpty() || result.get() != form.submitButton()) {
            return;
        }

        char[] currentPassword = readPassword(form.currentPassword());
        char[] newPassword = readPassword(form.newPassword());
        char[] confirmation = readPassword(form.confirmPassword());
        try {
            if (currentPassword.length == 0 || newPassword.length == 0) {
                showError("Current and new passwords cannot be empty.");
                return;
            }
            if (!Arrays.equals(newPassword, confirmation)) {
                showError("New passwords do not match.");
                return;
            }
            // The task owns these copies and wipes them in its own finally block.
            submitPasswordChange(currentPassword.clone(), newPassword.clone());
        } finally {
            wipe(currentPassword);
            wipe(newPassword);
            wipe(confirmation);
        }
    }

    private ChangePasswordForm createChangePasswordForm() {
        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.setTitle("Change Password");
        dialog.setHeaderText("Your encryption keys will be re-wrapped under a new master key.");

        ButtonType submitButton = new ButtonType("Change Password", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().addAll(submitButton, ButtonType.CANCEL);

        PasswordField currentPassword = new PasswordField();
        currentPassword.setPromptText("Current password");
        PasswordField newPassword = new PasswordField();
        newPassword.setPromptText("New password");
        PasswordField confirmPassword = new PasswordField();
        confirmPassword.setPromptText("Confirm new password");

        VBox content = new VBox(8,
                new Label("Current Password"), currentPassword,
                new Label("New Password"), newPassword,
                new Label("Confirm New Password"), confirmPassword);
        content.setPadding(new Insets(10));
        content.setPrefWidth(340);
        dialog.getDialogPane().setContent(content);

        var stylesheet = getClass().getResource("/com/project021/demo1/css/styles.css");
        if (stylesheet != null) {
            dialog.getDialogPane().getStylesheets().add(stylesheet.toExternalForm());
        }

        Window owner = changePasswordButton != null && changePasswordButton.getScene() != null
                ? changePasswordButton.getScene().getWindow() : null;
        if (owner != null) {
            dialog.initOwner(owner);
        }

        return new ChangePasswordForm(dialog, submitButton, currentPassword, newPassword,
                confirmPassword);
    }

    private void submitPasswordChange(char[] currentPassword, char[] newPassword) {
        final int userId = currentUser.getId();
        final long epoch = sessionEpoch;

        if (changePasswordButton != null) {
            changePasswordButton.setDisable(true);
        }

        Task<PasswordChangeResult> task = new Task<>() {
            @Override
            protected PasswordChangeResult call() throws Exception {
                try {
                    return userService.changePassword(userId, currentPassword, newPassword);
                } finally {
                    wipe(currentPassword);
                    wipe(newPassword);
                }
            }
        };

        task.setOnSucceeded(event -> {
            if (changePasswordButton != null) {
                changePasswordButton.setDisable(false);
            }
            applyPasswordChange(epoch, task.getValue());
        });

        task.setOnFailed(event -> {
            if (changePasswordButton != null) {
                changePasswordButton.setDisable(false);
            }
            if (epoch != sessionEpoch) {
                return;
            }
            Throwable error = task.getException();
            logger.error("Password change failed", error);
            showError("Password change failed: "
                    + (error != null && error.getMessage() != null
                    ? error.getMessage() : "Unknown error"));
        });

        try {
            executorService.submit(task);
        } catch (RejectedExecutionException e) {
            wipe(currentPassword);
            wipe(newPassword);
            if (changePasswordButton != null) {
                changePasswordButton.setDisable(false);
            }
            logger.warn("Password change task rejected; application may be shutting down", e);
            showError("Password change could not be started. Please try again.");
        } catch (RuntimeException e) {
            wipe(currentPassword);
            wipe(newPassword);
            if (changePasswordButton != null) {
                changePasswordButton.setDisable(false);
            }
            logger.error("Failed to submit password change", e);
            showError("Password change failed: " + e.getMessage());
        }
    }

    private void applyPasswordChange(long epoch, PasswordChangeResult result) {
        if (result == null) {
            return;
        }
        if (epoch != sessionEpoch || currentUser == null || masterKey == null) {
            // The session was locked or replaced while the change was running.
            // Never resurrect a stale session; destroy the unused new key.
            cryptoService.clearKey(result.newMasterKey());
            return;
        }

        SecretKey previousMasterKey = this.masterKey;
        this.currentUser = result.user();
        this.masterKey = result.newMasterKey();
        cryptoService.clearKey(previousMasterKey);

        logger.info("Password changed; session re-wrapped for {}", currentUser.getUsername());
        showInformation("Password changed successfully. Your session was updated.");
    }

    private static char[] readPassword(PasswordField field) {
        CharSequence characters = field.getCharacters();
        char[] buffer = new char[characters.length()];
        for (int i = 0; i < buffer.length; i++) {
            buffer[i] = characters.charAt(i);
        }
        return buffer;
    }

    private static void wipe(char[] password) {
        if (password != null) {
            Arrays.fill(password, '\0');
        }
    }

    @FXML
    private void handleExportVault() {
        if (currentUser == null || masterKey == null) {
            showError("Session not initialized. Please log in again.");
            return;
        }
        if (vaultService == null || executorService == null) {
            showError("Vault export is unavailable in this session.");
            return;
        }

        ExportVaultForm form = createExportVaultForm();
        Optional<ButtonType> result = form.dialog().showAndWait();
        if (result.isEmpty() || result.get() != form.submitButton()) {
            return;
        }

        char[] accountPassword = readPassword(form.accountPassword());
        char[] vaultPassword = readPassword(form.vaultPassword());
        char[] confirmation = readPassword(form.confirmPassword());
        try {
            if (accountPassword.length == 0 || vaultPassword.length == 0) {
                showError("Account and vault passwords cannot be empty.");
                return;
            }
            if (!Arrays.equals(vaultPassword, confirmation)) {
                showError("Vault passwords do not match.");
                return;
            }

            FileChooser fileChooser = new FileChooser();
            fileChooser.setTitle("Export Vault");
            fileChooser.getExtensionFilters().add(
                    new FileChooser.ExtensionFilter("Vault Files", "*.vault"));
            fileChooser.setInitialFileName(currentUser.getUsername() + ".vault");
            File destination = fileChooser.showSaveDialog(stageOf(exportVaultButton));
            if (destination == null) {
                return;
            }

            submitVaultExport(accountPassword.clone(), vaultPassword.clone(), destination);
        } finally {
            wipe(accountPassword);
            wipe(vaultPassword);
            wipe(confirmation);
        }
    }

    private ExportVaultForm createExportVaultForm() {
        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.setTitle("Export Vault");
        dialog.setHeaderText("Back up your encryption keys into an encrypted .vault file.");

        ButtonType submitButton = new ButtonType("Export Vault", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().addAll(submitButton, ButtonType.CANCEL);

        PasswordField accountPassword = new PasswordField();
        accountPassword.setPromptText("Current account password");
        PasswordField vaultPassword = new PasswordField();
        vaultPassword.setPromptText("New vault backup password");
        PasswordField confirmPassword = new PasswordField();
        confirmPassword.setPromptText("Confirm vault backup password");

        VBox content = new VBox(8,
                new Label("Account Password"), accountPassword,
                new Label("Vault Password"), vaultPassword,
                new Label("Confirm Vault Password"), confirmPassword);
        content.setPadding(new Insets(10));
        content.setPrefWidth(340);
        dialog.getDialogPane().setContent(content);

        var stylesheet = getClass().getResource("/com/project021/demo1/css/styles.css");
        if (stylesheet != null) {
            dialog.getDialogPane().getStylesheets().add(stylesheet.toExternalForm());
        }

        Window owner = exportVaultButton != null && exportVaultButton.getScene() != null
                ? exportVaultButton.getScene().getWindow() : null;
        if (owner != null) {
            dialog.initOwner(owner);
        }

        return new ExportVaultForm(dialog, submitButton, accountPassword, vaultPassword, confirmPassword);
    }

    private void submitVaultExport(char[] accountPassword, char[] vaultPassword, File destination) {
        final int userId = currentUser.getId();
        final long epoch = sessionEpoch;

        if (exportVaultButton != null) {
            exportVaultButton.setDisable(true);
        }

        Task<Void> task = new Task<>() {
            @Override
            protected Void call() throws Exception {
                try {
                    vaultService.exportVault(userId, accountPassword, vaultPassword, destination);
                    return null;
                } finally {
                    wipe(accountPassword);
                    wipe(vaultPassword);
                }
            }
        };

        task.setOnSucceeded(event -> {
            if (exportVaultButton != null) {
                exportVaultButton.setDisable(false);
            }
            if (epoch != sessionEpoch) {
                return;
            }
            showSuccessAlert("Vault Exported",
                    "Vault exported successfully to:\n" + destination.getAbsolutePath()
                            + "\n\nKeep this file safe: anyone with the vault password can restore your account.");
        });

        task.setOnFailed(event -> {
            if (exportVaultButton != null) {
                exportVaultButton.setDisable(false);
            }
            if (epoch != sessionEpoch) {
                return;
            }
            Throwable error = task.getException();
            logger.error("Vault export failed", error);
            showError("Vault export failed: "
                    + (error != null && error.getMessage() != null
                    ? error.getMessage() : "Unknown error"));
        });

        try {
            executorService.submit(task);
        } catch (RejectedExecutionException e) {
            wipe(accountPassword);
            wipe(vaultPassword);
            if (exportVaultButton != null) {
                exportVaultButton.setDisable(false);
            }
            logger.warn("Vault export task rejected; application may be shutting down", e);
            showError("Vault export could not be started. Please try again.");
        } catch (RuntimeException e) {
            wipe(accountPassword);
            wipe(vaultPassword);
            if (exportVaultButton != null) {
                exportVaultButton.setDisable(false);
            }
            logger.error("Failed to submit vault export", e);
            showError("Vault export failed: " + e.getMessage());
        }
    }

    private void startSessionTimeout() {
        stopSessionTimeout();
        Node anchor = changePasswordButton != null ? changePasswordButton : logoutButton;
        if (anchor == null) {
            return;
        }
        sessionTimeoutManager = new SessionTimeoutManager(sessionTimeout, this::handleInactivityTimeout);
        sessionTimeoutManager.start(anchor);
    }

    private void stopSessionTimeout() {
        if (sessionTimeoutManager != null) {
            sessionTimeoutManager.stop();
            sessionTimeoutManager = null;
        }
    }

    private void handleInactivityTimeout() {
        logger.info("Session locked due to inactivity");
        Stage stage = stageOf(changePasswordButton);
        clearKeyMaterial();

        if (stage != null) {
            try {
                navigator.switchScene(stage, ViewNavigator.AUTH_VIEW,
                        "Crypto App - Login", null);
            } catch (Exception e) {
                logger.error("Failed to navigate to login after inactivity", e);
            }
        }
        showInactivityNotice();
    }

    private static Stage stageOf(Node node) {
        if (node != null && node.getScene() != null
                && node.getScene().getWindow() instanceof Stage stage) {
            return stage;
        }
        return null;
    }

    private PublicKey requireRecipientPublicKey() {
        String pem = recipientPemTextArea == null ? null : recipientPemTextArea.getText();
        if (pem == null || pem.isBlank()) {
            throw new IllegalArgumentException(
                    "Paste the recipient's PEM public key before hybrid encryption.");
        }
        return cryptoService.importPublicKeyFromPem(pem);
    }

    @FXML
    private void handleMyPublicKey() {
        if (currentUser == null || rsaKeyPair == null) {
            showError("Session not initialized. Please log in again.");
            return;
        }
        String pem = cryptoService.exportPublicKeyToPem(rsaKeyPair.getPublic());
        String fingerprint = cryptoService.computePublicKeyFingerprint(rsaKeyPair.getPublic());

        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.setTitle("My Public Key");
        dialog.setHeaderText("Share this PEM public key so others can encrypt for you.");

        TextArea pemTextArea = new TextArea(pem);
        pemTextArea.setEditable(false);
        pemTextArea.setPrefWidth(440);
        pemTextArea.setPrefRowCount(10);

        Label fingerprintLabel = new Label("SHA-256 fingerprint:\n" + fingerprint);
        fingerprintLabel.setWrapText(true);

        Button copyPemButton = new Button("Copy PEM");
        copyPemButton.setOnAction(event -> copyToClipboard(pem, "PEM public key"));

        VBox content = new VBox(10, pemTextArea, fingerprintLabel, copyPemButton);
        content.setPadding(new Insets(10));
        dialog.getDialogPane().setContent(content);
        dialog.getDialogPane().getButtonTypes().add(ButtonType.CLOSE);

        var stylesheet = getClass().getResource("/com/project021/demo1/css/styles.css");
        if (stylesheet != null) {
            dialog.getDialogPane().getStylesheets().add(stylesheet.toExternalForm());
        }
        Window owner = myPublicKeyButton != null && myPublicKeyButton.getScene() != null
                ? myPublicKeyButton.getScene().getWindow() : null;
        if (owner != null) {
            dialog.initOwner(owner);
        }
        dialog.showAndWait();
    }

    @FXML
    private void handleCopyInput() {
        copyToClipboard(inputTextArea.getText(), "Input");
    }

    @FXML
    private void handleCopyOutput() {
        copyToClipboard(outputTextArea.getText(), "Output");
    }
    
    private void copyToClipboard(String text, String type) {
        if (text != null && !text.isEmpty()) {
            Clipboard clipboard = Clipboard.getSystemClipboard();
            ClipboardContent content = new ClipboardContent();
            content.putString(text);
            clipboard.setContent(content);
            logger.info("{} text copied to clipboard", type);
        } else {
            showError(type + " text is empty");
        }
    }

    @FXML
    private void handleEncrypt() {
        try {
            String algorithm = algorithmComboBox.getValue();
            String inputText = inputTextArea.getText();
            if (inputText == null || inputText.isEmpty()) {
                showError("Input text is empty");
                return;
            }
            
            String encryptedText = switch (algorithm) {
                case AES -> cryptoService.encryptAES(inputText, aesKey);
                case RSA -> cryptoService.encryptRSA(inputText, rsaKeyPair.getPublic());
                case BLOWFISH -> cryptoService.encryptBlowfish(inputText, blowfishKey);
                case HYBRID -> cryptoService.encryptHybridText(inputText, requireRecipientPublicKey());
                default -> throw new IllegalArgumentException("Unsupported algorithm");
            };
            
            outputTextArea.setText(encryptedText);
        } catch (Exception e) {
            logger.error("Encryption error", e);
            showError("Encryption error: " + e.getMessage());
        }
    }

    @FXML
    private void handleDecrypt() {
        try {
            String algorithm = algorithmComboBox.getValue();
            String inputText = inputTextArea.getText();
            if (inputText == null || inputText.isEmpty()) {
                showError("Input text is empty");
                return;
            }
            
            String decryptedText = switch (algorithm) {
                case AES -> cryptoService.decryptAES(inputText, aesKey);
                case RSA -> cryptoService.decryptRSA(inputText, rsaKeyPair.getPrivate());
                case BLOWFISH -> cryptoService.decryptBlowfish(inputText, blowfishKey);
                case HYBRID -> {
                    if (rsaKeyPair == null) {
                        throw new IllegalStateException(
                                "RSA key pair is not loaded. Please log in again.");
                    }
                    yield cryptoService.decryptHybridText(inputText, rsaKeyPair.getPrivate());
                }
                default -> throw new IllegalArgumentException("Unsupported algorithm");
            };
            
            outputTextArea.setText(decryptedText);
        } catch (Exception e) {
            logger.error("Decryption error", e);
            showError("Decryption error: " + e.getMessage());
        }
    }

    @FXML
    private void handleLogout() {
        try {
            Stage currentStage = (Stage) logoutButton.getScene().getWindow();
            stopSessionTimeout();
            clearKeyMaterial();
            navigator.switchScene(currentStage, ViewNavigator.AUTH_VIEW, "Crypto App - Login", null);
        } catch (Exception e) {
            logger.error("Error logging out", e);
            showError("Error logging out: " + e.getMessage());
        }
    }

    private void clearKeyMaterial() {
        if (cryptoService != null) {
            cryptoService.clearKeyPair(this.rsaKeyPair);
            cryptoService.clearKey(this.masterKey);
            cryptoService.clearKey(this.aesKey);
            cryptoService.clearKey(this.blowfishKey);
        }
        this.masterKey = null;
        this.aesKey = null;
        this.rsaKeyPair = null;
        this.blowfishKey = null;
        this.currentUser = null;
        // Invalidate any in-flight password change so it cannot resurrect keys.
        this.sessionEpoch++;
    }

    /**
     * Stops the inactivity timer and clears every key. Called by the window
     * close handler and when the controller is discarded.
     */
    public void dispose() {
        stopSessionTimeout();
        clearKeyMaterial();
    }

    private static SecretKey copySecretKey(SecretKey key) {
        if (key == null) {
            return null;
        }
        byte[] encoded = key.getEncoded();
        return encoded == null ? null : new SecretKeySpec(encoded, key.getAlgorithm());
    }

    private static KeyPair copyKeyPair(KeyPair keyPair) throws Exception {
        if (keyPair == null) {
            return null;
        }
        byte[] publicBytes = keyPair.getPublic().getEncoded();
        byte[] privateBytes = keyPair.getPrivate().getEncoded();
        try {
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            RSAPublicKey publicKey = (RSAPublicKey) keyFactory.generatePublic(
                    new X509EncodedKeySpec(publicBytes));
            RSAPrivateKey privateKey = (RSAPrivateKey) keyFactory.generatePrivate(
                    new PKCS8EncodedKeySpec(privateBytes));
            return new KeyPair(publicKey, privateKey);
        } finally {
            if (publicBytes != null) {
                Arrays.fill(publicBytes, (byte) 0);
            }
            if (privateBytes != null) {
                Arrays.fill(privateBytes, (byte) 0);
            }
        }
    }

    private void showError(String message) {
        Alert alert = new Alert(Alert.AlertType.ERROR);
        alert.setTitle("Error");
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }

    private void showInformation(String message) {
        Alert alert = new Alert(Alert.AlertType.INFORMATION);
        alert.setTitle("Password Changed");
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }

    private void showSuccessAlert(String title, String message) {
        Alert alert = new Alert(Alert.AlertType.INFORMATION);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }

    private void showInactivityNotice() {
        Alert alert = new Alert(Alert.AlertType.INFORMATION);
        alert.setTitle("Session Locked");
        alert.setHeaderText(null);
        alert.setContentText("Session locked due to inactivity.");
        alert.showAndWait();
    }

    /**
     * Dialog controls kept together so the handler can read each field once and
     * wipe the resulting buffers.
     */
    private record ChangePasswordForm(Dialog<ButtonType> dialog, ButtonType submitButton,
                                      PasswordField currentPassword, PasswordField newPassword,
                                      PasswordField confirmPassword) {
    }

    private record ExportVaultForm(Dialog<ButtonType> dialog, ButtonType submitButton,
                                   PasswordField accountPassword, PasswordField vaultPassword,
                                   PasswordField confirmPassword) {
    }
}
