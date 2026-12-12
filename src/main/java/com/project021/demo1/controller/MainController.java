package com.project021.demo1.controller;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Objects;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.project021.demo1.model.User;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.utils.KeyWrapContext;
import com.project021.demo1.utils.ViewNavigator;

import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.TextArea;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.stage.Stage;

public class MainController {

    @FXML private TextArea inputTextArea;
    @FXML private TextArea outputTextArea;
    @FXML private ComboBox<String> algorithmComboBox;
    @FXML private Button logoutButton;
    @FXML private Button fileEncryptionButton;

    private User currentUser;
    private SecretKey masterKey;

    private SecretKey aesKey;
    private KeyPair rsaKeyPair;
    private SecretKey blowfishKey;

    private static final String AES = "AES";
    private static final String RSA = "RSA";
    private static final String BLOWFISH = "Blowfish";

    private static final Logger logger = LoggerFactory.getLogger(MainController.class);

    private final CryptoService cryptoService;
    private final ViewNavigator navigator;

    public MainController(CryptoService cryptoService, ViewNavigator navigator) {
        this.cryptoService = Objects.requireNonNull(cryptoService, "CryptoService cannot be null");
        this.navigator = Objects.requireNonNull(navigator, "ViewNavigator cannot be null");
    }

    @FXML
    public void initialize() {
        algorithmComboBox.getItems().addAll(AES, RSA, BLOWFISH);
        algorithmComboBox.getSelectionModel().selectFirst();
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
            Stage stage = (Stage) fileEncryptionButton.getScene().getWindow();
            navigator.switchScene(stage, ViewNavigator.FILE_ENCRYPT_VIEW,
                    "Crypto App - File Encryption",
                    (FileEncryptController controller) ->
                            controller.initSession(sessionUser, fileViewMasterKey));
        } catch (Exception e) {
            logger.error("Error opening file encryption", e);
            showError("Error opening file encryption: " + e.getMessage());
        }
    }

    public void initSession(User user, SecretKey masterKey) {
        this.currentUser = Objects.requireNonNull(user, "User cannot be null");
        this.masterKey = Objects.requireNonNull(masterKey, "Master key cannot be null");
        logger.info("Logged in as: {}", user.getUsername());
        try {
            decryptAndLoadUserKeys();
        } catch (Exception e) {
            logger.error("Failed to load user keys", e);
            showError("Failed to load user keys: " + e.getMessage());
        }
    }
    
    private void decryptAndLoadUserKeys() throws Exception {
        // Decrypt AES Key
        String encryptedAES = currentUser.getEncryptedAESKey();
        if (encryptedAES == null || encryptedAES.isEmpty()) {
            throw new IllegalStateException("AES key not found for user");
        }
        byte[] aesKeyBytes = decryptUserKey(encryptedAES, masterKey,
                KeyWrapContext.aesKey(currentUser.getUsername()));
        this.aesKey = new SecretKeySpec(aesKeyBytes, "AES");

        // Decrypt Blowfish Key
        String encryptedBlowfish = currentUser.getEncryptedBlowfishKey();
        if (encryptedBlowfish == null || encryptedBlowfish.isEmpty()) {
            throw new IllegalStateException("Blowfish key not found for user");
        }
        byte[] blowfishKeyBytes = decryptUserKey(encryptedBlowfish, masterKey,
                KeyWrapContext.blowfishKey(currentUser.getUsername()));
        this.blowfishKey = new SecretKeySpec(blowfishKeyBytes, "Blowfish");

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

        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        RSAPublicKey publicKey = (RSAPublicKey) keyFactory.generatePublic(new X509EncodedKeySpec(rsaPublicBytes));
        RSAPrivateKey privateKey = (RSAPrivateKey) keyFactory.generatePrivate(new PKCS8EncodedKeySpec(rsaPrivateBytes));
        this.rsaKeyPair = new KeyPair(publicKey, privateKey);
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
    }

    private static SecretKey copySecretKey(SecretKey key) {
        if (key == null) {
            return null;
        }
        byte[] encoded = key.getEncoded();
        return encoded == null ? null : new SecretKeySpec(encoded, key.getAlgorithm());
    }

    private void showError(String message) {
        Alert alert = new Alert(Alert.AlertType.ERROR);
        alert.setTitle("Error");
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }
}
