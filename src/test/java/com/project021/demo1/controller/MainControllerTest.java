package com.project021.demo1.controller;

import java.security.KeyPair;
import java.security.KeyPairGenerator;

import javax.crypto.AEADBadTagException;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

import org.junit.jupiter.api.AfterEach;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.mockito.MockitoAnnotations;
import org.testfx.api.FxRobot;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;
import org.testfx.util.WaitForAsyncUtils;

import com.project021.demo1.model.User;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.utils.ViewNavigator;

import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.TextArea;
import javafx.stage.Stage;

@SuppressWarnings("unchecked")
@ExtendWith(ApplicationExtension.class)
class MainControllerTest {

    @Mock
    private CryptoService cryptoService;
    @Mock
    private ViewNavigator navigator;

    private AutoCloseable closeable;
    private MainController controller;

    private SecretKey masterKey;
    private SecretKey aesKey;
    private SecretKey blowfishKey;
    private KeyPair rsaKeyPair;

    @Start
    public void start(Stage stage) throws Exception {
        closeable = MockitoAnnotations.openMocks(this);

        // Generate real keys for mocking
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(128);
        aesKey = keyGen.generateKey();
        masterKey = keyGen.generateKey();

        keyGen = KeyGenerator.getInstance("Blowfish");
        keyGen.init(128);
        blowfishKey = keyGen.generateKey();

        KeyPairGenerator keyPairGen = KeyPairGenerator.getInstance("RSA");
        keyPairGen.initialize(2048);
        rsaKeyPair = keyPairGen.generateKeyPair();

        FXMLLoader loader = new FXMLLoader(getClass().getResource("/com/project021/demo1/views/main.fxml"));
        loader.setControllerFactory(controllerClass -> {
            if (controllerClass == MainController.class) {
                return new MainController(cryptoService, navigator);
            }
            throw new IllegalArgumentException("Unexpected controller: " + controllerClass.getName());
        });
        Parent root = loader.load();
        controller = loader.getController();

        stage.setScene(new Scene(root));
        stage.show();
    }

    @AfterEach
    void tearDown() throws Exception {
        closeable.close();
    }

    @Test
    void testEncryptionFlow(FxRobot robot) throws Exception {
        // Setup User and Mocks
        User user = new User(1, "test", "hash", "salt");
        user.setEncryptedAESKey("enc_aes");
        user.setEncryptedBlowfishKey("enc_blow");
        user.setEncryptedRSAPublicKey("enc_rsa_pub");
        user.setEncryptedRSAPrivateKey("enc_rsa_priv");

        // Mock decryption of keys
        when(cryptoService.decryptWithMasterKey(eq("enc_aes"), eq(masterKey), any(byte[].class))).thenReturn(aesKey.getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_blow"), eq(masterKey), any(byte[].class))).thenReturn(blowfishKey.getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_rsa_pub"), eq(masterKey), any(byte[].class))).thenReturn(rsaKeyPair.getPublic().getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_rsa_priv"), eq(masterKey), any(byte[].class))).thenReturn(rsaKeyPair.getPrivate().getEncoded());

        // Mock encryption operation
        when(cryptoService.encryptAES(anyString(), any())).thenReturn("encrypted_text");

        // Initialize session on UI thread
        WaitForAsyncUtils.waitForAsyncFx(500, () -> controller.initSession(user, masterKey));

        // Interact
        robot.interact(() -> {
            robot.lookup("#inputTextArea").queryAs(TextArea.class).setText("Hello World");
            robot.lookup("#algorithmComboBox").queryAs(ComboBox.class).setValue("AES");
        });

        // Verify UI state
        assertEquals("Hello World", robot.lookup("#inputTextArea").queryAs(TextArea.class).getText());
        assertEquals("AES", robot.lookup("#algorithmComboBox").queryAs(ComboBox.class).getValue());

        robot.interact(() -> robot.lookup("#encryptButton").queryAs(Button.class).fire());

        // Verify
        verify(cryptoService).encryptAES(eq("Hello World"), any());
        verify(cryptoService).decryptWithMasterKey(eq("enc_aes"), eq(masterKey), any(byte[].class));

        TextArea output = robot.lookup("#outputTextArea").queryAs(TextArea.class);
        assertEquals("encrypted_text", output.getText());
    }

    @Test
    void testDecryptionFlow(FxRobot robot) throws Exception {
        // Setup User and Mocks
        User user = new User(1, "test", "hash", "salt");
        user.setEncryptedAESKey("enc_aes");
        user.setEncryptedBlowfishKey("enc_blow");
        user.setEncryptedRSAPublicKey("enc_rsa_pub");
        user.setEncryptedRSAPrivateKey("enc_rsa_priv");

        when(cryptoService.decryptWithMasterKey(eq("enc_aes"), eq(masterKey), any(byte[].class))).thenReturn(aesKey.getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_blow"), eq(masterKey), any(byte[].class))).thenReturn(blowfishKey.getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_rsa_pub"), eq(masterKey), any(byte[].class))).thenReturn(rsaKeyPair.getPublic().getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_rsa_priv"), eq(masterKey), any(byte[].class))).thenReturn(rsaKeyPair.getPrivate().getEncoded());

        when(cryptoService.decryptAES(anyString(), any())).thenReturn("decrypted_text");

        WaitForAsyncUtils.waitForAsyncFx(500, () -> controller.initSession(user, masterKey));

        robot.interact(() -> {
            robot.lookup("#inputTextArea").queryAs(TextArea.class).setText("encrypted");
            robot.lookup("#algorithmComboBox").queryAs(ComboBox.class).setValue("AES");
        });

        // Verify UI state
        assertEquals("encrypted", robot.lookup("#inputTextArea").queryAs(TextArea.class).getText());
        assertEquals("AES", robot.lookup("#algorithmComboBox").queryAs(ComboBox.class).getValue());

        robot.interact(() -> robot.lookup("#decryptButton").queryAs(Button.class).fire());

        verify(cryptoService).decryptAES(eq("encrypted"), any());

        TextArea output = robot.lookup("#outputTextArea").queryAs(TextArea.class);
        assertEquals("decrypted_text", output.getText());
    }

    @Test
    void legacyKeysWithoutAadFallBackToPlainUnwrap(FxRobot robot) throws Exception {
        User user = new User(1, "legacy", "hash", "salt");
        user.setEncryptedAESKey("enc_aes");
        user.setEncryptedBlowfishKey("enc_blow");
        user.setEncryptedRSAPublicKey("enc_rsa_pub");
        user.setEncryptedRSAPrivateKey("enc_rsa_priv");

        when(cryptoService.decryptWithMasterKey(anyString(), eq(masterKey), any(byte[].class)))
                .thenThrow(new AEADBadTagException());
        when(cryptoService.decryptWithMasterKey(eq("enc_aes"), eq(masterKey)))
                .thenReturn(aesKey.getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_blow"), eq(masterKey)))
                .thenReturn(blowfishKey.getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_rsa_pub"), eq(masterKey)))
                .thenReturn(rsaKeyPair.getPublic().getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_rsa_priv"), eq(masterKey)))
                .thenReturn(rsaKeyPair.getPrivate().getEncoded());

        WaitForAsyncUtils.waitForAsyncFx(500, () -> controller.initSession(user, masterKey));

        verify(cryptoService).decryptWithMasterKey(eq("enc_aes"), eq(masterKey));
        verify(cryptoService).decryptWithMasterKey(eq("enc_blow"), eq(masterKey));
        verify(cryptoService).decryptWithMasterKey(eq("enc_rsa_pub"), eq(masterKey));
        verify(cryptoService).decryptWithMasterKey(eq("enc_rsa_priv"), eq(masterKey));
    }

    @Test
    void testLogout(FxRobot robot) {
        // Just verify it doesn't crash
        robot.clickOn("#logoutButton");
    }

    @Test
    void testLogoutClearsRsaKeyPair(FxRobot robot) throws Exception {
        User user = new User(1, "test", "hash", "salt");
        user.setEncryptedAESKey("enc_aes");
        user.setEncryptedBlowfishKey("enc_blow");
        user.setEncryptedRSAPublicKey("enc_rsa_pub");
        user.setEncryptedRSAPrivateKey("enc_rsa_priv");

        when(cryptoService.decryptWithMasterKey(eq("enc_aes"), eq(masterKey), any(byte[].class))).thenReturn(aesKey.getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_blow"), eq(masterKey), any(byte[].class))).thenReturn(blowfishKey.getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_rsa_pub"), eq(masterKey), any(byte[].class))).thenReturn(rsaKeyPair.getPublic().getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_rsa_priv"), eq(masterKey), any(byte[].class))).thenReturn(rsaKeyPair.getPrivate().getEncoded());

        WaitForAsyncUtils.waitForAsyncFx(500, () -> controller.initSession(user, masterKey));

        robot.interact(() -> robot.lookup("#logoutButton").queryAs(Button.class).fire());

        ArgumentCaptor<KeyPair> keyPairCaptor = ArgumentCaptor.forClass(KeyPair.class);
        verify(cryptoService).clearKeyPair(keyPairCaptor.capture());
        assertArrayEquals(rsaKeyPair.getPrivate().getEncoded(),
                keyPairCaptor.getValue().getPrivate().getEncoded(),
                "Logout must pass the loaded RSA key pair to clearKeyPair");
        verify(cryptoService).clearKey(masterKey);
    }
}
