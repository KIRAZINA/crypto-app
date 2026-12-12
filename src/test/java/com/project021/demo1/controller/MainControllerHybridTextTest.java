package com.project021.demo1.controller;

import java.security.KeyPair;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import javax.crypto.SecretKey;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.testfx.api.FxRobot;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;
import org.testfx.util.WaitForAsyncUtils;

import com.project021.demo1.model.User;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.UserService;
import com.project021.demo1.utils.KeyWrapContext;
import com.project021.demo1.utils.SessionTimeoutManager;
import com.project021.demo1.utils.ViewNavigator;

import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import javafx.stage.Window;

@ExtendWith(ApplicationExtension.class)
class MainControllerHybridTextTest {

    @Mock
    private ViewNavigator navigator;
    @Mock
    private UserService userService;

    private AutoCloseable closeable;
    private CryptoService cryptoService;
    private MainController controller;
    private ExecutorService executor;
    private Stage stage;

    private User user;
    private SecretKey masterKey;
    private KeyPair rsaKeyPair;

    @Start
    public void start(Stage stage) throws Exception {
        this.stage = stage;
        closeable = MockitoAnnotations.openMocks(this);
        cryptoService = new CryptoService();
        executor = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "test-hybrid-worker");
            thread.setDaemon(true);
            return thread;
        });

        masterKey = cryptoService.generateAESKey();
        SecretKey aesKey = cryptoService.generateAESKey();
        SecretKey blowfishKey = cryptoService.generateBlowfishKey();
        rsaKeyPair = cryptoService.generateRSAKeyPair();

        user = new User(1, "hybrid-user", "hash", "salt");
        user.setEncryptedAESKey(cryptoService.encryptWithMasterKey(
                aesKey.getEncoded(), masterKey, KeyWrapContext.aesKey(user.getUsername())));
        user.setEncryptedBlowfishKey(cryptoService.encryptWithMasterKey(
                blowfishKey.getEncoded(), masterKey, KeyWrapContext.blowfishKey(user.getUsername())));
        user.setEncryptedRSAPublicKey(cryptoService.encryptWithMasterKey(
                rsaKeyPair.getPublic().getEncoded(), masterKey,
                KeyWrapContext.rsaPublicKey(user.getUsername())));
        user.setEncryptedRSAPrivateKey(cryptoService.encryptWithMasterKey(
                rsaKeyPair.getPrivate().getEncoded(), masterKey,
                KeyWrapContext.rsaPrivateKey(user.getUsername())));

        FXMLLoader loader = new FXMLLoader(getClass().getResource("/com/project021/demo1/views/main.fxml"));
        loader.setControllerFactory(controllerClass -> {
            if (controllerClass == MainController.class) {
                return new MainController(cryptoService, navigator, userService, executor);
            }
            throw new IllegalArgumentException("Unexpected controller: " + controllerClass.getName());
        });
        Parent root = loader.load();
        controller = loader.getController();
        stage.setScene(new Scene(root));
        stage.show();
    }

    @BeforeEach
    void initSession() {
        WaitForAsyncUtils.waitForAsyncFx(1000, () -> controller.initSession(user, masterKey));
    }

    @AfterEach
    void tearDown() throws Exception {
        SessionTimeoutManager.stopAll();
        if (executor != null) {
            executor.shutdownNow();
        }
        WaitForAsyncUtils.waitForAsyncFx(1000, () -> new java.util.ArrayList<>(Window.getWindows())
                .forEach(window -> {
                    if (window != stage) {
                        window.hide();
                    }
                }));
        closeable.close();
    }

    @Test
    void hybridEncryptToRecipientPemShowsFingerprintAndDecryptsWithOwnPrivateKey(FxRobot robot) {
        ComboBox<String> comboBox = robot.lookup("#algorithmComboBox").queryAs(ComboBox.class);
        robot.interact(() -> comboBox.getSelectionModel().select("Hybrid (Recipient RSA)"));

        VBox recipientPane = robot.lookup("#recipientKeyPane").queryAs(VBox.class);
        assertTrue(recipientPane.isVisible() && recipientPane.isManaged(),
                "Recipient PEM pane must appear in Hybrid mode");

        String pem = cryptoService.exportPublicKeyToPem(rsaKeyPair.getPublic());
        TextArea recipientPem = robot.lookup("#recipientPemTextArea").queryAs(TextArea.class);
        robot.interact(() -> recipientPem.setText(pem));

        Label fingerprintLabel = robot.lookup("#recipientFingerprintLabel").queryAs(Label.class);
        String expectedFingerprint = cryptoService.computePublicKeyFingerprint(rsaKeyPair.getPublic());
        assertTrue(fingerprintLabel.getText().contains(expectedFingerprint),
                "Live fingerprint must be shown for a valid recipient PEM");

        String plaintext = "hybrid-ui ".repeat(2000);
        TextArea input = robot.lookup("#inputTextArea").queryAs(TextArea.class);
        TextArea output = robot.lookup("#outputTextArea").queryAs(TextArea.class);
        Button encryptButton = robot.lookup("#encryptButton").queryAs(Button.class);
        Button decryptButton = robot.lookup("#decryptButton").queryAs(Button.class);

        robot.interact(() -> input.setText(plaintext));
        robot.interact(encryptButton::fire);

        String envelope = output.getText();
        assertNotNull(envelope);
        assertTrue(envelope.startsWith("CRYP-HYBRID-V1:"), "Hybrid encrypt must produce a CRYP-HYBRID-V1 envelope");

        robot.interact(() -> input.setText(envelope));
        robot.interact(decryptButton::fire);

        assertEquals(plaintext, output.getText());
    }

    @Test
    void myPublicKeyDialogShowsPemFingerprintAndCopyButton(FxRobot robot) throws Exception {
        Button myPublicKeyButton = robot.lookup("#myPublicKeyButton").queryAs(Button.class);
        Platform.runLater(myPublicKeyButton::fire);

        String dialogContent = awaitDialogContent(robot);
        assertTrue(dialogContent.contains("-----BEGIN PUBLIC KEY-----"));
        assertTrue(dialogContent.contains(
                cryptoService.computePublicKeyFingerprint(rsaKeyPair.getPublic())));

        Boolean dismissed = WaitForAsyncUtils.waitForAsyncFx(2000, () -> {
            for (Window window : Window.getWindows()) {
                if (window instanceof Stage dialogStage && window != stage
                        && dialogStage.getScene() != null && dialogStage.getScene().getRoot() != null) {
                    for (Node node : dialogStage.getScene().getRoot().lookupAll(".button")) {
                        if (node instanceof Button button) {
                            button.fire();
                            return true;
                        }
                    }
                }
            }
            return false;
        });
        assertTrue(dismissed);
    }

    private String awaitDialogContent(FxRobot robot) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (System.nanoTime() < deadline) {
            String content = WaitForAsyncUtils.waitForAsyncFx(2000, this::collectDialogText);
            if (content != null && content.contains("BEGIN PUBLIC KEY")) {
                return content;
            }
            Thread.sleep(100);
        }
        fail("My Public Key dialog never appeared");
        return "";
    }

    private String collectDialogText() {
        StringBuilder content = new StringBuilder();
        for (Window window : Window.getWindows()) {
            if (window instanceof Stage dialogStage && window != stage
                    && dialogStage.getScene() != null && dialogStage.getScene().getRoot() != null) {
                Node root = dialogStage.getScene().getRoot();
                for (Node node : root.lookupAll(".text-area")) {
                    if (node instanceof TextArea textArea) {
                        content.append(textArea.getText()).append('\n');
                    }
                }
                for (Node node : root.lookupAll(".label")) {
                    if (node instanceof Label label) {
                        content.append(label.getText()).append('\n');
                    }
                }
                for (Node node : root.lookupAll(".button")) {
                    if (node instanceof Button button) {
                        content.append(button.getText()).append('\n');
                    }
                }
            }
        }
        return content.toString();
    }
}
