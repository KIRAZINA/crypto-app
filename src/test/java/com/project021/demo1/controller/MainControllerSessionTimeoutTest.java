package com.project021.demo1.controller;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.extension.ExtendWith;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import org.mockito.Mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.mockito.MockitoAnnotations;
import org.testfx.api.FxRobot;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;
import org.testfx.util.WaitForAsyncUtils;

import com.project021.demo1.model.User;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.UserService;
import com.project021.demo1.utils.SessionTimeoutManager;
import com.project021.demo1.utils.ViewNavigator;

import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.stage.Stage;

@ExtendWith(ApplicationExtension.class)
class MainControllerSessionTimeoutTest {

    private static final Duration TIMEOUT = Duration.ofMillis(800);

    @Mock
    private CryptoService cryptoService;
    @Mock
    private ViewNavigator navigator;
    @Mock
    private UserService userService;

    private AutoCloseable closeable;
    private MainController controller;
    private ExecutorService executor;
    private Stage stage;

    private SecretKey masterKey;
    private SecretKey aesKey;
    private SecretKey blowfishKey;
    private KeyPair rsaKeyPair;

    @Start
    public void start(Stage stage) throws Exception {
        this.stage = stage;
        closeable = MockitoAnnotations.openMocks(this);
        executor = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "test-timeout-worker");
            thread.setDaemon(true);
            return thread;
        });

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
                return new MainController(cryptoService, navigator, userService, executor, TIMEOUT);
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
        SessionTimeoutManager.stopAll();
        if (executor != null) {
            executor.shutdownNow();
        }
        closeable.close();
    }

    @Test
    void inactivityTimeoutClearsKeysAndNavigatesToLogin(FxRobot robot) throws Exception {
        initSessionOnFxThread();

        Thread.sleep(1500);
        dismissInactivityAlert(robot);

        verify(cryptoService).clearKeyPair(any(KeyPair.class));
        verify(cryptoService, times(1)).clearKey(masterKey);
        verify(cryptoService, times(1)).clearKey(aesKey);
        verify(cryptoService, times(1)).clearKey(blowfishKey);
        verify(navigator).switchScene(eq(stage), eq(ViewNavigator.AUTH_VIEW),
                eq("Crypto App - Login"), isNull());
    }

    @Test
    void manualLogoutStopsTimerSoTimeoutDoesNotFireAgain(FxRobot robot) throws Exception {
        initSessionOnFxThread();

        robot.interact(() -> robot.lookup("#logoutButton").queryAs(Button.class).fire());
        Thread.sleep(1200);

        verify(cryptoService, times(1)).clearKey(masterKey);
        verify(navigator, times(1)).switchScene(eq(stage), eq(ViewNavigator.AUTH_VIEW),
                eq("Crypto App - Login"), isNull());
    }

    @Test
    void changePasswordButtonIsPresentInMainView(FxRobot robot) {
        Button button = robot.lookup("#changePasswordButton").queryAs(Button.class);
        assertNotNull(button);
        assertTrue(button.isVisible());
    }

    private void initSessionOnFxThread() throws Exception {
        User user = new User(1, "timeout-user", "hash", "salt");
        user.setEncryptedAESKey("enc_aes");
        user.setEncryptedBlowfishKey("enc_blow");
        user.setEncryptedRSAPublicKey("enc_rsa_pub");
        user.setEncryptedRSAPrivateKey("enc_rsa_priv");

        when(cryptoService.decryptWithMasterKey(eq("enc_aes"), eq(masterKey), any(byte[].class)))
                .thenReturn(aesKey.getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_blow"), eq(masterKey), any(byte[].class)))
                .thenReturn(blowfishKey.getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_rsa_pub"), eq(masterKey), any(byte[].class)))
                .thenReturn(rsaKeyPair.getPublic().getEncoded());
        when(cryptoService.decryptWithMasterKey(eq("enc_rsa_priv"), eq(masterKey), any(byte[].class)))
                .thenReturn(rsaKeyPair.getPrivate().getEncoded());

        WaitForAsyncUtils.waitForAsyncFx(1000, () -> controller.initSession(user, masterKey));
    }

    private void dismissInactivityAlert(FxRobot robot) throws Exception {
        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(10);
        while (System.nanoTime() < deadline) {
            Boolean clicked = WaitForAsyncUtils.waitForAsyncFx(2000, this::clickOkButtonIfPresent);
            if (Boolean.TRUE.equals(clicked)) {
                return;
            }
            Thread.sleep(100);
        }
        org.junit.jupiter.api.Assertions.fail("Inactivity alert never appeared");
    }

    private boolean clickOkButtonIfPresent() {
        for (javafx.stage.Window window : javafx.stage.Window.getWindows()) {
            if (window instanceof Stage dialogStage && dialogStage.getScene() != null
                    && dialogStage.getScene().getRoot() != null) {
                for (javafx.scene.Node node : dialogStage.getScene().getRoot().lookupAll(".button")) {
                    if (node instanceof Button button && "OK".equals(button.getText())) {
                        button.fire();
                        return true;
                    }
                }
            }
        }
        return false;
    }
}
