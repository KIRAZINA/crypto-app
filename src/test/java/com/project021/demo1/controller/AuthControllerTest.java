package com.project021.demo1.controller;

import java.security.KeyPair;
import java.security.KeyPairGenerator;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import org.mockito.Mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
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
import com.project021.demo1.utils.ViewNavigator;

import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.TextField;
import javafx.stage.Stage;

@ExtendWith(ApplicationExtension.class)
class AuthControllerTest {

    @Mock
    private CryptoService cryptoService;
    @Mock
    private UserService userService;
    @Mock
    private ViewNavigator navigator;

    private AutoCloseable closeable;

    @Start
    public void start(Stage stage) throws Exception {
        closeable = MockitoAnnotations.openMocks(this);

        FXMLLoader loader = new FXMLLoader(getClass().getResource("/com/project021/demo1/views/auth.fxml"));
        loader.setControllerFactory(controllerClass -> {
            if (controllerClass == AuthController.class) {
                return new AuthController(userService, cryptoService, navigator);
            }
            throw new IllegalArgumentException("Unexpected controller: " + controllerClass.getName());
        });
        Parent root = loader.load();
        stage.setScene(new Scene(root));
        stage.show();
    }

    @BeforeEach
    void setUp() {
        reset(userService, cryptoService, navigator);
    }

    @AfterEach
    void tearDown() throws Exception {
        dismissOpenAlerts();
        closeable.close();
    }

    private void dismissOpenAlerts() throws Exception {
        java.util.concurrent.atomic.AtomicReference<String> state =
                new java.util.concurrent.atomic.AtomicReference<>("pending");
        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(3);
        while (System.nanoTime() < deadline) {
            Boolean settled = WaitForAsyncUtils.waitForAsyncFx(2000, () -> {
                if (javafx.stage.Window.getWindows().size() <= 1) {
                    state.set("done");
                    return true;
                }
                for (javafx.stage.Window window : new java.util.ArrayList<>(javafx.stage.Window.getWindows())) {
                    if (window instanceof Stage dialogStage && dialogStage.getScene() != null
                            && dialogStage.getScene().getRoot() != null) {
                        for (javafx.scene.Node node : dialogStage.getScene().getRoot().lookupAll(".button")) {
                            if (node instanceof Button button && "OK".equals(button.getText())) {
                                button.fire();
                                state.set("fired");
                                return true;
                            }
                        }
                    }
                }
                state.set("pending");
                return false;
            });
            if (Boolean.TRUE.equals(settled) && !"pending".equals(state.get())) {
                WaitForAsyncUtils.waitForFxEvents();
                return;
            }
            Thread.sleep(50);
        }
    }

    @Test
    void testLoginSuccess(FxRobot robot) throws Exception {
        String username = "validuser";
        String password = "validpass";
        User mockUser = new User(1, username, "hash", "salt");
        SecretKey masterKey = new SecretKeySpec(new byte[16], "AES");

        SecretKey aesKey = KeyGenerator.getInstance("AES").generateKey();
        SecretKey blowfishKey = KeyGenerator.getInstance("Blowfish").generateKey();
        KeyPair rsaKeyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();

        mockUser.setEncryptedAESKey("enc_aes");
        mockUser.setEncryptedBlowfishKey("enc_blowfish");
        mockUser.setEncryptedRSAPublicKey("enc_rsa_public");
        mockUser.setEncryptedRSAPrivateKey("enc_rsa_private");
        mockUser.setIterations(CryptoService.ITERATIONS);

        when(userService.login(eq(username), any(char[].class))).thenReturn(mockUser);
        when(cryptoService.deriveMasterKey(any(char[].class), eq("salt"), eq(CryptoService.ITERATIONS)))
                .thenReturn(masterKey);
        when(cryptoService.decryptWithMasterKey("enc_aes", masterKey)).thenReturn(aesKey.getEncoded());
        when(cryptoService.decryptWithMasterKey("enc_blowfish", masterKey)).thenReturn(blowfishKey.getEncoded());
        when(cryptoService.decryptWithMasterKey("enc_rsa_public", masterKey)).thenReturn(rsaKeyPair.getPublic().getEncoded());
        when(cryptoService.decryptWithMasterKey("enc_rsa_private", masterKey)).thenReturn(rsaKeyPair.getPrivate().getEncoded());

        assertDoesNotThrow(() -> {
            robot.clickOn("#usernameField").write(username);
            robot.clickOn("#passwordField").write(password);
            robot.clickOn("#loginButton");
            WaitForAsyncUtils.waitForFxEvents();
        });

        verify(userService).login(eq(username), any(char[].class));
        verify(navigator).showNewWindow(org.mockito.ArgumentMatchers.eq(ViewNavigator.MAIN_VIEW),
                anyString(), org.mockito.ArgumentMatchers.any());
    }

    @Test
    void loginClearsPasswordBufferAfterUse(FxRobot robot) throws Exception {
        String username = "wipeuser";
        String password = "wipepass123";
        User mockUser = new User(1, username, "hash", "salt");
        SecretKey masterKey = new SecretKeySpec(new byte[16], "AES");
        char[][] submitted = new char[1][];

        when(userService.login(eq(username), any(char[].class))).thenAnswer(invocation -> {
            submitted[0] = invocation.getArgument(1);
            return mockUser;
        });
        when(cryptoService.deriveMasterKey(any(char[].class), anyString(),
                eq(CryptoService.ITERATIONS))).thenReturn(masterKey);

        robot.interact(() -> {
            robot.lookup("#usernameField").queryAs(TextField.class).setText(username);
            robot.lookup("#passwordField").queryAs(TextField.class).setText(password);
            robot.lookup("#loginButton").queryAs(Button.class).fire();
        });

        assertNotNull(submitted[0], "Login must receive the password as char[]");
        assertArrayEquals(new char[password.length()], submitted[0],
                "AuthController must zero its password buffer in the finally block");
    }

    @Test
    void testLoginFailureShowsErrorWithoutCrashing(FxRobot robot) throws Exception {
        String username = "invalid";
        String password = "wrongpass123";

        when(userService.login(eq(username), any(char[].class))).thenReturn(null);

        assertDoesNotThrow(() -> {
            robot.clickOn("#usernameField").write(username);
            robot.clickOn("#passwordField").write(password);
            robot.clickOn("#loginButton");
        });

        verify(navigator, never()).showNewWindow(anyString(), anyString(), org.mockito.ArgumentMatchers.any());
    }

    @Test
    void testOpenRegister(FxRobot robot) throws Exception {
        assertDoesNotThrow(() -> {
            robot.clickOn("#registerButton");
            WaitForAsyncUtils.waitForFxEvents();
        });

        verify(navigator).showNewWindow(org.mockito.ArgumentMatchers.eq(ViewNavigator.REGISTER_VIEW),
                anyString(), org.mockito.ArgumentMatchers.any());
    }

    @Test
    void testLoginEmptyFields(FxRobot robot) {
        robot.clickOn("#loginButton");
        WaitForAsyncUtils.waitForFxEvents();

        verify(userService, never()).login(anyString(), any(char[].class));
    }
}
