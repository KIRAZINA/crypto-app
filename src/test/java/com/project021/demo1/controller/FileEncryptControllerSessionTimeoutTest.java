package com.project021.demo1.controller;

import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.extension.ExtendWith;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.mockito.MockitoAnnotations;
import org.testfx.api.FxRobot;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;
import org.testfx.util.WaitForAsyncUtils;

import com.project021.demo1.database.Database;
import com.project021.demo1.model.User;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.FileEncryptionService;
import com.project021.demo1.utils.SessionTimeoutManager;
import com.project021.demo1.utils.ViewNavigator;

import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;

@ExtendWith(ApplicationExtension.class)
class FileEncryptControllerSessionTimeoutTest {

    private static final Duration TIMEOUT = Duration.ofMillis(800);

    @Mock
    private Database database;
    @Mock
    private CryptoService cryptoService;
    @Mock
    private FileEncryptionService fileEncryptionService;
    @Mock
    private ViewNavigator navigator;

    private AutoCloseable closeable;
    private FileEncryptController controller;
    private ExecutorService executor;
    private Stage stage;

    private SecretKey masterKey;
    private byte[] fileKeyBytes;

    @Start
    public void start(Stage stage) throws Exception {
        this.stage = stage;
        closeable = MockitoAnnotations.openMocks(this);
        executor = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "test-timeout-worker");
            thread.setDaemon(true);
            return thread;
        });

        fileKeyBytes = new byte[32];
        Arrays.fill(fileKeyBytes, (byte) 0x2A);
        masterKey = new SecretKeySpec(new byte[32], "AES");

        FXMLLoader loader = new FXMLLoader(getClass().getResource("/com/project021/demo1/views/file_encrypt.fxml"));
        loader.setControllerFactory(controllerClass -> {
            if (controllerClass == FileEncryptController.class) {
                return new FileEncryptController(database, cryptoService, fileEncryptionService,
                        navigator, executor, TIMEOUT);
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
    void inactivityTimeoutClearsMasterAndFileKeysAndNavigatesToLogin(FxRobot robot) throws Exception {
        when(cryptoService.decryptWithMasterKey(eq("enc-file-key"), eq(masterKey), any(byte[].class)))
                .thenReturn(fileKeyBytes.clone());
        when(database.countEncryptedFilesByUserId(1)).thenReturn(0);
        when(database.getEncryptedFilesByUserId(1, FileEncryptController.PAGE_SIZE, 0))
                .thenReturn(Collections.emptyList());

        User user = new User(1, "test", "hash", "salt");
        user.setEncryptedFileKey("enc-file-key");

        WaitForAsyncUtils.waitForAsyncFx(1000, () -> controller.initSession(user, masterKey));
        assertTrue(controller.isMasterKeyAvailable());
        assertTrue(controller.isFileKeyAvailable());

        Thread.sleep(1500);
        dismissInactivityAlert(robot);

        ArgumentCaptor<SecretKey> clearedKeys = ArgumentCaptor.forClass(SecretKey.class);
        verify(cryptoService, times(2)).clearKey(clearedKeys.capture());
        List<SecretKey> cleared = clearedKeys.getAllValues();
        assertArrayEquals(masterKey.getEncoded(), cleared.get(0).getEncoded());
        assertArrayEquals(fileKeyBytes, cleared.get(1).getEncoded());

        verify(navigator).switchScene(eq(stage), eq(ViewNavigator.AUTH_VIEW),
                eq("Crypto App - Login"), isNull());
        assertFalse(controller.isMasterKeyAvailable());
        assertFalse(controller.isFileKeyAvailable());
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
                    if (node instanceof javafx.scene.control.Button button && "OK".equals(button.getText())) {
                        button.fire();
                        return true;
                    }
                }
            }
        }
        return false;
    }

    @Test
    void clearSessionStopsTimerSoTimeoutDoesNotFireAfterNavigation() throws Exception {
        when(cryptoService.decryptWithMasterKey(eq("enc-file-key"), eq(masterKey), any(byte[].class)))
                .thenReturn(fileKeyBytes.clone());
        when(database.countEncryptedFilesByUserId(1)).thenReturn(0);
        when(database.getEncryptedFilesByUserId(1, FileEncryptController.PAGE_SIZE, 0))
                .thenReturn(Collections.emptyList());

        User user = new User(1, "test", "hash", "salt");
        user.setEncryptedFileKey("enc-file-key");

        WaitForAsyncUtils.waitForAsyncFx(1000, () -> controller.initSession(user, masterKey));
        WaitForAsyncUtils.waitForAsyncFx(1000, controller::clearSession);
        Thread.sleep(1200);

        verify(cryptoService, times(2)).clearKey(any(SecretKey.class));
        verify(navigator, org.mockito.Mockito.never()).switchScene(any(), any(), any(), any());
    }
}
