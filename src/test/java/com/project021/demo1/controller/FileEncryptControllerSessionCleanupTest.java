package com.project021.demo1.controller;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;
import org.testfx.util.WaitForAsyncUtils;

import com.project021.demo1.database.Database;
import com.project021.demo1.model.User;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.FileEncryptionService;
import com.project021.demo1.utils.ViewNavigator;

import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@ExtendWith(ApplicationExtension.class)
class FileEncryptControllerSessionCleanupTest {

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

    @Start
    public void start(Stage stage) throws Exception {
        closeable = MockitoAnnotations.openMocks(this);
        executor = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "test-db-worker");
            thread.setDaemon(true);
            return thread;
        });

        FXMLLoader loader = new FXMLLoader(getClass().getResource("/com/project021/demo1/views/file_encrypt.fxml"));
        loader.setControllerFactory(controllerClass -> {
            if (controllerClass == FileEncryptController.class) {
                return new FileEncryptController(database, cryptoService, fileEncryptionService,
                        navigator, executor);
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
        if (executor != null) {
            executor.shutdownNow();
        }
        closeable.close();
    }

    @Test
    void clearSessionClearsMasterAndFileKeysAndNullsState() throws Exception {
        byte[] fileKeyBytes = new byte[32];
        Arrays.fill(fileKeyBytes, (byte) 0x2A);
        SecretKey masterKey = new SecretKeySpec(new byte[32], "AES");

        when(cryptoService.decryptWithMasterKey(
                org.mockito.ArgumentMatchers.eq("enc-file-key"),
                org.mockito.ArgumentMatchers.eq(masterKey),
                any(byte[].class)))
                .thenReturn(fileKeyBytes.clone());
        when(database.countEncryptedFilesByUserId(1)).thenReturn(0);
        when(database.getEncryptedFilesByUserId(1, FileEncryptController.PAGE_SIZE, 0))
                .thenReturn(Collections.emptyList());

        User user = new User(1, "test", "hash", "salt");
        user.setEncryptedFileKey("enc-file-key");

        controller.initSession(user, masterKey);
        WaitForAsyncUtils.waitForFxEvents();

        assertTrue(controller.isMasterKeyAvailable(), "master key should be active after initSession");
        assertTrue(controller.isFileKeyAvailable(), "file key should be loaded after initSession");

        controller.clearSession();

        ArgumentCaptor<SecretKey> clearedKeys = ArgumentCaptor.forClass(SecretKey.class);
        verify(cryptoService, times(2)).clearKey(clearedKeys.capture());

        List<SecretKey> values = clearedKeys.getAllValues();
        assertArrayEquals(masterKey.getEncoded(), values.get(0).getEncoded(),
                "master key must be cleared");
        assertArrayEquals(fileKeyBytes, values.get(1).getEncoded(),
                "file key must be cleared");

        assertFalse(controller.isMasterKeyAvailable(), "master key reference must be nulled");
        assertFalse(controller.isFileKeyAvailable(), "file key reference must be nulled");
    }

    @Test
    void clearSessionClearsRsaKeyPairAndNullsIt() throws Exception {
        byte[] fileKeyBytes = new byte[32];
        Arrays.fill(fileKeyBytes, (byte) 0x2A);
        SecretKey masterKey = new SecretKeySpec(new byte[32], "AES");

        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        KeyPair keyPair = keyPairGenerator.generateKeyPair();

        FileEncryptController controller = new FileEncryptController(
                database, cryptoService, fileEncryptionService, navigator, executor);

        when(cryptoService.decryptWithMasterKey(
                org.mockito.ArgumentMatchers.eq("enc-file-key"),
                org.mockito.ArgumentMatchers.eq(masterKey),
                any(byte[].class)))
                .thenReturn(fileKeyBytes.clone());
        when(database.countEncryptedFilesByUserId(1)).thenReturn(0);
        when(database.getEncryptedFilesByUserId(1, FileEncryptController.PAGE_SIZE, 0))
                .thenReturn(Collections.emptyList());

        User user = new User(1, "test", "hash", "salt");
        user.setEncryptedFileKey("enc-file-key");

        controller.initSession(user, masterKey, keyPair);
        assertTrue(controller.isRsaKeyPairAvailable());

        controller.clearSession();

        verify(cryptoService).clearKeyPair(keyPair);
        verify(cryptoService, times(2)).clearKey(any(SecretKey.class));
        assertFalse(controller.isRsaKeyPairAvailable());
        assertFalse(controller.isMasterKeyAvailable());
        assertFalse(controller.isFileKeyAvailable());
    }

    @Test
    void clearSessionIsSafeWhenCalledTwice() {
        FileEncryptController controller = new FileEncryptController(database, cryptoService,
                fileEncryptionService, navigator, executor);

        controller.clearSession();
        controller.clearSession();

        assertFalse(controller.isMasterKeyAvailable());
        assertFalse(controller.isFileKeyAvailable());
    }
}
