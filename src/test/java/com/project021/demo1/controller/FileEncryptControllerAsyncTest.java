package com.project021.demo1.controller;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;
import org.testfx.util.WaitForAsyncUtils;

import com.project021.demo1.database.Database;
import com.project021.demo1.model.EncryptedFile;
import com.project021.demo1.model.User;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.FileEncryptionService;
import com.project021.demo1.utils.ViewNavigator;

import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.TableView;
import javafx.stage.Stage;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@ExtendWith(ApplicationExtension.class)
class FileEncryptControllerAsyncTest {

    @Mock
    private Database database;
    @Mock
    private CryptoService cryptoService;
    @Mock
    private FileEncryptionService fileEncryptionService;
    @Mock
    private ViewNavigator navigator;

    private AutoCloseable closeable;
    private ExecutorService executor;
    private FileEncryptController controller;
    private TableView<?> historyTable;
    private Thread fxThread;

    @Start
    public void start(Stage stage) throws Exception {
        closeable = MockitoAnnotations.openMocks(this);
        fxThread = Thread.currentThread();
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
        historyTable = (TableView<?>) root.lookup("#historyTable");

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
    void historyLoadRunsOffFxThreadAndUpdatesTableOnFxThread() throws Exception {
        SecretKey masterKey = new SecretKeySpec(new byte[32], "AES");
        User user = userWithFileKey();

        AtomicReference<Thread> countThread = new AtomicReference<>();
        AtomicReference<Thread> pageThread = new AtomicReference<>();

        when(cryptoService.decryptWithMasterKey(eq("enc-file-key"), eq(masterKey), any(byte[].class)))
                .thenReturn(new byte[32]);
        when(database.countEncryptedFilesByUserId(1)).thenAnswer(invocation -> {
            countThread.set(Thread.currentThread());
            return 1;
        });
        when(database.getEncryptedFilesByUserId(eq(1), eq(FileEncryptController.PAGE_SIZE), eq(0)))
                .thenAnswer(invocation -> {
                    pageThread.set(Thread.currentThread());
                    return List.of(file(1, "history.txt", 0));
                });

        WaitForAsyncUtils.waitForAsyncFx(2000, () -> controller.initSession(user, masterKey));
        WaitForAsyncUtils.waitFor(5, TimeUnit.SECONDS,
                () -> historyTable.getItems().size() == 1);

        assertNotNull(countThread.get());
        assertNotNull(pageThread.get());
        assertNotSame(fxThread, countThread.get(),
                "history count must execute on the database executor, not the FX thread");
        assertNotSame(fxThread, pageThread.get(),
                "history query must execute on the database executor, not the FX thread");
        assertEquals(1, controller.getTotalPages());
    }

    @Test
    void nextPageRequestsTheFollowingOffset() throws Exception {
        SecretKey masterKey = new SecretKeySpec(new byte[32], "AES");
        User user = userWithFileKey();

        List<EncryptedFile> firstPage = new ArrayList<>();
        for (int i = 0; i < FileEncryptController.PAGE_SIZE; i++) {
            firstPage.add(file(100 + i, "page-one-" + i + ".txt", i));
        }

        when(cryptoService.decryptWithMasterKey(eq("enc-file-key"), eq(masterKey), any(byte[].class)))
                .thenReturn(new byte[32]);
        when(database.countEncryptedFilesByUserId(1)).thenReturn(21);
        when(database.getEncryptedFilesByUserId(eq(1), eq(FileEncryptController.PAGE_SIZE), eq(0)))
                .thenReturn(firstPage);
        when(database.getEncryptedFilesByUserId(eq(1), eq(FileEncryptController.PAGE_SIZE),
                eq(FileEncryptController.PAGE_SIZE)))
                .thenReturn(List.of(file(999, "page-two.txt", 0)));

        WaitForAsyncUtils.waitForAsyncFx(2000, () -> controller.initSession(user, masterKey));
        WaitForAsyncUtils.waitFor(5, TimeUnit.SECONDS,
                () -> historyTable.getItems().size() == FileEncryptController.PAGE_SIZE);
        assertEquals(2, controller.getTotalPages());

        WaitForAsyncUtils.waitForAsyncFx(2000, controller::handleNextPage);
        WaitForAsyncUtils.waitFor(5, TimeUnit.SECONDS,
                () -> controller.getCurrentPage() == 1 && historyTable.getItems().size() == 1);

        verify(database).getEncryptedFilesByUserId(1, FileEncryptController.PAGE_SIZE,
                FileEncryptController.PAGE_SIZE);
        assertFalse(controller.getCurrentPage() > 1);
    }

    @Test
    void legacyFileKeyWithoutAadFallsBackToPlainUnwrap() throws Exception {
        SecretKey masterKey = new SecretKeySpec(new byte[32], "AES");
        User user = userWithFileKey();

        when(cryptoService.decryptWithMasterKey(eq("enc-file-key"), eq(masterKey), any(byte[].class)))
                .thenThrow(new AEADBadTagException());
        when(cryptoService.decryptWithMasterKey(eq("enc-file-key"), eq(masterKey)))
                .thenReturn(new byte[32]);
        when(database.countEncryptedFilesByUserId(1)).thenReturn(0);
        when(database.getEncryptedFilesByUserId(1, FileEncryptController.PAGE_SIZE, 0))
                .thenReturn(Collections.emptyList());

        WaitForAsyncUtils.waitForAsyncFx(2000, () -> controller.initSession(user, masterKey));

        assertTrue(controller.isFileKeyAvailable(),
                "Legacy file key must load through the no-AAD fallback");
        verify(cryptoService).decryptWithMasterKey(eq("enc-file-key"), eq(masterKey));
    }

    private User userWithFileKey() {
        User user = new User(1, "test", "hash", "salt");
        user.setEncryptedFileKey("enc-file-key");
        return user;
    }

    private EncryptedFile file(int id, String name, int minute) {
        return new EncryptedFile(id, 1, name, "/tmp/" + name, "AES-256-GCM", 100,
                LocalDateTime.of(2026, 1, 1, 10, minute));
    }
}
