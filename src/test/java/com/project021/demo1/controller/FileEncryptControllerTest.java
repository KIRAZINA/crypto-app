package com.project021.demo1.controller;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;

import com.project021.demo1.database.Database;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.FileEncryptionService;
import com.project021.demo1.utils.ViewNavigator;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import javafx.stage.Stage;

@ExtendWith(ApplicationExtension.class)
class FileEncryptControllerTest {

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

    @Start
    public void start(Stage stage) {
        closeable = MockitoAnnotations.openMocks(this);
        executor = Executors.newSingleThreadExecutor();
        stage.show();
    }

    @AfterEach
    void tearDown() throws Exception {
        if (executor != null) {
            executor.shutdownNow();
        }
        closeable.close();
    }

    private FileEncryptController newController() {
        return new FileEncryptController(database, cryptoService, fileEncryptionService, navigator, executor);
    }

    @Test
    void defaultFileKeyIsNull() {
        // A freshly constructed controller has fileKey == null.
        // The null guard at the top of both handlers checks this before
        // reaching any code that dereferences fileKey.
        FileEncryptController controller = newController();
        assertFalse(controller.isFileKeyAvailable(),
                "fileKey must be null before initSession with a valid key");
    }

    @Test
    void handleEncryptFileDoesNotThrowNpeWhenFileKeyIsNull() throws Exception {
        // Invoke the private handler via reflection from the main thread.
        // The null guard (fileKey == null) fires, calls showAlert(), which calls
        // alert.showAndWait() — that throws IllegalStateException off the FX thread.
        // The critical guarantee: we never reach a fileKey dereference.
        FileEncryptController controller = newController();
        Method handleEncrypt = FileEncryptController.class.getDeclaredMethod("handleEncryptFile");
        handleEncrypt.setAccessible(true);

        InvocationTargetException thrown = assertThrows(InvocationTargetException.class,
                () -> handleEncrypt.invoke(controller));

        // If the cause is IllegalStateException (from showAndWait thread check),
        // the null guard successfully intercepted before the NPE would have occurred.
        // If it were a NullPointerException, the guard had failed.
        Throwable cause = thrown.getCause();
        assertNotEquals(NullPointerException.class, cause.getClass(),
                "handleEncryptFile must not reach fileKey dereference when fileKey is null");
    }

    @Test
    void handleDecryptFileDoesNotThrowNpeWhenFileKeyIsNull() throws Exception {
        FileEncryptController controller = newController();
        Method handleDecrypt = FileEncryptController.class.getDeclaredMethod("handleDecryptFile");
        handleDecrypt.setAccessible(true);

        InvocationTargetException thrown = assertThrows(InvocationTargetException.class,
                () -> handleDecrypt.invoke(controller));

        Throwable cause = thrown.getCause();
        assertNotEquals(NullPointerException.class, cause.getClass(),
                "handleDecryptFile must not reach fileKey dereference when fileKey is null");
    }
}
