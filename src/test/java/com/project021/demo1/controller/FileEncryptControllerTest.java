package com.project021.demo1.controller;

import com.project021.demo1.model.User;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.FileEncryptionService;
import com.project021.demo1.utils.ServiceContainer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import static org.junit.jupiter.api.Assertions.*;

import javafx.stage.Stage;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

@ExtendWith(ApplicationExtension.class)
class FileEncryptControllerTest {

    @Start
    public void start(Stage stage) {
        ServiceContainer.reset();
        ServiceContainer.inject(null, new CryptoService(), null, new FileEncryptionService());
        stage.show();
    }

    @Test
    void defaultFileKeyIsNull() {
        // A freshly constructed controller has fileKey == null.
        // The null guard at the top of both handlers checks this before
        // reaching any code that dereferences fileKey.
        FileEncryptController controller = new FileEncryptController();
        assertFalse(controller.isFileKeyAvailable(),
                "fileKey must be null before initSession with a valid key");
    }

    @Test
    void handleEncryptFileDoesNotThrowNpeWhenFileKeyIsNull() throws Exception {
        // Invoke the private handler via reflection from the main thread.
        // The null guard (fileKey == null) fires, calls showAlert(), which calls
        // alert.showAndWait() — that throws IllegalStateException off the FX thread.
        // The critical guarantee: we never reach the fileKey dereference at line 271.
        FileEncryptController controller = new FileEncryptController();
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
        FileEncryptController controller = new FileEncryptController();
        Method handleDecrypt = FileEncryptController.class.getDeclaredMethod("handleDecryptFile");
        handleDecrypt.setAccessible(true);

        InvocationTargetException thrown = assertThrows(InvocationTargetException.class,
                () -> handleDecrypt.invoke(controller));

        Throwable cause = thrown.getCause();
        assertNotEquals(NullPointerException.class, cause.getClass(),
                "handleDecryptFile must not reach fileKey dereference when fileKey is null");
    }
}
