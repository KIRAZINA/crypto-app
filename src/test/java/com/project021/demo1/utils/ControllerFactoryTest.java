package com.project021.demo1.utils;

import java.util.concurrent.ExecutorService;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;

import com.project021.demo1.controller.AuthController;
import com.project021.demo1.controller.FileEncryptController;
import com.project021.demo1.controller.MainController;
import com.project021.demo1.controller.RegisterController;
import com.project021.demo1.database.Database;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.FileEncryptionService;
import com.project021.demo1.service.UserService;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import javafx.stage.Stage;

@ExtendWith(ApplicationExtension.class)
class ControllerFactoryTest {

    @Mock
    private Database database;
    @Mock
    private CryptoService cryptoService;
    @Mock
    private UserService userService;
    @Mock
    private FileEncryptionService fileEncryptionService;
    @Mock
    private ExecutorService executorService;

    private AutoCloseable closeable;
    private ControllerFactory factory;
    private ViewNavigator navigator;

    @Start
    public void start(Stage stage) {
        closeable = MockitoAnnotations.openMocks(this);
        factory = new ControllerFactory(database, cryptoService, userService,
                fileEncryptionService, executorService);
        navigator = new ViewNavigator(factory);
        stage.show();
    }

    @AfterEach
    void tearDown() throws Exception {
        closeable.close();
    }

    @Test
    void createsEveryControllerWithInjectedDependencies() {
        assertInstanceOf(AuthController.class, factory.call(AuthController.class));
        assertInstanceOf(RegisterController.class, factory.call(RegisterController.class));
        assertInstanceOf(MainController.class, factory.call(MainController.class));
        assertInstanceOf(FileEncryptController.class, factory.call(FileEncryptController.class));
    }

    @Test
    void fxmlLoadingUsesTheFactory() throws Exception {
        ViewNavigator.LoadedView<AuthController> view = navigator.load(ViewNavigator.AUTH_VIEW);

        assertNotNull(view.root());
        assertInstanceOf(AuthController.class, view.controller());
    }

    @Test
    void rejectsUnsupportedControllerTypes() {
        assertThrows(IllegalArgumentException.class, () -> factory.call(String.class));
    }

    @Test
    void rejectsMissingDependencies() {
        assertThrows(NullPointerException.class, () -> new ControllerFactory(
                null, cryptoService, userService, fileEncryptionService, executorService));
    }
}
