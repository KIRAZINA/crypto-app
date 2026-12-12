package com.project021.demo1.utils;

import java.util.Objects;
import java.util.concurrent.ExecutorService;

import com.project021.demo1.controller.AuthController;
import com.project021.demo1.controller.FileEncryptController;
import com.project021.demo1.controller.MainController;
import com.project021.demo1.controller.RegisterController;
import com.project021.demo1.database.Database;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.FileEncryptionService;
import com.project021.demo1.service.UserService;
import com.project021.demo1.service.VaultService;

import javafx.util.Callback;

/**
 * JavaFX controller factory that supplies constructor-injected dependencies to
 * every FXML controller. It is created once at the composition root and used by
 * {@link ViewNavigator} for all view loads.
 */
public class ControllerFactory implements Callback<Class<?>, Object> {

    private final Database database;
    private final CryptoService cryptoService;
    private final UserService userService;
    private final VaultService vaultService;
    private final FileEncryptionService fileEncryptionService;
    private final ExecutorService databaseExecutor;

    private ViewNavigator viewNavigator;

    public ControllerFactory(Database database,
                             CryptoService cryptoService,
                             UserService userService,
                             FileEncryptionService fileEncryptionService,
                             ExecutorService databaseExecutor) {
        this.database = Objects.requireNonNull(database, "Database cannot be null");
        this.cryptoService = Objects.requireNonNull(cryptoService, "CryptoService cannot be null");
        this.userService = Objects.requireNonNull(userService, "UserService cannot be null");
        this.fileEncryptionService = Objects.requireNonNull(fileEncryptionService,
                "FileEncryptionService cannot be null");
        this.databaseExecutor = Objects.requireNonNull(databaseExecutor, "ExecutorService cannot be null");
        this.vaultService = new VaultService(database, cryptoService);
    }

    void setViewNavigator(ViewNavigator viewNavigator) {
        this.viewNavigator = Objects.requireNonNull(viewNavigator, "ViewNavigator cannot be null");
    }

    @Override
    public Object call(Class<?> controllerClass) {
        if (controllerClass == AuthController.class) {
            return new AuthController(userService, cryptoService, navigator(), vaultService, databaseExecutor);
        }
        if (controllerClass == RegisterController.class) {
            return new RegisterController(userService, navigator());
        }
        if (controllerClass == MainController.class) {
            return new MainController(cryptoService, navigator(), userService, databaseExecutor, vaultService);
        }
        if (controllerClass == FileEncryptController.class) {
            return new FileEncryptController(database, cryptoService, fileEncryptionService,
                    navigator(), databaseExecutor);
        }
        throw new IllegalArgumentException("Unsupported controller type: " + controllerClass.getName());
    }

    private ViewNavigator navigator() {
        if (viewNavigator == null) {
            throw new IllegalStateException("ViewNavigator has not been bound to ControllerFactory");
        }
        return viewNavigator;
    }
}
