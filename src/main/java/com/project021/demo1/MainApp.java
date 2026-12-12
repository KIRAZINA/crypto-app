package com.project021.demo1;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.project021.demo1.database.Database;
import com.project021.demo1.utils.ControllerFactory;
import com.project021.demo1.utils.ServiceContainer;
import com.project021.demo1.utils.SessionTimeoutManager;
import com.project021.demo1.utils.ViewNavigator;

import javafx.application.Application;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;

public class MainApp extends Application {
    private static final Logger logger = LoggerFactory.getLogger(MainApp.class);

    @Override
    public void start(Stage primaryStage) throws Exception {
        ServiceContainer.init();

        ControllerFactory controllerFactory = new ControllerFactory(
                ServiceContainer.getDatabase(),
                ServiceContainer.getCryptoService(),
                ServiceContainer.getUserService(),
                ServiceContainer.getFileEncryptionService(),
                ServiceContainer.getDatabaseExecutor());
        ViewNavigator navigator = new ViewNavigator(controllerFactory);

        Parent root = navigator.load(ViewNavigator.AUTH_VIEW).root();
        primaryStage.setTitle("Crypto App - Login");
        primaryStage.setScene(new Scene(root));
        primaryStage.show();
    }

    @Override
    public void stop() {
        SessionTimeoutManager.stopAll();
        ServiceContainer.shutdownExecutor();

        try {
            Database database = ServiceContainer.getDatabase();
            if (database != null) {
                database.close();
            }
        } catch (Exception e) {
            logger.warn("Error closing database during shutdown", e);
        } finally {
            ServiceContainer.reset();
        }

        try {
            super.stop();
        } catch (Exception e) {
            logger.warn("Error during JavaFX shutdown", e);
        }
    }

    public static void main(String[] args) {
        Thread.setDefaultUncaughtExceptionHandler((thread, throwable) ->
                logger.error("Uncaught exception in thread '{}'", thread.getName(), throwable));
        launch(args);
    }
}
