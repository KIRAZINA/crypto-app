package com.project021.demo1;

import com.project021.demo1.utils.ServiceContainer;

import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;

public class MainApp extends Application {
    @Override
    public void start(Stage primaryStage) throws Exception {
        ServiceContainer.init();
        Parent root = FXMLLoader.load(getClass().getResource("/com/project021/demo1/views/auth.fxml"));
        primaryStage.setTitle("Crypto App - Login");
        primaryStage.setScene(new Scene(root));
        primaryStage.show();

    }

    @Override
    public void stop() throws Exception {
        try {
            if (ServiceContainer.getDatabase() != null) {
                ServiceContainer.getDatabase().close();
            }
        } finally {
            ServiceContainer.reset();
            super.stop();
        }
    }
    public static void main(String[] args) {
        launch(args);
    }
}