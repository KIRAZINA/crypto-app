package com.project021.demo1;

import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;
import com.project021.demo1.utils.ServiceContainer;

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
        if (ServiceContainer.getDatabase() != null) {
            ServiceContainer.getDatabase().close();
        }
        super.stop();
    }
    public static void main(String[] args) {
        launch(args);
    }
}