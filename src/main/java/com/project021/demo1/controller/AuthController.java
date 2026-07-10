package com.project021.demo1.controller;

import javax.crypto.SecretKey;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.project021.demo1.model.User;
import com.project021.demo1.utils.ServiceContainer;

import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.stage.Stage;

public class AuthController {
    @FXML private TextField usernameField;
    @FXML private PasswordField passwordField;

    private static final Logger logger = LoggerFactory.getLogger(AuthController.class);

    @FXML
    private void handleLogin() {
        String username = usernameField.getText().trim();
        String password = passwordField.getText().trim();

        if (username.isEmpty() || password.isEmpty()) {
            showError("Please fill all fields!");
            return;
        }

        try {
            User user = ServiceContainer.getUserService().login(username, password);
            if (user != null) {
                int iterations = user.getIterations();
                if (iterations <= 0) {
                    iterations = com.project021.demo1.service.CryptoService.ITERATIONS;
                }
                SecretKey masterKey = ServiceContainer.getCryptoService().deriveMasterKey(password, user.getSalt(), iterations);
                openMainWindow(user, masterKey);
                closeCurrentWindow();
            } else {
                showError("Invalid credentials!");
                passwordField.clear();
            }
        } catch (IllegalStateException e) {
            // Account locked due to rate limiting
            showError(e.getMessage());
            passwordField.clear();
        } catch (Exception e) {
            logger.error("Error during login", e);
            showError("Login failed: " + e.getMessage());
        }
    }

    private void showError(String message) {
        Alert alert = new Alert(Alert.AlertType.ERROR);
        alert.setTitle("Error");
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }

    @FXML
    private void openRegisterWindow() {
        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource(
                    "/com/project021/demo1/views/register.fxml"));
            Parent root = loader.load();
            Stage stage = new Stage();
            stage.setTitle("Registration");
            stage.setScene(new Scene(root));
            stage.show();
        } catch (Exception e) {
            logger.error("Error loading registration window", e);
            showError("Error loading registration window: " + e.getMessage());
        }
    }

    private void openMainWindow(User user, SecretKey masterKey) {
        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource(
                    "/com/project021/demo1/views/main.fxml"));
            Parent root = loader.load();
            MainController controller = loader.getController();
            controller.initSession(user, masterKey);
            Stage stage = new Stage();
            stage.setTitle("Crypto App");
            stage.setScene(new Scene(root));
            stage.show();
        } catch (Exception e) {
            logger.error("Error loading main window", e);
            showError("Error loading main window: " + e.getMessage());
        }
    }

    private void closeCurrentWindow() {
        ((Stage) usernameField.getScene().getWindow()).close();
    }
}
