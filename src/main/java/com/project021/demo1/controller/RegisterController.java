package com.project021.demo1.controller;

import java.util.Arrays;

import com.project021.demo1.service.UserService;
import com.project021.demo1.utils.ViewNavigator;

import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;

public class RegisterController {

    @FXML private TextField usernameField;
    @FXML private PasswordField passwordField;
    @FXML private PasswordField confirmPasswordField;

    private final UserService userService;
    private final ViewNavigator navigator;

    public RegisterController(UserService userService, ViewNavigator navigator) {
        this.userService = userService;
        this.navigator = navigator;
    }

    @FXML
    private void handleRegister() {
        String username = usernameField.getText().trim();
        char[] password = readPassword(passwordField);
        char[] confirm = readPassword(confirmPasswordField);

        try {
            if (username.isEmpty() || password.length == 0) {
                showError("Username and password cannot be empty!");
                return;
            }

            if (!Arrays.equals(password, confirm)) {
                showError("Passwords do not match!");
                return;
            }

            userService.register(username, password);
            showSuccess("Registration successful!");
            navigator.closeWindow(usernameField);
        } catch (IllegalArgumentException e) {
            showError(e.getMessage());
        } catch (Exception e) {
            showError("Registration error: " + e.getMessage());
        } finally {
            Arrays.fill(password, '\0');
            Arrays.fill(confirm, '\0');
        }
    }

    private static char[] readPassword(PasswordField field) {
        CharSequence characters = field.getCharacters();
        char[] buffer = new char[characters.length()];
        for (int i = 0; i < buffer.length; i++) {
            buffer[i] = characters.charAt(i);
        }
        return buffer;
    }

    private void showError(String message) {
        Alert alert = new Alert(Alert.AlertType.ERROR);
        alert.setTitle("Error");
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }

    private void showSuccess(String message) {
        Alert alert = new Alert(Alert.AlertType.INFORMATION);
        alert.setTitle("Success");
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }
}
