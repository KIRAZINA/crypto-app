package com.project021.demo1.controller;

import java.util.Arrays;

import javax.crypto.SecretKey;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.project021.demo1.model.User;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.UserService;
import com.project021.demo1.utils.ViewNavigator;

import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;

public class AuthController {
    @FXML private TextField usernameField;
    @FXML private PasswordField passwordField;

    private static final Logger logger = LoggerFactory.getLogger(AuthController.class);

    private final UserService userService;
    private final CryptoService cryptoService;
    private final ViewNavigator navigator;

    public AuthController(UserService userService, CryptoService cryptoService, ViewNavigator navigator) {
        this.userService = userService;
        this.cryptoService = cryptoService;
        this.navigator = navigator;
    }

    @FXML
    private void handleLogin() {
        String username = usernameField.getText().trim();
        char[] password = readPassword(passwordField);

        try {
            if (username.isEmpty() || password.length == 0) {
                showError("Please fill all fields!");
                return;
            }

            User user = userService.login(username, password);
            if (user != null) {
                int iterations = user.getIterations();
                if (iterations <= 0) {
                    iterations = CryptoService.ITERATIONS;
                }
                SecretKey masterKey = cryptoService.deriveMasterKey(password, user.getSalt(), iterations);
                openMainWindow(user, masterKey);
                navigator.closeWindow(usernameField);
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
        } finally {
            Arrays.fill(password, '\0');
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

    @FXML
    private void openRegisterWindow() {
        try {
            navigator.showNewWindow(ViewNavigator.REGISTER_VIEW, "Registration",
                    (RegisterController controller) -> {
                    });
        } catch (Exception e) {
            logger.error("Error loading registration window", e);
            showError("Error loading registration window: " + e.getMessage());
        }
    }

    private void openMainWindow(User user, SecretKey masterKey) throws Exception {
        navigator.showNewWindow(ViewNavigator.MAIN_VIEW, "Crypto App",
                (MainController controller) -> controller.initSession(user, masterKey));
    }
}
