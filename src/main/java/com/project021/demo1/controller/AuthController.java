package com.project021.demo1.controller;

import java.io.File;
import java.util.Arrays;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;

import javax.crypto.SecretKey;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.project021.demo1.model.User;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.UserService;
import com.project021.demo1.service.VaultService;
import com.project021.demo1.utils.ViewNavigator;

import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.geometry.Insets;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Window;

public class AuthController {
    @FXML private TextField usernameField;
    @FXML private PasswordField passwordField;
    @FXML private Button restoreVaultButton;

    private static final Logger logger = LoggerFactory.getLogger(AuthController.class);

    private final UserService userService;
    private final CryptoService cryptoService;
    private final ViewNavigator navigator;
    private final VaultService vaultService;
    private final ExecutorService executorService;

    public AuthController(UserService userService, CryptoService cryptoService, ViewNavigator navigator) {
        this(userService, cryptoService, navigator, null, null);
    }

    public AuthController(UserService userService, CryptoService cryptoService, ViewNavigator navigator,
                          VaultService vaultService, ExecutorService executorService) {
        this.userService = userService;
        this.cryptoService = cryptoService;
        this.navigator = navigator;
        this.vaultService = vaultService;
        this.executorService = executorService;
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

    @FXML
    private void handleRestoreVault() {
        if (vaultService == null || executorService == null) {
            showError("Vault restore is unavailable.");
            return;
        }

        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Select Vault File to Restore");
        fileChooser.getExtensionFilters().add(
                new FileChooser.ExtensionFilter("Vault Files", "*.vault"));
        File vaultFile = fileChooser.showOpenDialog(windowOf(restoreVaultButton));
        if (vaultFile == null) {
            return;
        }

        RestoreVaultForm form = createRestoreVaultForm();
        Optional<ButtonType> result = form.dialog().showAndWait();
        if (result.isEmpty() || result.get() != form.submitButton()) {
            return;
        }

        char[] vaultPassword = readPassword(form.vaultPassword());
        char[] newAccountPassword = readPassword(form.newAccountPassword());
        char[] confirmation = readPassword(form.confirmPassword());
        try {
            if (vaultPassword.length == 0 || newAccountPassword.length == 0) {
                showError("Vault password and new account password cannot be empty.");
                return;
            }
            if (!Arrays.equals(newAccountPassword, confirmation)) {
                showError("New account passwords do not match.");
                return;
            }

            String targetUsername = form.targetUsername().getText();
            submitVaultRestore(vaultFile, vaultPassword.clone(), targetUsername,
                    newAccountPassword.clone());
        } finally {
            wipe(vaultPassword);
            wipe(newAccountPassword);
            wipe(confirmation);
        }
    }

    private RestoreVaultForm createRestoreVaultForm() {
        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.setTitle("Restore from Vault");
        dialog.setHeaderText("Restore your account from an encrypted .vault backup.");

        ButtonType submitButton = new ButtonType("Restore Account", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().addAll(submitButton, ButtonType.CANCEL);

        PasswordField vaultPassword = new PasswordField();
        vaultPassword.setPromptText("Vault backup password");
        TextField targetUsername = new TextField();
        targetUsername.setPromptText("New username (blank = vault username)");
        PasswordField newAccountPassword = new PasswordField();
        newAccountPassword.setPromptText("New local account password");
        PasswordField confirmPassword = new PasswordField();
        confirmPassword.setPromptText("Confirm new local account password");

        VBox content = new VBox(8,
                new Label("Vault Password"), vaultPassword,
                new Label("Target Username (optional)"), targetUsername,
                new Label("New Account Password"), newAccountPassword,
                new Label("Confirm New Account Password"), confirmPassword);
        content.setPadding(new Insets(10));
        content.setPrefWidth(340);
        dialog.getDialogPane().setContent(content);

        var stylesheet = getClass().getResource("/com/project021/demo1/css/styles.css");
        if (stylesheet != null) {
            dialog.getDialogPane().getStylesheets().add(stylesheet.toExternalForm());
        }

        Window owner = windowOf(restoreVaultButton);
        if (owner != null) {
            dialog.initOwner(owner);
        }

        return new RestoreVaultForm(dialog, submitButton, vaultPassword, targetUsername,
                newAccountPassword, confirmPassword);
    }

    private void submitVaultRestore(File vaultFile, char[] vaultPassword, String targetUsername,
                                    char[] newAccountPassword) {
        if (restoreVaultButton != null) {
            restoreVaultButton.setDisable(true);
        }

        Task<User> task = new Task<>() {
            @Override
            protected User call() throws Exception {
                try {
                    return vaultService.importVault(vaultFile, vaultPassword, targetUsername,
                            newAccountPassword);
                } finally {
                    wipe(vaultPassword);
                    wipe(newAccountPassword);
                }
            }
        };

        task.setOnSucceeded(event -> {
            if (restoreVaultButton != null) {
                restoreVaultButton.setDisable(false);
            }
            User restored = task.getValue();
            if (usernameField != null && restored != null) {
                usernameField.setText(restored.getUsername());
            }
            showSuccessAlert("Account Restored",
                    "Account '" + (restored != null ? restored.getUsername() : targetUsername)
                            + "' restored successfully.\n\nYou can now log in with your new account "
                            + "password and decrypt your previously encrypted files and messages.");
        });

        task.setOnFailed(event -> {
            if (restoreVaultButton != null) {
                restoreVaultButton.setDisable(false);
            }
            Throwable error = task.getException();
            logger.error("Vault restore failed", error);
            showError("Vault restore failed: "
                    + (error != null && error.getMessage() != null
                    ? error.getMessage() : "Unknown error"));
        });

        try {
            executorService.submit(task);
        } catch (RejectedExecutionException e) {
            wipe(vaultPassword);
            wipe(newAccountPassword);
            if (restoreVaultButton != null) {
                restoreVaultButton.setDisable(false);
            }
            logger.warn("Vault restore task rejected; application may be shutting down", e);
            showError("Vault restore could not be started. Please try again.");
        } catch (RuntimeException e) {
            wipe(vaultPassword);
            wipe(newAccountPassword);
            if (restoreVaultButton != null) {
                restoreVaultButton.setDisable(false);
            }
            logger.error("Failed to submit vault restore", e);
            showError("Vault restore failed: " + e.getMessage());
        }
    }

    private static Window windowOf(javafx.scene.Node node) {
        return node != null && node.getScene() != null ? node.getScene().getWindow() : null;
    }

    private static void wipe(char[] password) {
        if (password != null) {
            Arrays.fill(password, '\0');
        }
    }

    private void showSuccessAlert(String title, String message) {
        Alert alert = new Alert(Alert.AlertType.INFORMATION);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }

    private record RestoreVaultForm(Dialog<ButtonType> dialog, ButtonType submitButton,
                                    PasswordField vaultPassword, TextField targetUsername,
                                    PasswordField newAccountPassword, PasswordField confirmPassword) {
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
