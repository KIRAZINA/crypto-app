package com.project021.demo1.controller;

import java.io.File;
import java.io.IOException;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import javax.crypto.SecretKey;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.project021.demo1.model.EncryptedFile;
import com.project021.demo1.model.User;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.FileEncryptionService;
import com.project021.demo1.utils.ServiceContainer;

import javafx.application.Platform;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.cell.PropertyValueFactory;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.TransferMode;
import javafx.scene.layout.VBox;
import javafx.stage.DirectoryChooser;
import javafx.stage.FileChooser;
import javafx.stage.Stage;

public class FileEncryptController {

    private static final Logger logger = LoggerFactory.getLogger(FileEncryptController.class);

    // Encrypt Tab
    @FXML private VBox encryptDropZone;
    @FXML private Label encryptFileNameLabel;
    @FXML private Label encryptFileSizeLabel;
    @FXML private Button selectEncryptButton;
    @FXML private Button encryptFileButton;
    @FXML private ProgressBar encryptProgressBar;
    @FXML private Label encryptProgressLabel;
    @FXML private Label encryptStatusLabel;

    // Decrypt Tab
    @FXML private VBox decryptDropZone;
    @FXML private Label decryptFileNameLabel;
    @FXML private Label decryptFileSizeLabel;
    @FXML private Button selectDecryptButton;
    @FXML private Button decryptFileButton;
    @FXML private ProgressBar decryptProgressBar;
    @FXML private Label decryptProgressLabel;
    @FXML private Label decryptStatusLabel;

    // History Tab
    @FXML private TableView<EncryptedFile> historyTable;
    @FXML private TableColumn<EncryptedFile, String> fileNameColumn;
    @FXML private TableColumn<EncryptedFile, String> algorithmColumn;
    @FXML private TableColumn<EncryptedFile, String> fileSizeColumn;
    @FXML private TableColumn<EncryptedFile, String> dateColumn;
    @FXML private TableColumn<EncryptedFile, Void> actionsColumn;
    @FXML private Button refreshButton;
    @FXML private Button deleteButton;

    // Navigation
    @FXML private Button backButton;
    @FXML private TabPane tabPane;

    private User currentUser;
    private SecretKey masterKey;
    private File selectedEncryptFile;
    private File selectedDecryptFile;

    private final FileEncryptionService fileEncryptionService;
    private final CryptoService cryptoService;

    public FileEncryptController() {
        this.fileEncryptionService = ServiceContainer.getFileEncryptionService();
        this.cryptoService = ServiceContainer.getCryptoService();
    }

    public void initSession(User user, SecretKey masterKey) {
        this.currentUser = Objects.requireNonNull(user, "User cannot be null");
        this.masterKey = Objects.requireNonNull(masterKey, "Master key cannot be null");
        logger.info("File encryption session started for user: {}", user.getUsername());
        try {
            loadEncryptionHistory();
        } catch (Exception e) {
            logger.error("Failed to load encryption history", e);
            showAlert(Alert.AlertType.ERROR, "Initialization Error", "Failed to load encryption history: " + e.getMessage());
        }
    }

    @FXML
    public void initialize() {
        setupDropZone(encryptDropZone, this::handleEncryptFileDrop);
        setupDropZone(decryptDropZone, this::handleDecryptFileDrop);
        setupTableColumns();
    }

    private void setupDropZone(VBox dropZone, java.util.function.Consumer<File> onFileDrop) {
        dropZone.setOnDragOver(event -> {
            if (event.getDragboard().hasFiles()) {
                event.acceptTransferModes(TransferMode.COPY);
            }
            event.consume();
        });

        dropZone.setOnDragDropped(event -> {
            if (event.getDragboard().hasFiles()) {
                File file = event.getDragboard().getFiles().get(0);
                onFileDrop.accept(file);
                event.setDropCompleted(true);
            }
            event.consume();
        });

        dropZone.setOnMouseClicked(event -> {
            if (dropZone == encryptDropZone) {
                handleSelectEncryptFile();
            } else {
                handleSelectDecryptFile();
            }
        });
    }

    private void setupTableColumns() {
        fileNameColumn.setCellValueFactory(new PropertyValueFactory<>("originalFileName"));
        algorithmColumn.setCellValueFactory(new PropertyValueFactory<>("algorithm"));
        fileSizeColumn.setCellValueFactory(cellData -> {
            long size = cellData.getValue().getFileSize();
            return new javafx.beans.property.SimpleStringProperty(FileEncryptionService.formatFileSize(size));
        });
        dateColumn.setCellValueFactory(cellData -> {
            String date = cellData.getValue().getCreatedAt().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm"));
            return new javafx.beans.property.SimpleStringProperty(date);
        });

        actionsColumn.setCellFactory(param -> new TableCell<>() {
            private final Button copyPathBtn = new Button("📋 Copy Path");

            {
                copyPathBtn.setOnAction(e -> {
                    EncryptedFile file = getTableView().getItems().get(getIndex());
                    Clipboard clipboard = Clipboard.getSystemClipboard();
                    ClipboardContent content = new ClipboardContent();
                    content.putString(file.getEncryptedFilePath());
                    clipboard.setContent(content);
                    showAlert(Alert.AlertType.INFORMATION, "Path Copied", "File path copied to clipboard");
                });
            }

            @Override
            protected void updateItem(Void item, boolean empty) {
                super.updateItem(item, empty);
                if (empty) {
                    setGraphic(null);
                } else {
                    setGraphic(copyPathBtn);
                }
            }
        });
    }

    @FXML
    private void handleSelectEncryptFile() {
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Select File to Encrypt");
        selectedEncryptFile = fileChooser.showOpenDialog(encryptDropZone.getScene().getWindow());

        if (selectedEncryptFile != null) {
            updateEncryptFileInfo();
        }
    }

    @FXML
    private void handleSelectDecryptFile() {
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Select Encrypted File to Decrypt");
        fileChooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Encrypted Files", "*.enc"));
        selectedDecryptFile = fileChooser.showOpenDialog(decryptDropZone.getScene().getWindow());

        if (selectedDecryptFile != null) {
            updateDecryptFileInfo();
        }
    }

    private void handleEncryptFileDrop(File file) {
        selectedEncryptFile = file;
        updateEncryptFileInfo();
    }

    private void handleDecryptFileDrop(File file) {
        selectedDecryptFile = file;
        updateDecryptFileInfo();
    }

    private void updateEncryptFileInfo() {
        if (selectedEncryptFile != null) {
            encryptFileNameLabel.setText(selectedEncryptFile.getName());
            encryptFileSizeLabel.setText(FileEncryptionService.formatFileSize(selectedEncryptFile.length()));
            encryptFileButton.setDisable(false);
            encryptStatusLabel.setText("");
        }
    }

    private void updateDecryptFileInfo() {
        if (selectedDecryptFile != null) {
            decryptFileNameLabel.setText(selectedDecryptFile.getName());
            decryptFileSizeLabel.setText(FileEncryptionService.formatFileSize(selectedDecryptFile.length()));
            decryptFileButton.setDisable(false);
            decryptStatusLabel.setText("");
        }
    }

    @FXML
    private void handleEncryptFile() {
        if (selectedEncryptFile == null) {
            showAlert(Alert.AlertType.WARNING, "No File", "Please select a file to encrypt");
            return;
        }

        try {
            DirectoryChooser dirChooser = new DirectoryChooser();
            dirChooser.setTitle("Select Destination Folder");
            File destDir = dirChooser.showDialog(encryptDropZone.getScene().getWindow());

            if (destDir == null) return;

            String outputFileName = selectedEncryptFile.getName() + ".enc";
            File outputFile = new File(destDir, outputFileName);

            encryptProgressBar.setVisible(true);
            encryptProgressLabel.setVisible(true);
            encryptFileButton.setDisable(true);

            fileEncryptionService.encryptFile(selectedEncryptFile, outputFile, masterKey, progress -> {
                Platform.runLater(() -> {
                    encryptProgressBar.setProgress(progress);
                    encryptProgressLabel.setText(String.format("Encrypting: %.0f%%", progress * 100));
                });
            });

            // Save to database
            EncryptedFile encFile = new EncryptedFile(
                    currentUser.getId(),
                    selectedEncryptFile.getName(),
                    outputFile.getAbsolutePath(),
                    "AES-256-GCM",
                    outputFile.length()
            );
            ServiceContainer.getDatabase().saveEncryptedFile(encFile);

            encryptStatusLabel.setText("✅ File encrypted successfully: " + outputFile.getAbsolutePath());
            showAlert(Alert.AlertType.INFORMATION, "Success", "File encrypted successfully!\nSaved to: " + outputFile.getAbsolutePath());
            loadEncryptionHistory();

        } catch (Exception e) {
            logger.error("Encryption error", e);
            encryptStatusLabel.setText("❌ Error: " + e.getMessage());
            showAlert(Alert.AlertType.ERROR, "Encryption Error", "Failed to encrypt file: " + e.getMessage());
        } finally {
            encryptProgressBar.setVisible(false);
            encryptProgressLabel.setVisible(false);
            encryptFileButton.setDisable(false);
        }
    }

    @FXML
    private void handleDecryptFile() {
        if (selectedDecryptFile == null) {
            showAlert(Alert.AlertType.WARNING, "No File", "Please select a file to decrypt");
            return;
        }

        try {
            DirectoryChooser dirChooser = new DirectoryChooser();
            dirChooser.setTitle("Select Destination Folder");
            File destDir = dirChooser.showDialog(decryptDropZone.getScene().getWindow());

            if (destDir == null) return;

            // Remove .enc extension
            String originalName = selectedDecryptFile.getName();
            if (originalName.endsWith(".enc")) {
                originalName = originalName.substring(0, originalName.length() - 4);
            }
            File outputFile = new File(destDir, originalName);

            decryptProgressBar.setVisible(true);
            decryptProgressLabel.setVisible(true);
            decryptFileButton.setDisable(true);

            fileEncryptionService.decryptFile(selectedDecryptFile, outputFile, masterKey, progress -> {
                Platform.runLater(() -> {
                    decryptProgressBar.setProgress(progress);
                    decryptProgressLabel.setText(String.format("Decrypting: %.0f%%", progress * 100));
                });
            });

            decryptStatusLabel.setText("✅ File decrypted successfully: " + outputFile.getAbsolutePath());
            showAlert(Alert.AlertType.INFORMATION, "Success", "File decrypted successfully!\nSaved to: " + outputFile.getAbsolutePath());

        } catch (Exception e) {
            logger.error("Decryption error", e);
            decryptStatusLabel.setText("❌ Error: " + e.getMessage());
            showAlert(Alert.AlertType.ERROR, "Decryption Error", "Failed to decrypt file: " + e.getMessage());
        } finally {
            decryptProgressBar.setVisible(false);
            decryptProgressLabel.setVisible(false);
            decryptFileButton.setDisable(false);
        }
    }

    private void loadEncryptionHistory() {
        List<EncryptedFile> files = ServiceContainer.getDatabase().getEncryptedFilesByUserId(currentUser.getId());
        Platform.runLater(() -> historyTable.getItems().setAll(files));
    }

    @FXML
    private void handleRefreshHistory() {
        loadEncryptionHistory();
    }

    @FXML
    private void handleDeleteSelected() {
        EncryptedFile selected = historyTable.getSelectionModel().getSelectedItem();
        if (selected == null) {
            showAlert(Alert.AlertType.WARNING, "No Selection", "Please select a file to delete");
            return;
        }

        Alert confirmAlert = new Alert(Alert.AlertType.CONFIRMATION);
        confirmAlert.setTitle("Confirm Delete");
        confirmAlert.setHeaderText("Delete Encryption Record");
        confirmAlert.setContentText("This will only delete the record, not the actual file. Continue?");

        Optional<ButtonType> result = confirmAlert.showAndWait();
        if (result.isPresent() && result.get() == ButtonType.OK) {
            ServiceContainer.getDatabase().deleteEncryptedFile(selected.getId());
            loadEncryptionHistory();
            showAlert(Alert.AlertType.INFORMATION, "Deleted", "Record deleted successfully");
        }
    }

    @FXML
    private void handleBack() {
        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource("/com/project021/demo1/views/main.fxml"));
            Parent root = loader.load();
            MainController controller = loader.getController();
            controller.initSession(currentUser, masterKey);

            Stage stage = (Stage) backButton.getScene().getWindow();
            stage.setScene(new Scene(root));
            stage.setTitle("Crypto App");
            stage.show();

        } catch (IOException e) {
            logger.error("Error navigating back", e);
            showAlert(Alert.AlertType.ERROR, "Error", "Failed to navigate back: " + e.getMessage());
        }
    }

    private void showAlert(Alert.AlertType type, String title, String message) {
        Alert alert = new Alert(type);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }
}
