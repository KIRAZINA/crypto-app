package com.project021.demo1.controller;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Duration;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.project021.demo1.database.Database;
import com.project021.demo1.model.EncryptedFile;
import com.project021.demo1.model.User;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.FileEncryptionService;
import com.project021.demo1.utils.KeyWrapContext;
import com.project021.demo1.utils.SessionTimeoutManager;
import com.project021.demo1.utils.ViewNavigator;

import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.cell.PropertyValueFactory;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.TransferMode;
import javafx.scene.layout.VBox;
import javafx.stage.DirectoryChooser;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import javafx.stage.Window;

public class FileEncryptController {

    private static final Logger logger = LoggerFactory.getLogger(FileEncryptController.class);

    static final int PAGE_SIZE = 20;

    // Encrypt Tab
    @FXML private VBox encryptDropZone;
    @FXML private Label encryptFileNameLabel;
    @FXML private Label encryptFileSizeLabel;
    @FXML private Button selectEncryptButton;
    @FXML private Button encryptFileButton;
    @FXML private ProgressBar encryptProgressBar;
    @FXML private Label encryptProgressLabel;
    @FXML private Label encryptStatusLabel;
    @FXML private CheckBox encryptHybridCheckBox;
    @FXML private VBox recipientKeyPane;
    @FXML private TextArea recipientPemTextArea;
    @FXML private Label recipientFingerprintLabel;
    @FXML private Button loadRecipientPemButton;

    // Decrypt Tab
    @FXML private VBox decryptDropZone;
    @FXML private Label decryptFileNameLabel;
    @FXML private Label decryptFileSizeLabel;
    @FXML private Button selectDecryptButton;
    @FXML private Button decryptFileButton;
    @FXML private ProgressBar decryptProgressBar;
    @FXML private Label decryptProgressLabel;
    @FXML private Label decryptStatusLabel;
    @FXML private CheckBox decryptHybridCheckBox;

    // History Tab
    @FXML private TableView<EncryptedFile> historyTable;
    @FXML private TableColumn<EncryptedFile, String> fileNameColumn;
    @FXML private TableColumn<EncryptedFile, String> algorithmColumn;
    @FXML private TableColumn<EncryptedFile, String> fileSizeColumn;
    @FXML private TableColumn<EncryptedFile, String> dateColumn;
    @FXML private TableColumn<EncryptedFile, Void> actionsColumn;
    @FXML private Button refreshButton;
    @FXML private Button deleteButton;
    @FXML private Button previousPageButton;
    @FXML private Button nextPageButton;
    @FXML private Label pageLabel;
    @FXML private Label historyStatusLabel;

    // Navigation
    @FXML private Button backButton;
    @FXML private TabPane tabPane;

    private User currentUser;
    private SecretKey masterKey;
    private SecretKey fileKey;
    private KeyPair rsaKeyPair;
    private File selectedEncryptFile;
    private File selectedDecryptFile;

    private int currentPage;
    private int totalPages = 1;
    private int latestHistoryRequest;

    private SessionTimeoutManager sessionTimeoutManager;

    private final Database database;
    private final FileEncryptionService fileEncryptionService;
    private final CryptoService cryptoService;
    private final ViewNavigator navigator;
    private final ExecutorService executorService;
    private final Duration sessionTimeout;

    public FileEncryptController(Database database,
                                 CryptoService cryptoService,
                                 FileEncryptionService fileEncryptionService,
                                 ViewNavigator navigator,
                                 ExecutorService executorService) {
        this(database, cryptoService, fileEncryptionService, navigator, executorService,
                SessionTimeoutManager.DEFAULT_TIMEOUT);
    }

    public FileEncryptController(Database database,
                                 CryptoService cryptoService,
                                 FileEncryptionService fileEncryptionService,
                                 ViewNavigator navigator,
                                 ExecutorService executorService,
                                 Duration sessionTimeout) {
        this.database = Objects.requireNonNull(database, "Database cannot be null");
        this.cryptoService = Objects.requireNonNull(cryptoService, "CryptoService cannot be null");
        this.fileEncryptionService = Objects.requireNonNull(fileEncryptionService,
                "FileEncryptionService cannot be null");
        this.navigator = Objects.requireNonNull(navigator, "ViewNavigator cannot be null");
        this.executorService = Objects.requireNonNull(executorService, "ExecutorService cannot be null");
        this.sessionTimeout = Objects.requireNonNull(sessionTimeout, "Session timeout cannot be null");
    }

    public void initSession(User user, SecretKey masterKey) {
        initSession(user, masterKey, null);
    }

    /**
     * Starts a session with an owned copy of the user's RSA key pair so
     * hybrid (.henc) files can be decrypted and the pair can be cleared by
     * {@link #clearSession()} without affecting the main screen's pair.
     */
    public void initSession(User user, SecretKey masterKey, KeyPair rsaKeyPair) {
        this.currentUser = Objects.requireNonNull(user, "User cannot be null");
        this.masterKey = Objects.requireNonNull(masterKey, "Master key cannot be null");
        this.rsaKeyPair = rsaKeyPair;
        this.currentPage = 0;

        // Decrypt the dedicated file-encryption key from the user's record
        try {
            String encFileKey = user.getEncryptedFileKey();
            if (encFileKey != null && !encFileKey.isEmpty()) {
                byte[] fileKeyBytes;
                try {
                    fileKeyBytes = cryptoService.decryptWithMasterKey(encFileKey, masterKey,
                            KeyWrapContext.fileKey(user.getUsername()));
                } catch (AEADBadTagException e) {
                    logger.info("File key has no AAD binding; using legacy unwrap path");
                    fileKeyBytes = cryptoService.decryptWithMasterKey(encFileKey, masterKey);
                }
                try {
                    this.fileKey = new SecretKeySpec(fileKeyBytes, "AES");
                } finally {
                    if (fileKeyBytes != null) {
                        Arrays.fill(fileKeyBytes, (byte) 0);
                    }
                }
            } else {
                throw new IllegalStateException("File encryption key not found for user");
            }
        } catch (Exception e) {
            logger.error("Failed to decrypt file encryption key", e);
            showAlert(Alert.AlertType.ERROR, "Initialization Error",
                    "Failed to load file encryption key: " + e.getMessage());
            // Disable encryption/decryption to prevent NPE if user clicks buttons anyway
            if (encryptFileButton != null) {
                encryptFileButton.setDisable(true);
            }
            if (decryptFileButton != null) {
                decryptFileButton.setDisable(true);
            }
        }

        logger.info("File encryption session started for user: {}", user.getUsername());
        loadEncryptionHistory();
        startSessionTimeout();
    }

    private void startSessionTimeout() {
        stopSessionTimeout();
        if (backButton == null) {
            return;
        }
        sessionTimeoutManager = new SessionTimeoutManager(sessionTimeout, this::handleInactivityTimeout);
        sessionTimeoutManager.start(backButton);
    }

    private void stopSessionTimeout() {
        if (sessionTimeoutManager != null) {
            sessionTimeoutManager.stop();
            sessionTimeoutManager = null;
        }
    }

    private void handleInactivityTimeout() {
        logger.info("Session locked due to inactivity");
        Stage stage = stageOf(backButton);
        clearSession();
        if (stage != null) {
            try {
                navigator.switchScene(stage, ViewNavigator.AUTH_VIEW, "Crypto App - Login", null);
            } catch (Exception e) {
                logger.error("Failed to navigate to login after inactivity", e);
            }
        }
        showAlert(Alert.AlertType.INFORMATION, "Session Locked",
                "Session locked due to inactivity.");
    }

    private static Stage stageOf(javafx.scene.Node node) {
        if (node != null && node.getScene() != null
                && node.getScene().getWindow() instanceof Stage stage) {
            return stage;
        }
        return null;
    }

    boolean isFileKeyAvailable() {
        return fileKey != null;
    }

    boolean isMasterKeyAvailable() {
        return masterKey != null;
    }

    boolean isRsaKeyPairAvailable() {
        return rsaKeyPair != null;
    }

    int getCurrentPage() {
        return currentPage;
    }

    int getTotalPages() {
        return totalPages;
    }

    /**
     * Clears all key material held by this screen. Called when navigating back
     * to the main view and when the window is closed, so the file session keys
     * do not outlive the screen that uses them.
     */
    public void clearSession() {
        stopSessionTimeout();
        try {
            if (cryptoService != null) {
                cryptoService.clearKey(this.masterKey);
                cryptoService.clearKey(this.fileKey);
                cryptoService.clearKeyPair(this.rsaKeyPair);
            }
        } finally {
            this.masterKey = null;
            this.fileKey = null;
            this.rsaKeyPair = null;
            this.currentUser = null;
            this.selectedEncryptFile = null;
            this.selectedDecryptFile = null;
        }
    }

    @FXML
    public void initialize() {
        setupDropZone(encryptDropZone, this::handleEncryptFileDrop);
        setupDropZone(decryptDropZone, this::handleDecryptFileDrop);
        setupTableColumns();
        installCloseHandler();
        updatePaginationControls();
        setupHybridControls();
    }

    private void setupHybridControls() {
        if (encryptHybridCheckBox != null && recipientKeyPane != null) {
            Runnable applyVisibility = () -> {
                boolean selected = encryptHybridCheckBox.isSelected();
                recipientKeyPane.setVisible(selected);
                recipientKeyPane.setManaged(selected);
            };
            encryptHybridCheckBox.selectedProperty().addListener(
                    (observable, oldValue, newValue) -> applyVisibility.run());
            applyVisibility.run();
        }
        if (recipientPemTextArea != null) {
            recipientPemTextArea.textProperty().addListener(
                    (observable, oldValue, newValue) -> updateRecipientFingerprint());
        }
    }

    private void updateRecipientFingerprint() {
        if (recipientFingerprintLabel == null || recipientPemTextArea == null) {
            return;
        }
        String pem = recipientPemTextArea.getText();
        if (pem == null || pem.isBlank()) {
            recipientFingerprintLabel.setText("");
            return;
        }
        try {
            PublicKey recipientKey = cryptoService.importPublicKeyFromPem(pem);
            recipientFingerprintLabel.setText("Recipient fingerprint: "
                    + cryptoService.computePublicKeyFingerprint(recipientKey));
        } catch (RuntimeException e) {
            recipientFingerprintLabel.setText("Invalid PEM: " + e.getMessage());
        }
    }

    @FXML
    private void handleLoadRecipientPem() {
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Select Recipient PEM Public Key");
        fileChooser.getExtensionFilters().addAll(
                new FileChooser.ExtensionFilter("PEM Files", "*.pem", "*.txt"),
                new FileChooser.ExtensionFilter("All Files", "*.*"));
        File pemFile = fileChooser.showOpenDialog(stageOf(backButton));
        if (pemFile == null) {
            return;
        }

        Task<String> loadTask = new Task<>() {
            @Override
            protected String call() throws Exception {
                return Files.readString(pemFile.toPath(), StandardCharsets.UTF_8);
            }
        };
        loadTask.setOnSucceeded(event -> {
            if (recipientPemTextArea != null) {
                recipientPemTextArea.setText(loadTask.getValue());
            }
        });
        loadTask.setOnFailed(event -> {
            Throwable ex = loadTask.getException();
            logger.error("Failed to load recipient PEM file", ex);
            showAlert(Alert.AlertType.ERROR, "Load Failed",
                    "Failed to load PEM file: " + (ex.getMessage() != null ? ex.getMessage() : "Unknown error"));
        });
        submit(loadTask);
    }

    private void installCloseHandler() {
        if (backButton == null) {
            return;
        }
        if (backButton.getScene() != null && backButton.getScene().getWindow() != null) {
            registerCloseHandler(backButton.getScene().getWindow());
        } else {
            backButton.sceneProperty().addListener((obs, oldScene, newScene) -> {
                if (newScene != null) {
                    newScene.windowProperty().addListener((windowObs, oldWindow, newWindow) ->
                            registerCloseHandler(newWindow));
                }
            });
        }
    }

    private void registerCloseHandler(Window window) {
        if (window instanceof Stage stage) {
            stage.setOnCloseRequest(event -> clearSession());
        }
    }

    private void setupDropZone(VBox dropZone, java.util.function.Consumer<File> onFileDrop) {
        if (dropZone == null) {
            return;
        }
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
        if (fileNameColumn == null || algorithmColumn == null || fileSizeColumn == null
                || dateColumn == null || actionsColumn == null) {
            return;
        }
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
        fileChooser.getExtensionFilters().add(new FileChooser.ExtensionFilter(
                "Encrypted Files", "*.enc", "*.henc"));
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
        boolean hybrid = encryptHybridCheckBox != null && encryptHybridCheckBox.isSelected();

        PublicKey recipientPublicKey = null;
        if (hybrid) {
            String pem = recipientPemTextArea == null ? null : recipientPemTextArea.getText();
            if (pem == null || pem.isBlank()) {
                showAlert(Alert.AlertType.WARNING, "Recipient PEM Required",
                        "Paste the recipient's PEM public key or load a .pem file before hybrid encryption.");
                return;
            }
            try {
                recipientPublicKey = cryptoService.importPublicKeyFromPem(pem);
            } catch (IllegalArgumentException e) {
                showAlert(Alert.AlertType.ERROR, "Invalid Recipient PEM", e.getMessage());
                return;
            }
        } else if (fileKey == null) {
            showAlert(Alert.AlertType.ERROR, "Not Initialized",
                    "File encryption key is not available. Please log in again.");
            return;
        }
        if (selectedEncryptFile == null) {
            showAlert(Alert.AlertType.WARNING, "No File", "Please select a file to encrypt");
            return;
        }

        DirectoryChooser dirChooser = new DirectoryChooser();
        dirChooser.setTitle("Select Destination Folder");
        File destDir = dirChooser.showDialog(encryptDropZone.getScene().getWindow());

        if (destDir == null) return;

        final File inputFile = selectedEncryptFile;
        final SecretKey key = fileKey;
        final PublicKey recipient = recipientPublicKey;
        final boolean hybridMode = hybrid;
        final int userId = currentUser.getId();
        final String outputFileName = inputFile.getName() + (hybridMode ? ".henc" : ".enc");
        final File outputFile = new File(destDir, outputFileName);

        encryptProgressBar.setVisible(true);
        encryptProgressLabel.setVisible(true);
        encryptFileButton.setDisable(true);
        backButton.setDisable(true);

        Task<EncryptedFile> encryptTask = new Task<>() {
            @Override
            protected EncryptedFile call() throws Exception {
                String algorithm;
                if (hybridMode) {
                    fileEncryptionService.encryptFileForRecipient(inputFile, outputFile, recipient,
                        progress -> {
                            updateProgress(progress, 1.0);
                            updateMessage(String.format("Encrypting: %.0f%%", progress * 100));
                        });
                    algorithm = "CRYP-HYBRID-V1";
                } else {
                    fileEncryptionService.encryptFile(inputFile, outputFile, key,
                        progress -> {
                            updateProgress(progress, 1.0);
                            updateMessage(String.format("Encrypting: %.0f%%", progress * 100));
                        });
                    algorithm = "AES-256-GCM";
                }
                EncryptedFile record = new EncryptedFile(
                        userId,
                        inputFile.getName(),
                        outputFile.getAbsolutePath(),
                        algorithm,
                        outputFile.length());
                return database.saveEncryptedFile(record);
            }
        };

        encryptProgressBar.progressProperty().bind(encryptTask.progressProperty());
        encryptProgressLabel.textProperty().bind(encryptTask.messageProperty());

        encryptTask.setOnSucceeded(e -> {
            try {
                encryptStatusLabel.setText("✅ File encrypted successfully: " + outputFile.getAbsolutePath());
                showAlert(Alert.AlertType.INFORMATION, "Success",
                        "File encrypted successfully!\nSaved to: " + outputFile.getAbsolutePath());
                loadEncryptionHistory();
            } finally {
                unbindEncryptProgress();
            }
        });

        encryptTask.setOnFailed(e -> {
            Throwable ex = encryptTask.getException();
            logger.error("Encryption error", ex);
            encryptStatusLabel.setText("❌ Error: " + (ex.getMessage() != null ? ex.getMessage() : "Unknown error"));
            showAlert(Alert.AlertType.ERROR, "Encryption Error",
                    "Failed to encrypt file: " + (ex.getMessage() != null ? ex.getMessage() : "Unknown error"));
            unbindEncryptProgress();
        });

        submit(encryptTask);
    }

    private void unbindEncryptProgress() {
        encryptProgressBar.progressProperty().unbind();
        encryptProgressLabel.textProperty().unbind();
        encryptProgressBar.setVisible(false);
        encryptProgressLabel.setVisible(false);
        encryptFileButton.setDisable(false);
        backButton.setDisable(false);
    }

    @FXML
    private void handleDecryptFile() {
        boolean hybrid = decryptHybridCheckBox != null && decryptHybridCheckBox.isSelected();

        if (hybrid) {
            if (rsaKeyPair == null) {
                showAlert(Alert.AlertType.ERROR, "RSA Key Not Available",
                        "Your RSA key pair is not available in this session. Please log in again.");
                return;
            }
        } else if (fileKey == null) {
            showAlert(Alert.AlertType.ERROR, "Not Initialized",
                    "File encryption key is not available. Please log in again.");
            return;
        }
        if (selectedDecryptFile == null) {
            showAlert(Alert.AlertType.WARNING, "No File", "Please select a file to decrypt");
            return;
        }

        DirectoryChooser dirChooser = new DirectoryChooser();
        dirChooser.setTitle("Select Destination Folder");
        File destDir = dirChooser.showDialog(decryptDropZone.getScene().getWindow());

        if (destDir == null) return;

        // Remove .enc/.henc extension
        String originalName = selectedDecryptFile.getName();
        if (originalName.endsWith(".henc")) {
            originalName = originalName.substring(0, originalName.length() - 5);
        } else if (originalName.endsWith(".enc")) {
            originalName = originalName.substring(0, originalName.length() - 4);
        }

        final File inputFile = selectedDecryptFile;
        final SecretKey key = fileKey;
        final PrivateKey recipientPrivateKey = hybrid ? rsaKeyPair.getPrivate() : null;
        final boolean hybridMode = hybrid;
        final File outputFile = new File(destDir, originalName);

        decryptProgressBar.setVisible(true);
        decryptProgressLabel.setVisible(true);
        decryptFileButton.setDisable(true);
        backButton.setDisable(true);

        Task<Void> decryptTask = new Task<>() {
            @Override
            protected Void call() throws Exception {
                if (hybridMode) {
                    fileEncryptionService.decryptHybridFile(inputFile, outputFile, recipientPrivateKey,
                        progress -> {
                            updateProgress(progress, 1.0);
                            updateMessage(String.format("Decrypting: %.0f%%", progress * 100));
                        });
                } else {
                    fileEncryptionService.decryptFile(inputFile, outputFile, key,
                        progress -> {
                            updateProgress(progress, 1.0);
                            updateMessage(String.format("Decrypting: %.0f%%", progress * 100));
                        });
                }
                return null;
            }
        };

        decryptProgressBar.progressProperty().bind(decryptTask.progressProperty());
        decryptProgressLabel.textProperty().bind(decryptTask.messageProperty());

        decryptTask.setOnSucceeded(e -> {
            decryptStatusLabel.setText("✅ File decrypted successfully: " + outputFile.getAbsolutePath());
            showAlert(Alert.AlertType.INFORMATION, "Success",
                    "File decrypted successfully!\nSaved to: " + outputFile.getAbsolutePath());
            unbindDecryptProgress();
        });

        decryptTask.setOnFailed(e -> {
            Throwable ex = decryptTask.getException();
            logger.error("Decryption error", ex);
            decryptStatusLabel.setText("❌ Error: " + (ex.getMessage() != null ? ex.getMessage() : "Unknown error"));
            showAlert(Alert.AlertType.ERROR, "Decryption Error",
                    "Failed to decrypt file: " + (ex.getMessage() != null ? ex.getMessage() : "Unknown error"));
            unbindDecryptProgress();
        });

        submit(decryptTask);
    }

    private void unbindDecryptProgress() {
        decryptProgressBar.progressProperty().unbind();
        decryptProgressLabel.textProperty().unbind();
        decryptProgressBar.setVisible(false);
        decryptProgressLabel.setVisible(false);
        decryptFileButton.setDisable(false);
        backButton.setDisable(false);
    }

    /**
     * Loads the current history page on the managed database executor. The
     * {@link Task}'s success/failure handlers run on the FX thread, so all
     * {@code TableView}/{@code Label} mutations remain FX-confined.
     */
    private void loadEncryptionHistory() {
        if (currentUser == null || database == null) {
            return;
        }

        final int userId = currentUser.getId();
        final int requestedPage = currentPage;
        final int requestId = ++latestHistoryRequest;

        Task<HistoryPage> historyTask = new Task<>() {
            @Override
            protected HistoryPage call() {
                int totalCount = database.countEncryptedFilesByUserId(userId);
                List<EncryptedFile> files = database.getEncryptedFilesByUserId(
                        userId, PAGE_SIZE, requestedPage * PAGE_SIZE);
                return new HistoryPage(files, totalCount);
            }
        };

        historyTask.setOnSucceeded(e -> applyHistoryPage(requestId, requestedPage, historyTask.getValue()));
        historyTask.setOnFailed(e -> {
            if (requestId != latestHistoryRequest) {
                return;
            }
            Throwable ex = historyTask.getException();
            logger.error("Failed to load encryption history", ex);
            if (historyStatusLabel != null) {
                historyStatusLabel.setText("❌ Failed to load history: "
                        + (ex.getMessage() != null ? ex.getMessage() : "Unknown error"));
            }
            showAlert(Alert.AlertType.ERROR, "History Error",
                    "Failed to load encryption history: "
                            + (ex.getMessage() != null ? ex.getMessage() : "Unknown error"));
        });

        submit(historyTask);
    }

    private void applyHistoryPage(int requestId, int requestedPage, HistoryPage page) {
        if (requestId != latestHistoryRequest) {
            return;
        }

        int pages = Math.max(1, (int) Math.ceil(page.totalCount() / (double) PAGE_SIZE));
        if (requestedPage >= pages && pages - 1 != requestedPage) {
            currentPage = pages - 1;
            loadEncryptionHistory();
            return;
        }

        currentPage = requestedPage;
        totalPages = pages;
        if (historyTable != null) {
            historyTable.getItems().setAll(page.files());
        }
        if (historyStatusLabel != null) {
            historyStatusLabel.setText(page.totalCount() == 0
                    ? "No encrypted files yet"
                    : "Showing " + page.files().size() + " of " + page.totalCount() + " record(s)");
        }
        updatePaginationControls();
    }

    private void updatePaginationControls() {
        int safeTotalPages = Math.max(1, totalPages);
        currentPage = Math.max(0, Math.min(currentPage, safeTotalPages - 1));
        if (pageLabel != null) {
            pageLabel.setText("Page " + (currentPage + 1) + " of " + safeTotalPages);
        }
        if (previousPageButton != null) {
            previousPageButton.setDisable(currentPage <= 0);
        }
        if (nextPageButton != null) {
            nextPageButton.setDisable(currentPage >= safeTotalPages - 1);
        }
    }

    @FXML
    void handleRefreshHistory() {
        loadEncryptionHistory();
    }

    @FXML
    void handlePreviousPage() {
        if (currentPage > 0) {
            currentPage--;
            loadEncryptionHistory();
        }
    }

    @FXML
    void handleNextPage() {
        if (currentPage + 1 < totalPages) {
            currentPage++;
            loadEncryptionHistory();
        }
    }

    @FXML
    private void handleDeleteSelected() {
        EncryptedFile selected = historyTable.getSelectionModel().getSelectedItem();
        if (selected == null) {
            showAlert(Alert.AlertType.WARNING, "No Selection", "Please select a file to delete");
            return;
        }
        if (currentUser == null) {
            showAlert(Alert.AlertType.ERROR, "Not Initialized",
                    "Session is not available. Please log in again.");
            return;
        }

        Alert confirmAlert = new Alert(Alert.AlertType.CONFIRMATION);
        confirmAlert.setTitle("Remove from History");
        confirmAlert.setHeaderText(null);
        confirmAlert.setContentText("Remove this entry from history? The encrypted file on disk will not be deleted.");

        Optional<ButtonType> result = confirmAlert.showAndWait();
        if (result.isEmpty() || result.get() != ButtonType.OK) {
            return;
        }

        final int fileId = selected.getId();
        final int userId = currentUser.getId();
        Task<Boolean> deleteTask = new Task<>() {
            @Override
            protected Boolean call() {
                return database.deleteEncryptedFile(fileId, userId);
            }
        };

        deleteTask.setOnSucceeded(e -> {
            if (Boolean.TRUE.equals(deleteTask.getValue())) {
                showAlert(Alert.AlertType.INFORMATION, "Removed", "Entry removed from history");
                loadEncryptionHistory();
            } else {
                showAlert(Alert.AlertType.WARNING, "Not Removed",
                        "The entry no longer exists or does not belong to this user.");
            }
        });
        deleteTask.setOnFailed(e -> {
            Throwable ex = deleteTask.getException();
            logger.error("Failed to delete history entry", ex);
            showAlert(Alert.AlertType.ERROR, "Delete Error",
                    "Failed to remove entry: "
                            + (ex.getMessage() != null ? ex.getMessage() : "Unknown error"));
        });

        submit(deleteTask);
    }

    @FXML
    private void handleBack() {
        try {
            Stage stage = (Stage) backButton.getScene().getWindow();
            if (currentUser != null && masterKey != null) {
                User sessionUser = currentUser;
                // Transfer a copy of the master key to the main view, then destroy
                // this controller's copy so the file session does not retain it.
                SecretKey nextMasterKey = copySecretKey(masterKey);
                navigator.switchScene(stage, ViewNavigator.MAIN_VIEW, "Crypto App",
                        (MainController controller) -> controller.initSession(sessionUser, nextMasterKey));
            } else {
                navigator.switchScene(stage, ViewNavigator.MAIN_VIEW, "Crypto App", null);
            }
        } catch (IOException e) {
            logger.error("Error navigating back", e);
            showAlert(Alert.AlertType.ERROR, "Error", "Failed to navigate back: " + e.getMessage());
        } finally {
            clearSession();
        }
    }

    private void submit(Task<?> task) {
        try {
            executorService.submit(task);
        } catch (RejectedExecutionException e) {
            logger.warn("Database executor rejected task; application may be shutting down", e);
        }
    }

    private static SecretKey copySecretKey(SecretKey key) {
        if (key == null) {
            return null;
        }
        byte[] encoded = key.getEncoded();
        return encoded == null ? null : new SecretKeySpec(encoded, key.getAlgorithm());
    }

    private void showAlert(Alert.AlertType type, String title, String message) {
        Alert alert = new Alert(type);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }

    private record HistoryPage(List<EncryptedFile> files, int totalCount) {
    }
}
