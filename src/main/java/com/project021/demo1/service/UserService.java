package com.project021.demo1.service;

import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Optional;

import javax.crypto.SecretKey;

import org.mindrot.jbcrypt.BCrypt;

import com.project021.demo1.database.Database;
import com.project021.demo1.model.User;
import com.project021.demo1.utils.KeyWrapContext;

public class UserService {
    private final Database database;
    private final CryptoService cryptoService;
    private final FileEncryptionService fileEncryptionService;

    // Rate limiting: failed login attempts tracked in DB for persistence across restarts
    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final int LOCKOUT_DURATION_SECONDS = 60;

    public UserService(Database database, CryptoService cryptoService) {
        this.database = database;
        this.cryptoService = cryptoService;
        this.fileEncryptionService = new FileEncryptionService();
    }

    // Package-private for testing — allows injecting a mock/stub FileEncryptionService
    UserService(Database database, CryptoService cryptoService, FileEncryptionService fileEncryptionService) {
        this.database = database;
        this.cryptoService = cryptoService;
        this.fileEncryptionService = fileEncryptionService;
    }

    public void register(String username, String password) throws Exception {
        char[] passwordChars = password == null ? null : password.toCharArray();
        try {
            register(username, passwordChars);
        } finally {
            wipe(passwordChars);
        }
    }

    public void register(String username, char[] password) throws Exception {
        if (username == null || username.trim().isEmpty()) {
            throw new IllegalArgumentException("Username cannot be empty");
        }
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Password cannot be empty");
        }
        validatePasswordStrength(password);
        
        if (database.findByUsername(username).isPresent()) {
            throw new IllegalArgumentException("Username already exists");
        }

        String salt = cryptoService.generateSalt();
        // jBCrypt only exposes String-based APIs, so this temporary String is
        // unavoidable; all app-owned password buffers are char[] and wiped.
        String passwordHash = BCrypt.hashpw(new String(password), BCrypt.gensalt());

        // Generate keys before any database mutation — if this step fails,
        // no row is created and no cleanup is needed.
        SecretKey masterKey = cryptoService.deriveMasterKey(password, salt);

        SecretKey aesKey = cryptoService.generateAESKey();
        KeyPair rsaKeyPair = cryptoService.generateRSAKeyPair();
        SecretKey blowfishKey = cryptoService.generateBlowfishKey();

        // Wrap every key with AAD binding it to this user and its purpose.
        String encryptedAES = cryptoService.encryptWithMasterKey(
                aesKey.getEncoded(), masterKey, KeyWrapContext.aesKey(username));
        String encryptedRSAPublic = cryptoService.encryptWithMasterKey(
                rsaKeyPair.getPublic().getEncoded(), masterKey, KeyWrapContext.rsaPublicKey(username));
        String encryptedRSAPrivate = cryptoService.encryptWithMasterKey(
                rsaKeyPair.getPrivate().getEncoded(), masterKey, KeyWrapContext.rsaPrivateKey(username));
        String encryptedBlowfish = cryptoService.encryptWithMasterKey(
                blowfishKey.getEncoded(), masterKey, KeyWrapContext.blowfishKey(username));

        // Generate a dedicated file-encryption key and wrap it with its own AAD.
        SecretKey fileKey = fileEncryptionService.generateFileEncryptionKey();
        String encryptedFileKey = cryptoService.encryptWithMasterKey(
                fileKey.getEncoded(), masterKey, KeyWrapContext.fileKey(username));

        User newUser = new User(0, username, passwordHash, salt);
        newUser.setEncryptedAESKey(encryptedAES);
        newUser.setEncryptedRSAPublicKey(encryptedRSAPublic);
        newUser.setEncryptedRSAPrivateKey(encryptedRSAPrivate);
        newUser.setEncryptedBlowfishKey(encryptedBlowfish);
        newUser.setEncryptedFileKey(encryptedFileKey);
        newUser.setIterations(CryptoService.ITERATIONS);

        // Single INSERT — atomic. No orphaned-row window.
        database.save(newUser);
    }

    /**
     * Validates password strength requirements.
     * Requirements: minimum 8 characters, at least one letter and one digit.
     */
    private void validatePasswordStrength(char[] password) {
        if (password.length < 8) {
            throw new IllegalArgumentException("Password must be at least 8 characters long");
        }
        boolean hasLetter = false;
        boolean hasDigit = false;
        for (char c : password) {
            if (Character.isLetter(c)) hasLetter = true;
            if (Character.isDigit(c)) hasDigit = true;
        }
        if (!hasLetter || !hasDigit) {
            throw new IllegalArgumentException("Password must contain at least one letter and one digit");
        }
    }

    public User login(String username, String password) {
        char[] passwordChars = password == null ? null : password.toCharArray();
        try {
            return login(username, passwordChars);
        } finally {
            wipe(passwordChars);
        }
    }

    public User login(String username, char[] password) {
        Optional<User> userOpt = database.findByUsername(username);
        if (userOpt.isEmpty()) {
            return null;
        }

        User user = userOpt.get();

        // Check if account is locked (DB-backed, survives restart)
        if (user.getFailedAttempts() >= MAX_FAILED_ATTEMPTS) {
            String lockedUntilStr = user.getLockedUntil();
            if (lockedUntilStr != null) {
                Instant lockedUntil = Instant.parse(lockedUntilStr);
                if (Instant.now().isBefore(lockedUntil)) {
                    long remainingSeconds = Duration.between(Instant.now(), lockedUntil).getSeconds();
                    throw new IllegalStateException(
                        "Account temporarily locked. Try again in " + remainingSeconds + " seconds."
                    );
                }
            }
            // Lockout expired, reset counter
            database.updateFailedAttempts(user.getId(), 0, null);
        }

        // jBCrypt only exposes String-based APIs; use a temporary String and
        // keep the caller-owned char[] under the caller's control.
        String candidate = password == null ? "" : new String(password);
        if (BCrypt.checkpw(candidate, user.getPasswordHash())) {
            // Successful login - reset failed attempts
            if (user.getFailedAttempts() > 0) {
                database.updateFailedAttempts(user.getId(), 0, null);
            }
            return user;
        }

        // Failed login - increment and check lockout
        int newCount = user.getFailedAttempts() + 1;
        String lockedUntil = null;
        if (newCount >= MAX_FAILED_ATTEMPTS) {
            lockedUntil = Instant.now().plusSeconds(LOCKOUT_DURATION_SECONDS).toString();
        }
        database.updateFailedAttempts(user.getId(), newCount, lockedUntil);

        return null;
    }

    private static void wipe(char[] password) {
        if (password != null) {
            Arrays.fill(password, '\0');
        }
    }
}
