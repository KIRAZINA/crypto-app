package com.project021.demo1.service;

import java.security.KeyPair;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.SecretKey;

import org.mindrot.jbcrypt.BCrypt;

import com.project021.demo1.database.Database;
import com.project021.demo1.model.User;

public class UserService {
    private final Database database;
    private final CryptoService cryptoService;
    private final FileEncryptionService fileEncryptionService;

    // Rate limiting: track failed login attempts per username
    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final int LOCKOUT_DURATION_SECONDS = 60;
    private final Map<String, FailedLoginAttempt> failedAttempts = new ConcurrentHashMap<>();

    private static class FailedLoginAttempt {
        int count;
        Instant lockedUntil;

        FailedLoginAttempt(int count, Instant lockedUntil) {
            this.count = count;
            this.lockedUntil = lockedUntil;
        }
    }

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
        if (username == null || username.trim().isEmpty()) {
            throw new IllegalArgumentException("Username cannot be empty");
        }
        if (password == null || password.trim().isEmpty()) {
            throw new IllegalArgumentException("Password cannot be empty");
        }
        validatePasswordStrength(password);
        
        if (database.findByUsername(username).isPresent()) {
            throw new IllegalArgumentException("Username already exists");
        }

        String salt = cryptoService.generateSalt();
        String passwordHash = BCrypt.hashpw(password, BCrypt.gensalt());

        // Generate keys before any database mutation — if this step fails,
        // no row is created and no cleanup is needed.
        SecretKey masterKey = cryptoService.deriveMasterKey(password, salt);

        SecretKey aesKey = cryptoService.generateAESKey();
        KeyPair rsaKeyPair = cryptoService.generateRSAKeyPair();
        SecretKey blowfishKey = cryptoService.generateBlowfishKey();

        // Encrypt keys
        String encryptedAES = cryptoService.encryptWithMasterKey(aesKey.getEncoded(), masterKey);
        String encryptedRSAPublic = cryptoService.encryptWithMasterKey(rsaKeyPair.getPublic().getEncoded(), masterKey);
        String encryptedRSAPrivate = cryptoService.encryptWithMasterKey(rsaKeyPair.getPrivate().getEncoded(), masterKey);
        String encryptedBlowfish = cryptoService.encryptWithMasterKey(blowfishKey.getEncoded(), masterKey);

        // Generate a dedicated file-encryption key and encrypt it with the master key
        SecretKey fileKey = fileEncryptionService.generateFileEncryptionKey();
        String encryptedFileKey = cryptoService.encryptWithMasterKey(fileKey.getEncoded(), masterKey);

        User newUser = new User(0, username, passwordHash, salt);
        newUser.setEncryptedAESKey(encryptedAES);
        newUser.setEncryptedRSAPublicKey(encryptedRSAPublic);
        newUser.setEncryptedRSAPrivateKey(encryptedRSAPrivate);
        newUser.setEncryptedBlowfishKey(encryptedBlowfish);
        newUser.setEncryptedFileKey(encryptedFileKey);

        // Single INSERT — atomic. No orphaned-row window.
        database.save(newUser);
    }

    /**
     * Validates password strength requirements.
     * Requirements: minimum 8 characters, at least one letter and one digit.
     */
    private void validatePasswordStrength(String password) {
        if (password.length() < 8) {
            throw new IllegalArgumentException("Password must be at least 8 characters long");
        }
        boolean hasLetter = false;
        boolean hasDigit = false;
        for (char c : password.toCharArray()) {
            if (Character.isLetter(c)) hasLetter = true;
            if (Character.isDigit(c)) hasDigit = true;
        }
        if (!hasLetter || !hasDigit) {
            throw new IllegalArgumentException("Password must contain at least one letter and one digit");
        }
    }

    public User login(String username, String password) {
        // Check if account is locked
        FailedLoginAttempt attempt = failedAttempts.get(username);
        if (attempt != null && attempt.count >= MAX_FAILED_ATTEMPTS) {
            if (Instant.now().isBefore(attempt.lockedUntil)) {
                long remainingSeconds = java.time.Duration.between(Instant.now(), attempt.lockedUntil).getSeconds();
                throw new IllegalStateException(
                    "Account temporarily locked. Try again in " + remainingSeconds + " seconds."
                );
            } else {
                // Lockout expired, clear the attempt
                failedAttempts.remove(username);
            }
        }

        Optional<User> userOpt = database.findByUsername(username);
        if (userOpt.isEmpty()) {
            return null;
        }

        User user = userOpt.get();
        if (BCrypt.checkpw(password, user.getPasswordHash())) {
            // Successful login - clear failed attempts
            failedAttempts.remove(username);
            return user;
        }

        // Failed login - record attempt
        int newCount = (attempt != null && Instant.now().isAfter(attempt.lockedUntil))
                ? 1 : (attempt != null ? attempt.count + 1 : 1);
        
        if (newCount >= MAX_FAILED_ATTEMPTS) {
            failedAttempts.put(username, new FailedLoginAttempt(
                    newCount,
                    Instant.now().plusSeconds(LOCKOUT_DURATION_SECONDS)
            ));
        } else {
            failedAttempts.put(username, new FailedLoginAttempt(newCount, Instant.MAX));
        }

        return null;
    }
}
