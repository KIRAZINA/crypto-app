package com.project021.demo1.service;

import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;

import org.mindrot.jbcrypt.BCrypt;

import com.project021.demo1.database.Database;
import com.project021.demo1.model.User;
import com.project021.demo1.utils.KeyWrapContext;
import com.project021.demo1.utils.SecurityDefaults;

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

    /**
     * Convenience overload that converts password strings to wipeable buffers.
     */
    public PasswordChangeResult changePassword(int userId, String currentPassword, String newPassword)
            throws Exception {
        char[] currentChars = currentPassword == null ? null : currentPassword.toCharArray();
        char[] newChars = newPassword == null ? null : newPassword.toCharArray();
        try {
            return changePassword(userId, currentChars, newChars);
        } finally {
            wipe(currentChars);
            wipe(newChars);
        }
    }

    /**
     * Re-wraps every user key under a master key derived from the new password.
     *
     * <p>The password hash, salt, iteration count, and all five wrapped keys are
     * persisted in one transaction. The data keys themselves are not rotated:
     * only their wrapping changes, so existing encrypted files remain readable.
     * Legacy rows whose keys were wrapped without AAD are transparently upgraded
     * to purpose-bound AAD wrapping.</p>
     *
     * @return the refreshed user row and the new master key. The caller owns the
     *         returned key and must clear it when the session ends.
     */
    public PasswordChangeResult changePassword(int userId, char[] currentPassword, char[] newPassword)
            throws Exception {
        validatePasswordChangeInput(userId, currentPassword, newPassword);

        User user = database.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + userId));

        // jBCrypt exposes only String APIs; this temporary cannot be wiped.
        if (!BCrypt.checkpw(new String(currentPassword), user.getPasswordHash())) {
            throw new SecurityException("Current password is incorrect");
        }

        int oldIterations = user.getIterations() > 0 ? user.getIterations() : CryptoService.ITERATIONS;
        String username = user.getUsername();

        SecretKey oldMasterKey = null;
        SecretKey newMasterKey = null;
        byte[] aesKeyBytes = null;
        byte[] rsaPublicBytes = null;
        byte[] rsaPrivateBytes = null;
        byte[] blowfishKeyBytes = null;
        byte[] fileKeyBytes = null;
        boolean changed = false;

        try {
            oldMasterKey = cryptoService.deriveMasterKey(currentPassword, user.getSalt(), oldIterations);

            aesKeyBytes = unwrapRequired(user.getEncryptedAESKey(), oldMasterKey,
                    KeyWrapContext.aesKey(username), "AES key");
            rsaPublicBytes = unwrapRequired(user.getEncryptedRSAPublicKey(), oldMasterKey,
                    KeyWrapContext.rsaPublicKey(username), "RSA public key");
            rsaPrivateBytes = unwrapRequired(user.getEncryptedRSAPrivateKey(), oldMasterKey,
                    KeyWrapContext.rsaPrivateKey(username), "RSA private key");
            blowfishKeyBytes = unwrapRequired(user.getEncryptedBlowfishKey(), oldMasterKey,
                    KeyWrapContext.blowfishKey(username), "Blowfish key");
            fileKeyBytes = unwrapRequired(user.getEncryptedFileKey(), oldMasterKey,
                    KeyWrapContext.fileKey(username), "file key");

            String newSalt = cryptoService.generateSalt();
            newMasterKey = cryptoService.deriveMasterKey(newPassword, newSalt,
                    SecurityDefaults.PBKDF2_ITERATIONS);
            String newPasswordHash = BCrypt.hashpw(new String(newPassword), BCrypt.gensalt());

            User updated = new User(user.getId(), username, newPasswordHash, newSalt);
            updated.setEncryptedAESKey(cryptoService.encryptWithMasterKey(
                    aesKeyBytes, newMasterKey, KeyWrapContext.aesKey(username)));
            updated.setEncryptedRSAPublicKey(cryptoService.encryptWithMasterKey(
                    rsaPublicBytes, newMasterKey, KeyWrapContext.rsaPublicKey(username)));
            updated.setEncryptedRSAPrivateKey(cryptoService.encryptWithMasterKey(
                    rsaPrivateBytes, newMasterKey, KeyWrapContext.rsaPrivateKey(username)));
            updated.setEncryptedBlowfishKey(cryptoService.encryptWithMasterKey(
                    blowfishKeyBytes, newMasterKey, KeyWrapContext.blowfishKey(username)));
            updated.setEncryptedFileKey(cryptoService.encryptWithMasterKey(
                    fileKeyBytes, newMasterKey, KeyWrapContext.fileKey(username)));
            updated.setIterations(SecurityDefaults.PBKDF2_ITERATIONS);
            updated.setFailedAttempts(user.getFailedAttempts());
            updated.setLockedUntil(user.getLockedUntil());

            database.executeInTransaction(connection -> {
                database.updateCredentialsAndKeys(connection, updated);
                return null;
            });

            changed = true;
            return new PasswordChangeResult(updated, newMasterKey);
        } finally {
            wipeBytes(aesKeyBytes, rsaPublicBytes, rsaPrivateBytes, blowfishKeyBytes, fileKeyBytes);
            cryptoService.clearKey(oldMasterKey);
            if (!changed) {
                cryptoService.clearKey(newMasterKey);
            }
        }
    }

    private void validatePasswordChangeInput(int userId, char[] currentPassword, char[] newPassword) {
        if (userId <= 0) {
            throw new IllegalArgumentException("User id must be positive");
        }
        if (currentPassword == null || currentPassword.length == 0) {
            throw new IllegalArgumentException("Current password cannot be empty");
        }
        if (newPassword == null || newPassword.length == 0) {
            throw new IllegalArgumentException("New password cannot be empty");
        }
        validatePasswordStrength(newPassword);
        if (Arrays.equals(currentPassword, newPassword)) {
            throw new IllegalArgumentException("New password must differ from the current password");
        }
    }

    /**
     * Unwraps one key, retrying without AAD for rows created before Sprint 3.
     */
    private byte[] unwrapRequired(String wrappedKey, SecretKey masterKey, byte[] aad, String label)
            throws Exception {
        if (wrappedKey == null || wrappedKey.isEmpty()) {
            throw new IllegalStateException(label + " is missing for this account");
        }
        try {
            return cryptoService.decryptWithMasterKey(wrappedKey, masterKey, aad);
        } catch (AEADBadTagException e) {
            // Legacy rows have no AAD binding; re-wrapping during this password
            // change migrates them to AAD-bound ciphertext.
            return cryptoService.decryptWithMasterKey(wrappedKey, masterKey);
        }
    }

    private static void wipeBytes(byte[]... buffers) {
        for (byte[] buffer : buffers) {
            if (buffer != null) {
                Arrays.fill(buffer, (byte) 0);
            }
        }
    }

    private static void wipe(char[] password) {
        if (password != null) {
            Arrays.fill(password, '\0');
        }
    }

    /**
     * Result of a successful password change.
     *
     * @param user         refreshed row with new hash, salt, iterations, and wrapped keys
     * @param newMasterKey master key derived from the new password; owned by the caller
     */
    public record PasswordChangeResult(User user, SecretKey newMasterKey) {
        public PasswordChangeResult {
            Objects.requireNonNull(user, "User cannot be null");
            Objects.requireNonNull(newMasterKey, "New master key cannot be null");
        }
    }
}
