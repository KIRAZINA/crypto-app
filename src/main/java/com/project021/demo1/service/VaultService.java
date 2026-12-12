package com.project021.demo1.service;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import org.mindrot.jbcrypt.BCrypt;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.project021.demo1.database.Database;
import com.project021.demo1.model.User;
import com.project021.demo1.utils.KeyWrapContext;
import com.project021.demo1.utils.SecurityDefaults;

/**
 * Portable encrypted vault backup/restore ({@code CRYP-VAULT-V1}).
 *
 * <p>Container format (single line, colon-separated, Base64 fields):</p>
 * <pre>
 * CRYP-VAULT-V1:&lt;iterations&gt;:&lt;vaultSaltBase64&gt;:&lt;ivBase64&gt;:&lt;usernameBase64&gt;:&lt;ciphertextWithTagBase64&gt;
 * </pre>
 *
 * <p>The payload encrypted under a vault-password-derived master key contains
 * the five raw user keys (Base64), the original username, and an export
 * timestamp. AES-GCM AAD binds {@code "CRYP-VAULT-V1:" + username}; the
 * username segment is stored in clear (usernames are not secret) because the
 * importer must reconstruct the AAD — and default the target username —
 * before decryption. The embedded payload username is cross-checked after
 * decryption. Caller-owned {@code char[]} passwords are never wiped by this
 * service (consistent with {@link UserService}); every internally created
 * buffer and key is wiped in {@code finally} blocks.</p>
 */
public class VaultService {

    private static final Logger logger = LoggerFactory.getLogger(VaultService.class);

    public static final String VAULT_PREFIX = "CRYP-VAULT-V1";
    private static final int VAULT_SALT_LENGTH = 16;
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int MAX_ITERATIONS = 5_000_000;

    private final Database database;
    private final CryptoService cryptoService;
    private final SecureRandom secureRandom = new SecureRandom();

    public VaultService(Database database, CryptoService cryptoService) {
        this.database = Objects.requireNonNull(database, "Database cannot be null");
        this.cryptoService = Objects.requireNonNull(cryptoService, "CryptoService cannot be null");
    }

    public void exportVault(int userId, char[] accountPassword, char[] vaultPassword,
                            File destinationFile) throws Exception {
        if (destinationFile == null) {
            throw new IllegalArgumentException("Destination file cannot be null");
        }
        if (accountPassword == null || accountPassword.length == 0) {
            throw new IllegalArgumentException("Account password cannot be empty");
        }
        if (vaultPassword == null || vaultPassword.length == 0) {
            throw new IllegalArgumentException("Vault password cannot be empty");
        }
        UserService.validatePasswordStrength(vaultPassword);

        User user = database.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + userId));

        if (!BCrypt.checkpw(new String(accountPassword), user.getPasswordHash())) {
            throw new SecurityException("Account password is incorrect");
        }

        int accountIterations = user.getIterations() > 0
                ? user.getIterations() : CryptoService.ITERATIONS;
        SecretKey accountMasterKey = cryptoService.deriveMasterKey(
                accountPassword, user.getSalt(), accountIterations);
        RawKeys rawKeys = null;
        SecretKey vaultMasterKey = null;
        try {
            rawKeys = unwrapAllKeys(user, accountMasterKey);

            byte[] vaultSalt = new byte[VAULT_SALT_LENGTH];
            secureRandom.nextBytes(vaultSalt);
            String vaultSaltBase64 = Base64.getEncoder().encodeToString(vaultSalt);
            vaultMasterKey = cryptoService.deriveMasterKey(
                    vaultPassword, vaultSaltBase64, SecurityDefaults.PBKDF2_ITERATIONS);

            byte[] payload = serializePayload(user.getUsername(), rawKeys);
            try {
                byte[] iv = new byte[GCM_IV_LENGTH];
                secureRandom.nextBytes(iv);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, vaultMasterKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
                cipher.updateAAD(aadFor(user.getUsername()));
                byte[] cipherText = cipher.doFinal(payload);

                Base64.Encoder encoder = Base64.getEncoder();
                String container = VAULT_PREFIX + ":"
                        + SecurityDefaults.PBKDF2_ITERATIONS + ":"
                        + vaultSaltBase64 + ":"
                        + encoder.encodeToString(iv) + ":"
                        + encoder.encodeToString(user.getUsername().getBytes(StandardCharsets.UTF_8)) + ":"
                        + encoder.encodeToString(cipherText);
                writeAtomically(container, destinationFile);
            } finally {
                Arrays.fill(payload, (byte) 0);
            }
        } finally {
            if (rawKeys != null) {
                rawKeys.wipe();
            }
            if (vaultMasterKey != null) {
                CryptoService.clearKeyMaterial(vaultMasterKey);
            }
            CryptoService.clearKeyMaterial(accountMasterKey);
        }
    }

    public User importVault(File vaultFile, char[] vaultPassword, String targetUsername,
                            char[] newAccountPassword) throws Exception {
        if (vaultFile == null) {
            throw new IllegalArgumentException("Vault file cannot be null");
        }
        if (vaultPassword == null || vaultPassword.length == 0) {
            throw new IllegalArgumentException("Vault password cannot be empty");
        }
        if (newAccountPassword == null || newAccountPassword.length == 0) {
            throw new IllegalArgumentException("New account password cannot be empty");
        }
        UserService.validatePasswordStrength(newAccountPassword);

        ParsedVault parsed = parseVault(Files.readString(vaultFile.toPath(), StandardCharsets.UTF_8));

        String effectiveUsername = targetUsername == null || targetUsername.isBlank()
                ? parsed.username()
                : targetUsername.trim();
        if (effectiveUsername.isEmpty()) {
            throw new IllegalArgumentException("Target username cannot be empty");
        }
        if (database.findByUsername(effectiveUsername).isPresent()) {
            throw new IllegalArgumentException("Username already exists: " + effectiveUsername);
        }

        SecretKey vaultMasterKey = cryptoService.deriveMasterKey(
                vaultPassword, parsed.saltBase64(), parsed.iterations());
        RawKeys rawKeys = null;
        SecretKey accountMasterKey = null;
        try {
            byte[] payload;
            try {
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, vaultMasterKey,
                        new GCMParameterSpec(GCM_TAG_BITS, parsed.iv()));
                cipher.updateAAD(aadFor(parsed.username()));
                payload = cipher.doFinal(parsed.cipherText());
            } catch (AEADBadTagException e) {
                throw new SecurityException(
                        "Vault authentication failed (wrong vault password or tampered vault file)", e);
            }

            try {
                rawKeys = parsePayload(payload, parsed.username());
            } finally {
                Arrays.fill(payload, (byte) 0);
            }

            String accountSalt = cryptoService.generateSalt();
            accountMasterKey = cryptoService.deriveMasterKey(
                    newAccountPassword, accountSalt, SecurityDefaults.PBKDF2_ITERATIONS);

            User restored = new User(0, effectiveUsername,
                    BCrypt.hashpw(new String(newAccountPassword), BCrypt.gensalt()), accountSalt);
            restored.setEncryptedAESKey(cryptoService.encryptWithMasterKey(
                    rawKeys.aesKey, accountMasterKey, KeyWrapContext.aesKey(effectiveUsername)));
            restored.setEncryptedRSAPublicKey(cryptoService.encryptWithMasterKey(
                    rawKeys.rsaPublicKey, accountMasterKey,
                    KeyWrapContext.rsaPublicKey(effectiveUsername)));
            restored.setEncryptedRSAPrivateKey(cryptoService.encryptWithMasterKey(
                    rawKeys.rsaPrivateKey, accountMasterKey,
                    KeyWrapContext.rsaPrivateKey(effectiveUsername)));
            restored.setEncryptedBlowfishKey(cryptoService.encryptWithMasterKey(
                    rawKeys.blowfishKey, accountMasterKey,
                    KeyWrapContext.blowfishKey(effectiveUsername)));
            restored.setEncryptedFileKey(cryptoService.encryptWithMasterKey(
                    rawKeys.fileKey, accountMasterKey,
                    KeyWrapContext.fileKey(effectiveUsername)));
            restored.setIterations(SecurityDefaults.PBKDF2_ITERATIONS);

            return database.save(restored);
        } finally {
            if (rawKeys != null) {
                rawKeys.wipe();
            }
            if (accountMasterKey != null) {
                CryptoService.clearKeyMaterial(accountMasterKey);
            }
            CryptoService.clearKeyMaterial(vaultMasterKey);
        }
    }

    private RawKeys unwrapAllKeys(User user, SecretKey accountMasterKey) throws Exception {
        String username = user.getUsername();
        return new RawKeys(
                unwrapKey(user.getEncryptedAESKey(), accountMasterKey, KeyWrapContext.aesKey(username)),
                unwrapKey(user.getEncryptedRSAPublicKey(), accountMasterKey,
                        KeyWrapContext.rsaPublicKey(username)),
                unwrapKey(user.getEncryptedRSAPrivateKey(), accountMasterKey,
                        KeyWrapContext.rsaPrivateKey(username)),
                unwrapKey(user.getEncryptedBlowfishKey(), accountMasterKey,
                        KeyWrapContext.blowfishKey(username)),
                unwrapKey(user.getEncryptedFileKey(), accountMasterKey,
                        KeyWrapContext.fileKey(username)));
    }

    private byte[] unwrapKey(String encryptedKey, SecretKey masterKey, byte[] aad) throws Exception {
        if (encryptedKey == null || encryptedKey.isEmpty()) {
            throw new IllegalStateException("Wrapped key is missing from the user record");
        }
        try {
            return cryptoService.decryptWithMasterKey(encryptedKey, masterKey, aad);
        } catch (AEADBadTagException e) {
            logger.info("Wrapped key has no AAD binding; using legacy unwrap path");
            return cryptoService.decryptWithMasterKey(encryptedKey, masterKey);
        }
    }

    private static byte[] aadFor(String username) {
        return (VAULT_PREFIX + ":" + username).getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] serializePayload(String username, RawKeys rawKeys) {
        Base64.Encoder encoder = Base64.getEncoder();
        String payload = String.join("\n",
                "username=" + encoder.encodeToString(username.getBytes(StandardCharsets.UTF_8)),
                "exportedAt=" + System.currentTimeMillis(),
                "aesKey=" + encoder.encodeToString(rawKeys.aesKey),
                "rsaPublicKey=" + encoder.encodeToString(rawKeys.rsaPublicKey),
                "rsaPrivateKey=" + encoder.encodeToString(rawKeys.rsaPrivateKey),
                "blowfishKey=" + encoder.encodeToString(rawKeys.blowfishKey),
                "fileKey=" + encoder.encodeToString(rawKeys.fileKey));
        return payload.getBytes(StandardCharsets.UTF_8);
    }

    private static RawKeys parsePayload(byte[] payloadBytes, String expectedUsername) {
        String payload = new String(payloadBytes, StandardCharsets.UTF_8);
        Map<String, String> fields = new HashMap<>();
        for (String line : payload.split("\n")) {
            int separator = line.indexOf('=');
            if (separator > 0) {
                fields.put(line.substring(0, separator).trim(), line.substring(separator + 1).trim());
            }
        }
        String embeddedUsername;
        try {
            embeddedUsername = new String(Base64.getDecoder().decode(requiredField(fields, "username")),
                    StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw new SecurityException("Corrupt vault payload", e);
        }
        if (!expectedUsername.equals(embeddedUsername)) {
            throw new SecurityException("Vault payload username does not match the vault header");
        }
        try {
            return new RawKeys(
                    decodeField(fields, "aesKey"),
                    decodeField(fields, "rsaPublicKey"),
                    decodeField(fields, "rsaPrivateKey"),
                    decodeField(fields, "blowfishKey"),
                    decodeField(fields, "fileKey"));
        } catch (IllegalArgumentException e) {
            throw new SecurityException("Corrupt vault payload", e);
        }
    }

    private static String requiredField(Map<String, String> fields, String name) {
        String value = fields.get(name);
        if (value == null || value.isEmpty()) {
            throw new SecurityException("Corrupt vault payload: missing field " + name);
        }
        return value;
    }

    private static byte[] decodeField(Map<String, String> fields, String name) {
        return Base64.getDecoder().decode(requiredField(fields, name));
    }

    private static ParsedVault parseVault(String containerText) {
        if (containerText == null || containerText.isBlank()) {
            throw new IllegalArgumentException("Malformed vault file: empty content");
        }
        String[] parts = containerText.trim().split(":", -1);
        if (parts.length != 6 || !VAULT_PREFIX.equals(parts[0])) {
            throw new IllegalArgumentException(
                    "Malformed vault file: expected CRYP-VAULT-V1:<iterations>:<salt>:<iv>:<username>:<ciphertext>");
        }
        int iterations;
        try {
            iterations = Integer.parseInt(parts[1]);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Malformed vault file: invalid iteration count", e);
        }
        if (iterations < 1 || iterations > MAX_ITERATIONS) {
            throw new IllegalArgumentException("Malformed vault file: iteration count out of range");
        }
        byte[] salt = decodeContainerField(parts[2], "salt");
        if (salt.length < 8) {
            throw new IllegalArgumentException("Malformed vault file: salt too short");
        }
        byte[] iv = decodeContainerField(parts[3], "IV");
        if (iv.length != GCM_IV_LENGTH) {
            throw new IllegalArgumentException("Malformed vault file: IV must be 12 bytes");
        }
        String username = new String(decodeContainerField(parts[4], "username"), StandardCharsets.UTF_8);
        if (username.isBlank()) {
            throw new IllegalArgumentException("Malformed vault file: empty username");
        }
        byte[] cipherText = decodeContainerField(parts[5], "ciphertext");
        if (cipherText.length == 0) {
            throw new IllegalArgumentException("Malformed vault file: empty ciphertext");
        }
        return new ParsedVault(iterations, parts[2], iv, username, cipherText);
    }

    private static byte[] decodeContainerField(String field, String name) {
        try {
            return Base64.getDecoder().decode(field);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Malformed vault file: Base64 decoding failed for " + name, e);
        }
    }

    private static void writeAtomically(String content, File destinationFile) throws IOException {
        Path destination = destinationFile.toPath().toAbsolutePath();
        Path parent = destination.getParent();
        Path temporary = Files.createTempFile(parent, destination.getFileName() + "-", ".tmp");
        try {
            Files.writeString(temporary, content, StandardCharsets.UTF_8);
            try {
                Files.move(temporary, destination,
                        StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException atomicMoveUnsupported) {
                Files.move(temporary, destination, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(temporary);
            throw e;
        }
    }

    private record ParsedVault(int iterations, String saltBase64, byte[] iv, String username,
                               byte[] cipherText) {
    }

    private static final class RawKeys {
        private final byte[] aesKey;
        private final byte[] rsaPublicKey;
        private final byte[] rsaPrivateKey;
        private final byte[] blowfishKey;
        private final byte[] fileKey;

        private RawKeys(byte[] aesKey, byte[] rsaPublicKey, byte[] rsaPrivateKey,
                        byte[] blowfishKey, byte[] fileKey) {
            this.aesKey = aesKey;
            this.rsaPublicKey = rsaPublicKey;
            this.rsaPrivateKey = rsaPrivateKey;
            this.blowfishKey = blowfishKey;
            this.fileKey = fileKey;
        }

        private void wipe() {
            for (byte[] key : new byte[][]{aesKey, rsaPublicKey, rsaPrivateKey, blowfishKey, fileKey}) {
                if (key != null) {
                    Arrays.fill(key, (byte) 0);
                }
            }
        }
    }
}
