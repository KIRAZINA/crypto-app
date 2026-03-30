package com.project021.demo1.service;

import java.security.KeyPair;
import java.util.Optional;

import javax.crypto.SecretKey;

import org.mindrot.jbcrypt.BCrypt;

import com.project021.demo1.database.Database;
import com.project021.demo1.model.User;

public class UserService {
    private final Database database;
    private final CryptoService cryptoService;

    public UserService(Database database, CryptoService cryptoService) {
        this.database = database;
        this.cryptoService = cryptoService;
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

        User newUser = new User(0, username, passwordHash, salt);
        newUser = database.save(newUser);

        // Generate keys
        SecretKey masterKey = cryptoService.deriveMasterKey(password, salt);

        SecretKey aesKey = cryptoService.generateAESKey();
        KeyPair rsaKeyPair = cryptoService.generateRSAKeyPair();
        SecretKey blowfishKey = cryptoService.generateBlowfishKey();

        // Encrypt keys
        String encryptedAES = cryptoService.encryptWithMasterKey(aesKey.getEncoded(), masterKey);
        String encryptedRSAPublic = cryptoService.encryptWithMasterKey(rsaKeyPair.getPublic().getEncoded(), masterKey);
        String encryptedRSAPrivate = cryptoService.encryptWithMasterKey(rsaKeyPair.getPrivate().getEncoded(), masterKey);
        String encryptedBlowfish = cryptoService.encryptWithMasterKey(blowfishKey.getEncoded(), masterKey);

        newUser.setEncryptedAESKey(encryptedAES);
        newUser.setEncryptedRSAPublicKey(encryptedRSAPublic);
        newUser.setEncryptedRSAPrivateKey(encryptedRSAPrivate);
        newUser.setEncryptedBlowfishKey(encryptedBlowfish);

        database.updateKeys(newUser);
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
        Optional<User> userOpt = database.findByUsername(username);
        if (userOpt.isEmpty()) {
            return null;
        }

        User user = userOpt.get();
        if (BCrypt.checkpw(password, user.getPasswordHash())) {
            return user;
        }
        return null;
    }
}
