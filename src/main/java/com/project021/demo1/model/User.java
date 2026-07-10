package com.project021.demo1.model;

import java.util.Objects;

public class User {
    private final int id;
    private final String username;
    private final String passwordHash;
    private final String salt;
    
    private String encryptedAESKey;
    private String encryptedRSAPublicKey;
    private String encryptedRSAPrivateKey;
    private String encryptedBlowfishKey;
    private String encryptedFileKey;

    private int failedAttempts;
    private String lockedUntil;
    private int iterations;

    public User(int id, String username, String passwordHash, String salt) {
        validateUsername(username);
        validatePasswordHash(passwordHash);
        this.id = id;
        this.username = username;
        this.passwordHash = passwordHash;
        this.salt = salt;
    }

    private void validateUsername(String username) {
        if (username == null || username.trim().isEmpty()) {
            throw new IllegalArgumentException("Username cannot be null or empty");
        }
    }

    private void validatePasswordHash(String passwordHash) {
        if (passwordHash == null || passwordHash.trim().isEmpty()) {
            throw new IllegalArgumentException("Password hash cannot be null or empty");
        }
    }

    public int getId() {
        return id;
    }

    public String getUsername() {
        return username;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public String getSalt() {
        return salt;
    }

    public String getEncryptedAESKey() {
        return encryptedAESKey;
    }

    public String getEncryptedRSAPublicKey() {
        return encryptedRSAPublicKey;
    }

    public String getEncryptedRSAPrivateKey() {
        return encryptedRSAPrivateKey;
    }

    public String getEncryptedBlowfishKey() {
        return encryptedBlowfishKey;
    }

    public void setEncryptedAESKey(String encryptedAESKey) {
        this.encryptedAESKey = encryptedAESKey;
    }

    public void setEncryptedRSAPublicKey(String encryptedRSAPublicKey) {
        this.encryptedRSAPublicKey = encryptedRSAPublicKey;
    }

    public void setEncryptedRSAPrivateKey(String encryptedRSAPrivateKey) {
        this.encryptedRSAPrivateKey = encryptedRSAPrivateKey;
    }

    public void setEncryptedBlowfishKey(String encryptedBlowfishKey) {
        this.encryptedBlowfishKey = encryptedBlowfishKey;
    }

    public String getEncryptedFileKey() {
        return encryptedFileKey;
    }

    public void setEncryptedFileKey(String encryptedFileKey) {
        this.encryptedFileKey = encryptedFileKey;
    }

    public int getFailedAttempts() {
        return failedAttempts;
    }

    public void setFailedAttempts(int failedAttempts) {
        this.failedAttempts = failedAttempts;
    }

    public String getLockedUntil() {
        return lockedUntil;
    }

    public void setLockedUntil(String lockedUntil) {
        this.lockedUntil = lockedUntil;
    }

    public int getIterations() {
        return iterations;
    }

    public void setIterations(int iterations) {
        this.iterations = iterations;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        User user = (User) o;
        return id == user.id && Objects.equals(username, user.username);
    }

    @Override
    public int hashCode() {
        return Objects.hash(id, username);
    }

    @Override
    public String toString() {
        return "User{id=" + id + ", username='" + username + "'}";
    }
}
