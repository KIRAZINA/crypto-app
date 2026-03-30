package com.project021.demo1.model;

import java.time.LocalDateTime;
import java.util.Objects;

/**
 * Represents an encrypted file stored in the system.
 */
public class EncryptedFile {
    private final int id;
    private final int userId;
    private final String originalFileName;
    private final String encryptedFilePath;
    private final String algorithm;
    private final long fileSize;
    private final LocalDateTime createdAt;

    public EncryptedFile(int id, int userId, String originalFileName, String encryptedFilePath,
                         String algorithm, long fileSize, LocalDateTime createdAt) {
        this.id = id;
        this.userId = userId;
        this.originalFileName = originalFileName;
        this.encryptedFilePath = encryptedFilePath;
        this.algorithm = algorithm;
        this.fileSize = fileSize;
        this.createdAt = createdAt;
    }

    public EncryptedFile(int userId, String originalFileName, String encryptedFilePath,
                         String algorithm, long fileSize) {
        this(0, userId, originalFileName, encryptedFilePath, algorithm, fileSize, LocalDateTime.now());
    }

    public int getId() {
        return id;
    }

    public int getUserId() {
        return userId;
    }

    public String getOriginalFileName() {
        return originalFileName;
    }

    public String getEncryptedFilePath() {
        return encryptedFilePath;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public long getFileSize() {
        return fileSize;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        EncryptedFile that = (EncryptedFile) o;
        return id == that.id && Objects.equals(originalFileName, that.originalFileName);
    }

    @Override
    public int hashCode() {
        return Objects.hash(id, originalFileName);
    }

    @Override
    public String toString() {
        return "EncryptedFile{" +
                "id=" + id +
                ", originalFileName='" + originalFileName + '\'' +
                ", algorithm='" + algorithm + '\'' +
                ", fileSize=" + fileSize +
                ", createdAt=" + createdAt +
                '}';
    }
}
