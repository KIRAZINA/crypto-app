package com.project021.demo1.service;

import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.security.SecureRandom;
import java.util.function.Consumer;

/**
 * Service for encrypting and decrypting files using AES-256-GCM.
 * Supports progress callbacks for large file operations.
 */
public class FileEncryptionService {

    private static final int AES_KEY_SIZE = 256;
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128;
    private static final int BUFFER_SIZE = 64 * 1024; // 64KB chunks

    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * Encrypts a file using AES-256-GCM.
     *
     * @param inputFile  the file to encrypt
     * @param outputFile the destination encrypted file
     * @param key        the AES encryption key
     * @param progressCallback callback for progress updates (0.0 to 1.0)
     * @throws Exception if encryption fails
     */
    public void encryptFile(File inputFile, File outputFile, SecretKey key,
                            Consumer<Double> progressCallback) throws Exception {
        validateFile(inputFile, "Input file");

        byte[] iv = new byte[GCM_IV_LENGTH];
        secureRandom.nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);

        long fileSize = inputFile.length();
        long totalBytesProcessed = 0;

        try (FileInputStream fis = new FileInputStream(inputFile);
             FileOutputStream fos = new FileOutputStream(outputFile);
             CipherOutputStream cos = new CipherOutputStream(fos, cipher)) {

            // Write IV at the beginning of the file
            fos.write(iv);

            byte[] buffer = new byte[BUFFER_SIZE];
            int bytesRead;

            while ((bytesRead = fis.read(buffer)) != -1) {
                cos.write(buffer, 0, bytesRead);
                totalBytesProcessed += bytesRead;

                if (progressCallback != null && fileSize > 0) {
                    double progress = (double) totalBytesProcessed / fileSize;
                    progressCallback.accept(progress);
                }
            }
        }

        if (progressCallback != null) {
            progressCallback.accept(1.0);
        }
    }

    /**
     * Decrypts a file using AES-256-GCM.
     *
     * @param inputFile  the encrypted file
     * @param outputFile the destination decrypted file
     * @param key        the AES decryption key
     * @param progressCallback callback for progress updates (0.0 to 1.0)
     * @throws Exception if decryption fails
     */
    public void decryptFile(File inputFile, File outputFile, SecretKey key,
                            Consumer<Double> progressCallback) throws Exception {
        validateFile(inputFile, "Input file");

        try (FileInputStream fis = new FileInputStream(inputFile);
             FileChannel channel = fis.getChannel()) {

            // Read IV from the beginning of the file
            ByteBuffer ivBuffer = ByteBuffer.allocate(GCM_IV_LENGTH);
            channel.read(ivBuffer);
            byte[] iv = ivBuffer.array();

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, key, spec);

            long fileSize = channel.size() - GCM_IV_LENGTH;
            long totalBytesProcessed = 0;

            try (FileOutputStream fos = new FileOutputStream(outputFile);
                 CipherInputStream cis = new CipherInputStream(fis, cipher)) {

                // Skip IV already read
                byte[] buffer = new byte[BUFFER_SIZE];
                int bytesRead;

                while ((bytesRead = cis.read(buffer)) != -1) {
                    fos.write(buffer, 0, bytesRead);
                    totalBytesProcessed += bytesRead;

                    if (progressCallback != null && fileSize > 0) {
                        double progress = (double) totalBytesProcessed / fileSize;
                        progressCallback.accept(Math.min(progress, 1.0));
                    }
                }
            }
        }

        if (progressCallback != null) {
            progressCallback.accept(1.0);
        }
    }

    /**
     * Encrypts a file without progress callback.
     */
    public void encryptFile(File inputFile, File outputFile, SecretKey key) throws Exception {
        encryptFile(inputFile, outputFile, key, null);
    }

    /**
     * Decrypts a file without progress callback.
     */
    public void decryptFile(File inputFile, File outputFile, SecretKey key) throws Exception {
        decryptFile(inputFile, outputFile, key, null);
    }

    /**
     * Generates a secure random key for file encryption.
     */
    public SecretKey generateFileEncryptionKey() {
        byte[] keyBytes = new byte[AES_KEY_SIZE / 8];
        secureRandom.nextBytes(keyBytes);
        return new SecretKeySpec(keyBytes, "AES");
    }

    /**
     * Validates that a file exists and is readable.
     */
    private void validateFile(File file, String description) throws IOException {
        if (file == null || !file.exists()) {
            throw new IOException(description + " does not exist: " + file);
        }
        if (!file.isFile()) {
            throw new IOException(description + " is not a file: " + file);
        }
        if (!file.canRead()) {
            throw new IOException(description + " is not readable: " + file);
        }
    }

    /**
     * Formats file size in human-readable format.
     */
    public static String formatFileSize(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format("%.1f KB", bytes / 1024.0);
        if (bytes < 1024 * 1024 * 1024) return String.format("%.2f MB", bytes / (1024.0 * 1024.0));
        return String.format("%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0));
    }
}
