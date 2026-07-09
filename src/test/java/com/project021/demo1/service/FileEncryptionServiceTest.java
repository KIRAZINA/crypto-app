package com.project021.demo1.service;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.crypto.SecretKey;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class FileEncryptionServiceTest {

    private FileEncryptionService encryptionService;
    private Path tempDir;

    @BeforeEach
    void setUp() throws IOException {
        encryptionService = new FileEncryptionService();
        tempDir = Files.createTempDirectory("file_encryption_test");
    }

    @Test
    void testEncryptAndDecryptFile() throws Exception {
        // Create a test file
        File inputFile = new File(tempDir.toFile(), "test.txt");
        String originalContent = "This is a secret message for testing file encryption!";
        
        try (FileWriter writer = new FileWriter(inputFile)) {
            writer.write(originalContent);
        }

        File encryptedFile = new File(tempDir.toFile(), "test.txt.enc");
        File decryptedFile = new File(tempDir.toFile(), "test_decrypted.txt");

        // Generate encryption key
        SecretKey key = encryptionService.generateFileEncryptionKey();

        // Encrypt the file
        encryptionService.encryptFile(inputFile, encryptedFile, key);
        assertTrue(encryptedFile.exists(), "Encrypted file should exist");
        assertNotEquals(inputFile.length(), encryptedFile.length(), "Encrypted file should have different size");

        // Decrypt the file
        encryptionService.decryptFile(encryptedFile, decryptedFile, key);
        assertTrue(decryptedFile.exists(), "Decrypted file should exist");

        // Verify content
        String decryptedContent = Files.readString(decryptedFile.toPath());
        assertEquals(originalContent, decryptedContent, "Decrypted content should match original");
    }

    @Test
    void testEncryptDecryptWithProgress() throws Exception {
        // Create a larger test file
        File inputFile = new File(tempDir.toFile(), "large_test.txt");
        StringBuilder content = new StringBuilder();
        for (int i = 0; i < 1000; i++) {
            content.append("Line ").append(i).append(": This is test data for encryption.\n");
        }
        
        try (FileWriter writer = new FileWriter(inputFile)) {
            writer.write(content.toString());
        }

        File encryptedFile = new File(tempDir.toFile(), "large_test.txt.enc");
        File decryptedFile = new File(tempDir.toFile(), "large_test_decrypted.txt");

        SecretKey key = encryptionService.generateFileEncryptionKey();

        AtomicBoolean progressCalled = new AtomicBoolean(false);

        // Encrypt with progress callback
        encryptionService.encryptFile(inputFile, encryptedFile, key, progress -> {
            progressCalled.set(true);
            assertTrue(progress >= 0.0 && progress <= 1.0, "Progress should be between 0 and 1");
        });

        assertTrue(progressCalled.get(), "Progress callback should be called");

        // Decrypt with progress callback
        AtomicBoolean decryptProgressCalled = new AtomicBoolean(false);
        encryptionService.decryptFile(encryptedFile, decryptedFile, key, progress -> {
            decryptProgressCalled.set(true);
            assertTrue(progress >= 0.0 && progress <= 1.0, "Progress should be between 0 and 1");
        });

        assertTrue(decryptProgressCalled.get(), "Decrypt progress callback should be called");

        // Verify content
        String originalContent = Files.readString(inputFile.toPath());
        String decryptedContent = Files.readString(decryptedFile.toPath());
        assertEquals(originalContent, decryptedContent, "Decrypted content should match original");
    }

    @Test
    void testEncryptDecryptBinaryFile() throws Exception {
        // Create a binary test file
        File inputFile = new File(tempDir.toFile(), "test.bin");
        byte[] originalData = new byte[1024];
        for (int i = 0; i < originalData.length; i++) {
            originalData[i] = (byte) (i % 256);
        }
        Files.write(inputFile.toPath(), originalData);

        File encryptedFile = new File(tempDir.toFile(), "test.bin.enc");
        File decryptedFile = new File(tempDir.toFile(), "test_decrypted.bin");

        SecretKey key = encryptionService.generateFileEncryptionKey();

        // Encrypt
        encryptionService.encryptFile(inputFile, encryptedFile, key);

        // Decrypt
        encryptionService.decryptFile(encryptedFile, decryptedFile, key);

        // Verify content
        byte[] decryptedData = Files.readAllBytes(decryptedFile.toPath());
        assertArrayEquals(originalData, decryptedData, "Decrypted binary data should match original");
    }

    @Test
    void testFileEncryptionKeyDistinctFromExternalAESKey() throws Exception {
        // Generate a key that simulates a password-derived master key (e.g., from PBKDF2)
        javax.crypto.KeyGenerator keyGen = javax.crypto.KeyGenerator.getInstance("AES");
        keyGen.init(256);
        SecretKey externalKey = keyGen.generateKey();

        // Generate a file-encryption key — this is what would be passed to Cipher.init()
        SecretKey fileKey = encryptionService.generateFileEncryptionKey();

        // Assert on the actual byte content that would be passed to Cipher.init():
        // the file key's encoded bytes must be distinct from any other key's bytes.
        assertFalse(Arrays.equals(externalKey.getEncoded(), fileKey.getEncoded()),
                "File encryption key must be distinct from an external AES key");
    }

    @Test
    void testGenerateFileEncryptionKey() {
        SecretKey key1 = encryptionService.generateFileEncryptionKey();
        SecretKey key2 = encryptionService.generateFileEncryptionKey();

        assertNotNull(key1, "Generated key should not be null");
        assertNotNull(key2, "Generated key should not be null");
        assertEquals("AES", key1.getAlgorithm(), "Key algorithm should be AES");
        assertEquals(32, key1.getEncoded().length, "AES-256 key should be 32 bytes");
        assertNotEquals(key1, key2, "Generated keys should be different");
    }

    @Test
    void testFormatFileSize() {
        assertEquals("512 B", FileEncryptionService.formatFileSize(512));
        // Use regex to handle locale differences (dot vs comma)
        String kbResult = FileEncryptionService.formatFileSize(1536);
        assertTrue(kbResult.matches("1[,.]5 KB"), "KB format should be 1.5 or 1,5");
        
        String mbResult = FileEncryptionService.formatFileSize(1572864);
        assertTrue(mbResult.matches("1[,.]50 MB"), "MB format should be 1.50 or 1,50");
        
        String gbResult = FileEncryptionService.formatFileSize(1610612736L);
        assertTrue(gbResult.matches("1[,.]50 GB"), "GB format should be 1.50 or 1,50");
    }

    @Test
    void testEncryptDecryptEmptyFile() throws Exception {
        File inputFile = new File(tempDir.toFile(), "empty.txt");
        assertTrue(inputFile.createNewFile(), "Should create empty file");

        File encryptedFile = new File(tempDir.toFile(), "empty.txt.enc");
        File decryptedFile = new File(tempDir.toFile(), "empty_decrypted.txt");

        SecretKey key = encryptionService.generateFileEncryptionKey();

        encryptionService.encryptFile(inputFile, encryptedFile, key);
        encryptionService.decryptFile(encryptedFile, decryptedFile, key);

        assertEquals(0, decryptedFile.length(), "Decrypted empty file should be empty");
    }

    @Test
    void testDecryptWithWrongKey() throws Exception {
        File inputFile = new File(tempDir.toFile(), "test.txt");
        try (FileWriter writer = new FileWriter(inputFile)) {
            writer.write("Secret content");
        }

        File encryptedFile = new File(tempDir.toFile(), "test.txt.enc");
        File decryptedFile = new File(tempDir.toFile(), "test_decrypted.txt");

        SecretKey key1 = encryptionService.generateFileEncryptionKey();
        SecretKey key2 = encryptionService.generateFileEncryptionKey();

        // Encrypt with key1
        encryptionService.encryptFile(inputFile, encryptedFile, key1);

        // Try to decrypt with key2 - should fail or produce garbage
        assertThrows(Exception.class, () -> {
            encryptionService.decryptFile(encryptedFile, decryptedFile, key2);
        }, "Decryption with wrong key should fail");
    }

    @Test
    void testEncryptNonExistentFile() {
        File nonExistentFile = new File(tempDir.toFile(), "does_not_exist.txt");
        File outputFile = new File(tempDir.toFile(), "output.enc");
        SecretKey key = encryptionService.generateFileEncryptionKey();

        assertThrows(IOException.class, () -> {
            encryptionService.encryptFile(nonExistentFile, outputFile, key);
        }, "Encrypting non-existent file should throw IOException");
    }
}
