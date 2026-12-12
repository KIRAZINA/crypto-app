package com.project021.demo1.service;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.function.Consumer;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Service for encrypting and decrypting files using AES-256-GCM.
 *
 * <p>New files use the version 2 chunked format:</p>
 * <pre>
 * header (25 bytes):
 *   magic "CRYP" (4) | version 0x02 (1) | chunk size (4, big-endian) | base IV (16)
 * chunk:
 *   encrypted chunk length (4, big-endian) | ciphertext + 16-byte GCM tag
 * </pre>
 *
 * <p>Each chunk uses a deterministic nonce derived from the base IV and chunk
 * index, and authenticates {@code header || chunkIndex || isLastChunk} as AAD.
 * Legacy version 1 files ({@code 12-byte IV || AES-GCM stream}) remain
 * decryptable.</p>
 */
public class FileEncryptionService {

    static final byte[] MAGIC = {'C', 'R', 'Y', 'P'};
    static final byte FORMAT_VERSION = 0x02;
    static final int HEADER_SIZE = 25;
    static final int BASE_IV_LENGTH = 16;
    static final int DEFAULT_CHUNK_SIZE = 64 * 1024;
    static final int MAX_CHUNK_SIZE = 16 * 1024 * 1024;
    static final int GCM_TAG_BYTES = 16;

    private static final int AES_KEY_SIZE = 256;
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128;
    private static final int BUFFER_SIZE = 64 * 1024;

    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * Encrypts a file using the version 2 chunked AES-256-GCM format.
     */
    public void encryptFile(File inputFile, File outputFile, SecretKey key,
                            Consumer<Double> progressCallback) throws Exception {
        validateFile(inputFile, "Input file");

        byte[] baseIv = new byte[BASE_IV_LENGTH];
        secureRandom.nextBytes(baseIv);
        byte[] header = buildHeader(DEFAULT_CHUNK_SIZE, baseIv);

        long fileSize = inputFile.length();
        long totalPlaintextProcessed = 0;

        try (InputStream in = new BufferedInputStream(new FileInputStream(inputFile), DEFAULT_CHUNK_SIZE);
             DataOutputStream out = new DataOutputStream(
                     new BufferedOutputStream(new FileOutputStream(outputFile), DEFAULT_CHUNK_SIZE))) {

            out.write(header);

            byte[] current = new byte[DEFAULT_CHUNK_SIZE];
            int currentLength = readChunk(in, current);

            if (currentLength == 0) {
                // Empty files still get one authenticated final chunk.
                writeChunk(out, header, baseIv, 0, current, 0, true, key);
            } else {
                byte[] next = new byte[DEFAULT_CHUNK_SIZE];
                long chunkIndex = 0;

                while (true) {
                    int nextLength = readChunk(in, next);
                    boolean lastChunk = nextLength == 0;

                    writeChunk(out, header, baseIv, chunkIndex, current, currentLength,
                            lastChunk, key);

                    totalPlaintextProcessed += currentLength;
                    reportProgress(progressCallback, totalPlaintextProcessed, fileSize);

                    if (lastChunk) {
                        break;
                    }

                    byte[] swap = current;
                    current = next;
                    next = swap;
                    currentLength = nextLength;
                    chunkIndex++;
                }
            }
        }

        if (progressCallback != null) {
            progressCallback.accept(1.0);
        }
    }

    /**
     * Decrypts a v2 chunked file or falls back to the legacy v1 stream format.
     */
    public void decryptFile(File inputFile, File outputFile, SecretKey key,
                            Consumer<Double> progressCallback) throws Exception {
        validateFile(inputFile, "Input file");

        Path temporaryOutput = createTemporaryOutput(outputFile);
        try {
            if (hasV2Magic(inputFile)) {
                decryptV2(inputFile, temporaryOutput, key, progressCallback);
            } else {
                decryptLegacy(inputFile, temporaryOutput, key, progressCallback);
            }
            moveIntoPlace(temporaryOutput, outputFile);
        } catch (Exception e) {
            Files.deleteIfExists(temporaryOutput);
            throw e;
        }

        if (progressCallback != null) {
            progressCallback.accept(1.0);
        }
    }

    private void decryptV2(File inputFile, Path outputPath, SecretKey key,
                           Consumer<Double> progressCallback) throws Exception {
        try (DataInputStream in = new DataInputStream(
                new BufferedInputStream(new FileInputStream(inputFile), DEFAULT_CHUNK_SIZE))) {

            byte[] header = new byte[HEADER_SIZE];
            try {
                in.readFully(header);
            } catch (EOFException e) {
                throw new SecurityException("Truncated v2 header", e);
            }

            if (!Arrays.equals(Arrays.copyOfRange(header, 0, MAGIC.length), MAGIC)) {
                throw new SecurityException("Invalid v2 magic bytes");
            }
            if ((header[4] & 0xFF) != (FORMAT_VERSION & 0xFF)) {
                throw new SecurityException("Unsupported file format version: " + (header[4] & 0xFF));
            }

            int chunkSize = ByteBuffer.wrap(header, 5, 4).getInt();
            validateChunkSize(chunkSize);
            byte[] baseIv = Arrays.copyOfRange(header, 9, HEADER_SIZE);

            long totalEncryptedBytes = Math.max(1, inputFile.length() - HEADER_SIZE);
            long processedEncryptedBytes = 0;
            long chunkIndex = 0;

            int currentLength = readChunkLength(in);
            if (currentLength == -1) {
                throw new SecurityException("V2 file contains no chunks");
            }
            validateChunkLength(currentLength, chunkSize);

            try (OutputStream out = new BufferedOutputStream(
                    new FileOutputStream(outputPath.toFile()), DEFAULT_CHUNK_SIZE)) {

                while (true) {
                    byte[] cipherText = new byte[currentLength];
                    try {
                        in.readFully(cipherText);
                    } catch (EOFException e) {
                        throw new SecurityException("Truncated chunk ciphertext", e);
                    }

                    int nextLength = readChunkLength(in);
                    boolean lastChunk = nextLength == -1;
                    if (!lastChunk) {
                        // A trailing fragment (1-3 bytes) is rejected by
                        // readChunkLength; any complete 4-byte value must look
                        // like a plausible chunk.
                        validateChunkLength(nextLength, chunkSize);
                    }

                    byte[] plaintext = decryptChunk(cipherText, header, baseIv,
                            chunkIndex, lastChunk, key);
                    out.write(plaintext);

                    processedEncryptedBytes += 4L + currentLength;
                    reportProgress(progressCallback, processedEncryptedBytes, totalEncryptedBytes);

                    if (lastChunk) {
                        break;
                    }

                    chunkIndex++;
                    currentLength = nextLength;
                }
            }
        }
    }

    private byte[] decryptChunk(byte[] cipherText, byte[] header, byte[] baseIv,
                                long chunkIndex, boolean lastChunk, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, deriveNonce(baseIv, chunkIndex));
        cipher.init(Cipher.DECRYPT_MODE, key, spec);
        cipher.updateAAD(buildAad(header, chunkIndex, lastChunk));
        return cipher.doFinal(cipherText);
    }

    private void decryptLegacy(File inputFile, Path outputPath, SecretKey key,
                               Consumer<Double> progressCallback) throws Exception {
        long fileSize = Math.max(1, inputFile.length() - GCM_IV_LENGTH);
        long totalCiphertextProcessed = 0;

        try (InputStream in = new BufferedInputStream(new FileInputStream(inputFile), BUFFER_SIZE);
             OutputStream out = new BufferedOutputStream(
                     new FileOutputStream(outputPath.toFile()), BUFFER_SIZE)) {

            byte[] iv = new byte[GCM_IV_LENGTH];
            int ivBytesRead = in.readNBytes(iv, 0, iv.length);
            if (ivBytesRead != iv.length) {
                throw new SecurityException("Legacy encrypted file is too short");
            }

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, key, spec);

            byte[] buffer = new byte[BUFFER_SIZE];
            int bytesRead;
            while ((bytesRead = in.read(buffer)) != -1) {
                byte[] plaintext = cipher.update(buffer, 0, bytesRead);
                if (plaintext != null && plaintext.length > 0) {
                    out.write(plaintext);
                }
                totalCiphertextProcessed += bytesRead;
                reportProgress(progressCallback, totalCiphertextProcessed, fileSize);
            }

            // doFinal() verifies the GCM tag. Any tampering throws
            // AEADBadTagException and the temporary output is discarded.
            byte[] finalPlaintext = cipher.doFinal();
            if (finalPlaintext != null && finalPlaintext.length > 0) {
                out.write(finalPlaintext);
            }
        }
    }

    private void writeChunk(DataOutputStream out, byte[] header, byte[] baseIv,
                            long chunkIndex, byte[] data, int length, boolean lastChunk,
                            SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, deriveNonce(baseIv, chunkIndex));
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);
        cipher.updateAAD(buildAad(header, chunkIndex, lastChunk));

        byte[] cipherText = cipher.doFinal(data, 0, length);
        out.writeInt(cipherText.length);
        out.write(cipherText);
    }

    static byte[] deriveNonce(byte[] baseIv, long chunkIndex) {
        if (chunkIndex < 0 || chunkIndex > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("Chunk index exceeds the 32-bit nonce counter space");
        }
        byte[] nonce = new byte[GCM_IV_LENGTH];
        // 8 bytes of the file-specific base IV plus a 4-byte big-endian counter.
        System.arraycopy(baseIv, 0, nonce, 0, 8);
        nonce[8] = (byte) (chunkIndex >>> 24);
        nonce[9] = (byte) (chunkIndex >>> 16);
        nonce[10] = (byte) (chunkIndex >>> 8);
        nonce[11] = (byte) chunkIndex;
        return nonce;
    }

    static byte[] buildAad(byte[] header, long chunkIndex, boolean lastChunk) {
        return ByteBuffer.allocate(header.length + Long.BYTES + 1)
                .put(header)
                .putLong(chunkIndex)
                .put((byte) (lastChunk ? 0x01 : 0x00))
                .array();
    }

    private static byte[] buildHeader(int chunkSize, byte[] baseIv) {
        return ByteBuffer.allocate(HEADER_SIZE)
                .put(MAGIC)
                .put(FORMAT_VERSION)
                .putInt(chunkSize)
                .put(baseIv)
                .array();
    }

    private static int readChunk(InputStream in, byte[] buffer) throws IOException {
        int total = 0;
        while (total < buffer.length) {
            int read = in.read(buffer, total, buffer.length - total);
            if (read == -1) {
                break;
            }
            total += read;
        }
        return total;
    }

    /**
     * Reads a 4-byte chunk length. Returns {@code -1} on clean EOF; a partial
     * 4-byte suffix is trailing garbage and is rejected.
     */
    private static int readChunkLength(DataInputStream in) throws IOException {
        int b1 = in.read();
        if (b1 == -1) {
            return -1;
        }
        int b2 = in.read();
        int b3 = in.read();
        int b4 = in.read();
        if (b2 == -1 || b3 == -1 || b4 == -1) {
            throw new SecurityException("Trailing bytes after the final encrypted chunk");
        }
        return (b1 << 24) | (b2 << 16) | (b3 << 8) | b4;
    }

    private static void validateChunkSize(int chunkSize) {
        if (chunkSize <= 0 || chunkSize > MAX_CHUNK_SIZE) {
            throw new SecurityException("Invalid chunk size in v2 header: " + chunkSize);
        }
    }

    private static void validateChunkLength(int chunkLength, int chunkSize) {
        if (chunkLength < GCM_TAG_BYTES || chunkLength > chunkSize + GCM_TAG_BYTES) {
            throw new SecurityException("Invalid encrypted chunk length: " + chunkLength);
        }
    }

    private static boolean hasV2Magic(File inputFile) throws IOException {
        byte[] magic = new byte[MAGIC.length];
        int read;
        try (InputStream in = new FileInputStream(inputFile)) {
            read = in.readNBytes(magic, 0, magic.length);
        }
        return read == magic.length && Arrays.equals(magic, MAGIC);
    }

    private static Path createTemporaryOutput(File outputFile) throws IOException {
        Path target = outputFile.toPath().toAbsolutePath();
        Path parent = target.getParent();
        if (parent == null) {
            parent = Path.of(".").toAbsolutePath();
        }
        return Files.createTempFile(parent, outputFile.getName(), ".tmp");
    }

    private static void moveIntoPlace(Path temporaryOutput, File outputFile) throws IOException {
        Path target = outputFile.toPath().toAbsolutePath();
        try {
            Files.move(temporaryOutput, target,
                    StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(temporaryOutput, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void reportProgress(Consumer<Double> progressCallback,
                                       long processed, long total) {
        if (progressCallback != null && total > 0) {
            progressCallback.accept(Math.min((double) processed / total, 1.0));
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
