package com.project021.demo1.service;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Exercises the version 2 chunked file format: layout, round-trips, per-chunk
 * authentication, tamper detection, and legacy version 1 compatibility.
 */
class FileEncryptionServiceV2Test {

    private static final int CHUNK_SIZE = FileEncryptionService.DEFAULT_CHUNK_SIZE;
    private static final int TAG = FileEncryptionService.GCM_TAG_BYTES;

    @TempDir
    Path tempDir;

    private FileEncryptionService service;
    private SecretKey key;

    @BeforeEach
    void setUp() {
        service = new FileEncryptionService();
        key = service.generateFileEncryptionKey();
    }

    @Test
    void v2HeaderHasTheDocumentedLayout() throws Exception {
        File encrypted = encrypt("hello v2".getBytes(StandardCharsets.UTF_8), "small");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());

        assertEquals(FileEncryptionService.HEADER_SIZE, 25);
        assertArrayEquals(FileEncryptionService.MAGIC, Arrays.copyOfRange(bytes, 0, 4));
        assertEquals(0x02, bytes[4] & 0xFF);
        assertEquals(CHUNK_SIZE, ByteBuffer.wrap(bytes, 5, 4).getInt());
        assertFalse(Arrays.equals(new byte[FileEncryptionService.BASE_IV_LENGTH],
                        Arrays.copyOfRange(bytes, 9, 25)),
                "Base IV should be random, not all zeroes");
        assertTrue(bytes.length > FileEncryptionService.HEADER_SIZE + 4 + TAG);
    }

    @Test
    void v2RoundTripForSmallFile() throws Exception {
        byte[] plaintext = "small plaintext".getBytes(StandardCharsets.UTF_8);
        File encrypted = encrypt(plaintext, "small-roundtrip");

        Path output = tempDir.resolve("small-roundtrip.out");
        service.decryptFile(encrypted, output.toFile(), key);

        assertArrayEquals(plaintext, Files.readAllBytes(output));
    }

    @Test
    void v2RoundTripForMultiChunkFile() throws Exception {
        // Two full chunks plus a short final chunk.
        byte[] plaintext = pattern(2 * CHUNK_SIZE + 1234);
        File encrypted = encrypt(plaintext, "multi");

        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        List<int[]> chunks = parseChunks(bytes);
        assertEquals(3, chunks.size(), "Expected two full chunks and one final chunk");
        assertEquals(CHUNK_SIZE + TAG, chunks.get(0)[1]);
        assertEquals(CHUNK_SIZE + TAG, chunks.get(1)[1]);
        assertEquals(1234 + TAG, chunks.get(2)[1]);

        Path output = tempDir.resolve("multi.out");
        service.decryptFile(encrypted, output.toFile(), key);
        assertArrayEquals(plaintext, Files.readAllBytes(output));
    }

    @Test
    void v2EmptyFileUsesOneAuthenticatedFinalChunk() throws Exception {
        File encrypted = encrypt(new byte[0], "empty");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());

        assertEquals(FileEncryptionService.HEADER_SIZE + 4 + TAG, bytes.length);
        List<int[]> chunks = parseChunks(bytes);
        assertEquals(1, chunks.size());
        assertEquals(TAG, chunks.get(0)[1], "The final chunk of an empty file is tag-only");

        Path output = tempDir.resolve("empty.out");
        service.decryptFile(encrypted, output.toFile(), key);
        assertEquals(0, Files.size(output));
    }

    @Test
    void tamperedMagicFallsBackToLegacyAndFailsAuthentication() throws Exception {
        File encrypted = encrypt("authenticated payload".getBytes(StandardCharsets.UTF_8), "magic");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        bytes[0] ^= 0x01;
        write("magic", bytes);

        Path output = tempDir.resolve("magic.out");
        assertThrows(AEADBadTagException.class,
                () -> service.decryptFile(file("magic"), output.toFile(), key));
        assertFalse(Files.exists(output), "No plaintext must survive a failed authentication");
    }

    @Test
    void tamperedVersionIsRejected() throws Exception {
        File encrypted = encrypt("payload".getBytes(StandardCharsets.UTF_8), "version");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        bytes[4] = (byte) 0x03;
        write("version", bytes);

        Path output = tempDir.resolve("version.out");
        assertThrows(SecurityException.class,
                () -> service.decryptFile(file("version"), output.toFile(), key));
        assertFalse(Files.exists(output));
    }

    @Test
    void tamperedChunkSizeIsRejected() throws Exception {
        File encrypted = encrypt("payload".getBytes(StandardCharsets.UTF_8), "chunksize");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        Arrays.fill(bytes, 5, 9, (byte) 0);
        write("chunksize", bytes);

        Path output = tempDir.resolve("chunksize.out");
        assertThrows(SecurityException.class,
                () -> service.decryptFile(file("chunksize"), output.toFile(), key));
        assertFalse(Files.exists(output));
    }

    @Test
    void tamperedBaseIvIsRejected() throws Exception {
        File encrypted = encrypt("payload".getBytes(StandardCharsets.UTF_8), "baseiv");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        bytes[9] ^= 0x01;
        write("baseiv", bytes);

        Path output = tempDir.resolve("baseiv.out");
        assertThrows(AEADBadTagException.class,
                () -> service.decryptFile(file("baseiv"), output.toFile(), key));
        assertFalse(Files.exists(output));
    }

    @Test
    void tamperedCiphertextIsRejected() throws Exception {
        File encrypted = encrypt("payload to tamper".getBytes(StandardCharsets.UTF_8), "ciphertext");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        int payloadOffset = FileEncryptionService.HEADER_SIZE + 4;
        bytes[payloadOffset] ^= 0x01;
        write("ciphertext", bytes);

        Path output = tempDir.resolve("ciphertext.out");
        assertThrows(AEADBadTagException.class,
                () -> service.decryptFile(file("ciphertext"), output.toFile(), key));
        assertFalse(Files.exists(output));
    }

    @Test
    void reorderedChunksAreRejected() throws Exception {
        File encrypted = encrypt(pattern(2 * CHUNK_SIZE + 100), "reordered");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        List<int[]> chunks = parseChunks(bytes);
        assertTrue(chunks.size() >= 2);

        int firstStart = chunks.get(0)[0] + 4;
        int secondStart = chunks.get(1)[0] + 4;
        int firstLength = chunks.get(0)[1];
        int secondLength = chunks.get(1)[1];
        assertEquals(firstLength, secondLength, "The two full chunks have equal payload sizes");

        byte[] first = Arrays.copyOfRange(bytes, firstStart, firstStart + firstLength);
        System.arraycopy(bytes, secondStart, bytes, firstStart, secondLength);
        System.arraycopy(first, 0, bytes, secondStart, firstLength);
        write("reordered", bytes);

        Path output = tempDir.resolve("reordered.out");
        assertThrows(AEADBadTagException.class,
                () -> service.decryptFile(file("reordered"), output.toFile(), key));
        assertFalse(Files.exists(output));
    }

    @Test
    void truncatedHeaderIsRejected() throws Exception {
        File encrypted = encrypt("payload".getBytes(StandardCharsets.UTF_8), "shortheader");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        write("shortheader", Arrays.copyOf(bytes, 10));

        Path output = tempDir.resolve("shortheader.out");
        assertThrows(SecurityException.class,
                () -> service.decryptFile(file("shortheader"), output.toFile(), key));
        assertFalse(Files.exists(output));
    }

    @Test
    void truncatedFinalChunkCiphertextIsRejected() throws Exception {
        File encrypted = encrypt("payload".getBytes(StandardCharsets.UTF_8), "truncated");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        write("truncated", Arrays.copyOf(bytes, bytes.length - 5));

        Path output = tempDir.resolve("truncated.out");
        assertThrows(SecurityException.class,
                () -> service.decryptFile(file("truncated"), output.toFile(), key));
        assertFalse(Files.exists(output));
    }

    @Test
    void truncatedAtAChunkBoundaryIsRejected() throws Exception {
        File encrypted = encrypt(pattern(2 * CHUNK_SIZE + 100), "boundary");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        List<int[]> chunks = parseChunks(bytes);

        int endOfFirstChunk = chunks.get(0)[0] + 4 + chunks.get(0)[1];
        write("boundary", Arrays.copyOf(bytes, endOfFirstChunk));

        Path output = tempDir.resolve("boundary.out");
        // The surviving chunk was authenticated as non-final, so re-labelling it
        // as the final chunk must fail the tag check.
        assertThrows(AEADBadTagException.class,
                () -> service.decryptFile(file("boundary"), output.toFile(), key));
        assertFalse(Files.exists(output));
    }

    @Test
    void trailingCompleteLengthIsRejected() throws Exception {
        File encrypted = encrypt("payload".getBytes(StandardCharsets.UTF_8), "trailing4");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        byte[] withGarbage = Arrays.copyOf(bytes, bytes.length + 4);
        write("trailing4", withGarbage);

        Path output = tempDir.resolve("trailing4.out");
        assertThrows(SecurityException.class,
                () -> service.decryptFile(file("trailing4"), output.toFile(), key));
        assertFalse(Files.exists(output));
    }

    @Test
    void trailingPartialLengthIsRejected() throws Exception {
        File encrypted = encrypt("payload".getBytes(StandardCharsets.UTF_8), "trailing2");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        byte[] withGarbage = Arrays.copyOf(bytes, bytes.length + 2);
        write("trailing2", withGarbage);

        Path output = tempDir.resolve("trailing2.out");
        assertThrows(SecurityException.class,
                () -> service.decryptFile(file("trailing2"), output.toFile(), key));
        assertFalse(Files.exists(output));
    }

    @Test
    void legacyV1FileStillDecrypts() throws Exception {
        byte[] plaintext = "legacy stream format".getBytes(StandardCharsets.UTF_8);
        Files.write(tempDir.resolve("legacy.enc"), legacyEncrypt(plaintext, key));

        Path output = tempDir.resolve("legacy.out");
        service.decryptFile(file("legacy"), output.toFile(), key);

        assertArrayEquals(plaintext, Files.readAllBytes(output));
    }

    @Test
    void legacyV1FileWithWrongKeyIsRejected() throws Exception {
        byte[] plaintext = "legacy stream format".getBytes(StandardCharsets.UTF_8);
        Files.write(tempDir.resolve("legacy-wrong.enc"), legacyEncrypt(plaintext, key));

        SecretKey otherKey = service.generateFileEncryptionKey();
        Path output = tempDir.resolve("legacy-wrong.out");
        assertThrows(AEADBadTagException.class,
                () -> service.decryptFile(file("legacy-wrong"), output.toFile(), otherKey));
        assertFalse(Files.exists(output));
    }

    @Test
    void nonceDerivationIsDeterministicAndIndexDependent() {
        byte[] baseIv = new byte[FileEncryptionService.BASE_IV_LENGTH];
        Arrays.fill(baseIv, (byte) 0x11);

        byte[] nonce0 = FileEncryptionService.deriveNonce(baseIv, 0);
        byte[] nonce0Again = FileEncryptionService.deriveNonce(baseIv, 0);
        byte[] nonce1 = FileEncryptionService.deriveNonce(baseIv, 1);

        assertEquals(12, nonce0.length);
        assertArrayEquals(nonce0, nonce0Again);
        assertFalse(Arrays.equals(nonce0, nonce1));
        assertThrows(IllegalArgumentException.class,
                () -> FileEncryptionService.deriveNonce(baseIv, 0x1_0000_0000L));
    }

    private File encrypt(byte[] plaintext, String name) throws Exception {
        Path input = tempDir.resolve(name + ".in");
        Files.write(input, plaintext);
        Path encrypted = tempDir.resolve(name + ".enc");
        service.encryptFile(input.toFile(), encrypted.toFile(), key);
        return encrypted.toFile();
    }

    private void write(String name, byte[] data) throws Exception {
        Files.write(tempDir.resolve(name + ".enc"), data);
    }

    private File file(String name) {
        return tempDir.resolve(name + ".enc").toFile();
    }

    private static byte[] pattern(int length) {
        byte[] data = new byte[length];
        for (int i = 0; i < length; i++) {
            data[i] = (byte) (i * 31 + 7);
        }
        return data;
    }

    private static byte[] legacyEncrypt(byte[] plaintext, SecretKey key) throws Exception {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] cipherText = cipher.doFinal(plaintext);

        byte[] output = new byte[iv.length + cipherText.length];
        System.arraycopy(iv, 0, output, 0, iv.length);
        System.arraycopy(cipherText, 0, output, iv.length, cipherText.length);
        return output;
    }

    /**
     * Returns {@code {recordOffset, payloadLength}} for each chunk record.
     */
    private static List<int[]> parseChunks(byte[] encrypted) {
        List<int[]> chunks = new ArrayList<>();
        int offset = FileEncryptionService.HEADER_SIZE;
        while (offset < encrypted.length) {
            int length = ByteBuffer.wrap(encrypted, offset, 4).getInt();
            chunks.add(new int[]{offset, length});
            offset += 4 + length;
        }
        assertEquals(encrypted.length, offset, "Chunk records must tile the file exactly");
        return chunks;
    }
}
