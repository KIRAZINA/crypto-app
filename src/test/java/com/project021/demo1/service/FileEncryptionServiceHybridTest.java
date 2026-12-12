package com.project021.demo1.service;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import javax.crypto.AEADBadTagException;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.io.TempDir;

class FileEncryptionServiceHybridTest {

    @TempDir
    Path tempDir;

    private static CryptoService cryptoService;
    private static KeyPair recipientKeyPair;
    private static KeyPair otherKeyPair;

    private FileEncryptionService service;

    @BeforeAll
    static void setUpClass() throws Exception {
        cryptoService = new CryptoService();
        recipientKeyPair = cryptoService.generateRSAKeyPair();
        otherKeyPair = cryptoService.generateRSAKeyPair();
    }

    @BeforeEach
    void setUp() {
        service = new FileEncryptionService();
    }

    @Test
    void hybridHeaderHasDocumentedLayoutFollowedByV2Stream() throws Exception {
        File encrypted = encryptHybrid("hello hybrid".getBytes(StandardCharsets.UTF_8), "layout");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());

        assertArrayEquals(FileEncryptionService.HYBRID_MAGIC, Arrays.copyOfRange(bytes, 0, 4));
        assertEquals(0x01, bytes[4] & 0xFF);
        int wrappedKeyLength = ((bytes[5] & 0xFF) << 8) | (bytes[6] & 0xFF);
        assertEquals(256, wrappedKeyLength, "RSA-2048 OAEP wrapped key must be 256 bytes");
        int v2Offset = FileEncryptionService.HYBRID_FIXED_HEADER_SIZE + wrappedKeyLength;
        assertArrayEquals(FileEncryptionService.MAGIC, Arrays.copyOfRange(bytes, v2Offset, v2Offset + 4));
        assertEquals(0x02, bytes[v2Offset + 4] & 0xFF);
    }

    @Test
    void hybridRoundTripForSmallFile() throws Exception {
        byte[] plaintext = "small hybrid plaintext".getBytes(StandardCharsets.UTF_8);
        File encrypted = encryptHybrid(plaintext, "small");

        Path output = tempDir.resolve("small.out");
        service.decryptHybridFile(encrypted, output.toFile(), recipientKeyPair.getPrivate());

        assertArrayEquals(plaintext, Files.readAllBytes(output));
    }

    @Test
    void hybridRoundTripForMultiChunkFileOver256Kb() throws Exception {
        byte[] plaintext = pattern(300 * 1024);
        File encrypted = encryptHybrid(plaintext, "multi");

        Path output = tempDir.resolve("multi.out");
        AtomicReference<Double> lastProgress = new AtomicReference<>();
        service.decryptHybridFile(encrypted, output.toFile(), recipientKeyPair.getPrivate(),
                lastProgress::set);

        assertArrayEquals(plaintext, Files.readAllBytes(output));
        assertEquals(1.0, lastProgress.get());
    }

    @Test
    void hybridRoundTripForEmptyFile() throws Exception {
        File encrypted = encryptHybrid(new byte[0], "empty");

        Path output = tempDir.resolve("empty.out");
        service.decryptHybridFile(encrypted, output.toFile(), recipientKeyPair.getPrivate());

        assertEquals(0, Files.size(output));
    }

    @Test
    void wrongPrivateKeyIsRejectedAndLeavesNoOutputOrTempFiles() throws Exception {
        File encrypted = encryptHybrid("for recipient only".getBytes(StandardCharsets.UTF_8), "wrongkey");
        Path output = tempDir.resolve("wrongkey.out");
        long filesBefore = countFilesInTempDir();

        assertThrows(SecurityException.class,
                () -> service.decryptHybridFile(encrypted, output.toFile(), otherKeyPair.getPrivate()));

        assertFalse(Files.exists(output));
        assertEquals(filesBefore, countFilesInTempDir(), "Temporary output must be cleaned up on failure");
    }

    @Test
    void tamperedWrappedKeyIsRejected() throws Exception {
        File encrypted = encryptHybrid("payload".getBytes(StandardCharsets.UTF_8), "wrapped");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        bytes[10] ^= 0x01;
        write("wrapped", bytes);

        Path output = tempDir.resolve("wrapped.out");
        assertThrows(SecurityException.class,
                () -> service.decryptHybridFile(file("wrapped"), output.toFile(),
                        recipientKeyPair.getPrivate()));
        assertFalse(Files.exists(output));
    }

    @Test
    void tamperedVersionIsRejected() throws Exception {
        File encrypted = encryptHybrid("payload".getBytes(StandardCharsets.UTF_8), "version");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        bytes[4] = 0x02;
        write("version", bytes);

        Path output = tempDir.resolve("version.out");
        assertThrows(SecurityException.class,
                () -> service.decryptHybridFile(file("version"), output.toFile(),
                        recipientKeyPair.getPrivate()));
        assertFalse(Files.exists(output));
    }

    @Test
    void tamperedMagicIsRejected() throws Exception {
        File encrypted = encryptHybrid("payload".getBytes(StandardCharsets.UTF_8), "magic");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        bytes[0] ^= 0x01;
        write("magic", bytes);

        Path output = tempDir.resolve("magic.out");
        assertThrows(SecurityException.class,
                () -> service.decryptHybridFile(file("magic"), output.toFile(),
                        recipientKeyPair.getPrivate()));
        assertFalse(Files.exists(output));
    }

    @Test
    void tamperedCiphertextChunkIsRejected() throws Exception {
        File encrypted = encryptHybrid("payload to tamper".getBytes(StandardCharsets.UTF_8), "ciphertext");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        bytes[bytes.length - 1] ^= 0x01;
        write("ciphertext", bytes);

        Path output = tempDir.resolve("ciphertext.out");
        assertThrows(AEADBadTagException.class,
                () -> service.decryptHybridFile(file("ciphertext"), output.toFile(),
                        recipientKeyPair.getPrivate()));
        assertFalse(Files.exists(output));
    }

    @Test
    void tamperedV2ChunkSizeIsRejected() throws Exception {
        File encrypted = encryptHybrid("payload".getBytes(StandardCharsets.UTF_8), "chunksize");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        int wrappedKeyLength = ByteBuffer.wrap(bytes, 5, 2).getShort() & 0xFFFF;
        int chunkSizeOffset = FileEncryptionService.HYBRID_FIXED_HEADER_SIZE + wrappedKeyLength + 5;
        Arrays.fill(bytes, chunkSizeOffset, chunkSizeOffset + 4, (byte) 0);
        write("chunksize", bytes);

        Path output = tempDir.resolve("chunksize.out");
        assertThrows(SecurityException.class,
                () -> service.decryptHybridFile(file("chunksize"), output.toFile(),
                        recipientKeyPair.getPrivate()));
        assertFalse(Files.exists(output));
    }

    @Test
    void truncatedHybridFileIsRejected() throws Exception {
        File encrypted = encryptHybrid("payload".getBytes(StandardCharsets.UTF_8), "truncated");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        write("truncated", Arrays.copyOf(bytes, 100));

        Path output = tempDir.resolve("truncated.out");
        assertThrows(Exception.class,
                () -> service.decryptHybridFile(file("truncated"), output.toFile(),
                        recipientKeyPair.getPrivate()));
        assertFalse(Files.exists(output));
    }

    @Test
    void tamperedWrappedKeyLengthIsRejected() throws Exception {
        File encrypted = encryptHybrid("payload".getBytes(StandardCharsets.UTF_8), "keylen");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        bytes[5] = (byte) 0xFF;
        bytes[6] = (byte) 0xFF;
        write("keylen", bytes);

        Path output = tempDir.resolve("keylen.out");
        assertThrows(SecurityException.class,
                () -> service.decryptHybridFile(file("keylen"), output.toFile(),
                        recipientKeyPair.getPrivate()));
        assertFalse(Files.exists(output));
    }

    @Test
    void privateKeyDecryptOverloadAutoDetectsHybridMagic() throws Exception {
        byte[] plaintext = "auto-detected".getBytes(StandardCharsets.UTF_8);
        File encrypted = encryptHybrid(plaintext, "autodetect");

        Path output = tempDir.resolve("autodetect.out");
        service.decryptFile(encrypted, output.toFile(), recipientKeyPair.getPrivate());

        assertArrayEquals(plaintext, Files.readAllBytes(output));
    }

    @Test
    void privateKeyDecryptOverloadRejectsPersonalEncFiles() throws Exception {
        Path input = tempDir.resolve("personal.in");
        Files.write(input, "personal".getBytes(StandardCharsets.UTF_8));
        Path encryptedPath = tempDir.resolve("personal.enc");
        service.encryptFile(input.toFile(), encryptedPath.toFile(), service.generateFileEncryptionKey());

        Path output = tempDir.resolve("personal.out");
        assertThrows(IllegalArgumentException.class,
                () -> service.decryptFile(encryptedPath.toFile(), output.toFile(),
                        recipientKeyPair.getPrivate()));
        assertFalse(Files.exists(output));
    }

    @Test
    void encryptWithUnsupportedRecipientKeyLeavesNoPartialOutput() throws Exception {
        KeyPairGenerator ecGenerator = KeyPairGenerator.getInstance("EC");
        ecGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        var ecPublic = ecGenerator.generateKeyPair().getPublic();

        Path input = tempDir.resolve("badkey.in");
        Files.write(input, "data".getBytes(StandardCharsets.UTF_8));
        Path output = tempDir.resolve("badkey.henc");

        assertThrows(Exception.class,
                () -> service.encryptFileForRecipient(input.toFile(), output.toFile(), ecPublic));
        assertFalse(Files.exists(output), "Partial output must be deleted when wrapping fails");
    }

    @Test
    void nullRecipientKeysAreRejectedWithoutCreatingOutput() throws Exception {
        Path input = tempDir.resolve("nullkey.in");
        Files.write(input, "data".getBytes(StandardCharsets.UTF_8));
        Path output = tempDir.resolve("nullkey.henc");

        assertThrows(IllegalArgumentException.class,
                () -> service.encryptFileForRecipient(input.toFile(), output.toFile(), null));
        assertFalse(Files.exists(output));

        File encrypted = encryptHybrid("data".getBytes(StandardCharsets.UTF_8), "nullpriv");
        Path decryptOutput = tempDir.resolve("nullpriv.out");
        assertThrows(IllegalArgumentException.class,
                () -> service.decryptHybridFile(encrypted, decryptOutput.toFile(), null));
        assertFalse(Files.exists(decryptOutput));
    }

    private File encryptHybrid(byte[] plaintext, String name) throws Exception {
        Path input = tempDir.resolve(name + ".in");
        Files.write(input, plaintext);
        Path encrypted = tempDir.resolve(name + ".henc");
        service.encryptFileForRecipient(input.toFile(), encrypted.toFile(), recipientKeyPair.getPublic());
        return encrypted.toFile();
    }

    private void write(String name, byte[] data) throws Exception {
        Files.write(tempDir.resolve(name + ".henc"), data);
    }

    private File file(String name) {
        return tempDir.resolve(name + ".henc").toFile();
    }

    private long countFilesInTempDir() throws Exception {
        try (var stream = Files.list(tempDir)) {
            return stream.filter(Files::isRegularFile).count();
        }
    }

    private static byte[] pattern(int length) {
        byte[] data = new byte[length];
        for (int i = 0; i < length; i++) {
            data[i] = (byte) (i * 31 + 7);
        }
        return data;
    }
}
