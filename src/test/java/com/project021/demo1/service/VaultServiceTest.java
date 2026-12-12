package com.project021.demo1.service;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.io.TempDir;
import org.mindrot.jbcrypt.BCrypt;

import com.project021.demo1.database.Database;
import com.project021.demo1.model.User;
import com.project021.demo1.utils.KeyWrapContext;
import com.project021.demo1.utils.SecurityDefaults;

class VaultServiceTest {

    private static final String DB_FILE = "test_crypto.db";
    private static final int LOW_ITERATIONS = 1000;

    @TempDir
    Path tempDir;

    private Database database;
    private CryptoService cryptoService;
    private UserService userService;
    private VaultService vaultService;

    @BeforeEach
    void setUp() {
        deleteDbFile();
        openFreshDatabase();
    }

    @AfterEach
    void tearDown() {
        database.close();
        deleteDbFile();
    }

    @Test
    void endToEndPortabilityEncAndHencDecryptAfterRestoreIntoFreshDatabase() throws Exception {
        FileEncryptionService fileEncryptionService = new FileEncryptionService();

        userService.register("alice", "AlicePass123");
        User alice = userService.login("alice", "AlicePass123");
        assertNotNull(alice);
        SecretKey aliceMasterKey = cryptoService.deriveMasterKey(
                "AlicePass123".toCharArray(), alice.getSalt(), alice.getIterations());

        SecretKey aliceFileKey = new SecretKeySpec(unwrapWithAad(alice.getEncryptedFileKey(),
                aliceMasterKey, KeyWrapContext.fileKey("alice")), "AES");
        KeyPair aliceKeyPair = toKeyPair(
                unwrapWithAad(alice.getEncryptedRSAPublicKey(), aliceMasterKey,
                        KeyWrapContext.rsaPublicKey("alice")),
                unwrapWithAad(alice.getEncryptedRSAPrivateKey(), aliceMasterKey,
                        KeyWrapContext.rsaPrivateKey("alice")));
        byte[] aliceRsaPrivateBytes = aliceKeyPair.getPrivate().getEncoded();

        byte[] plaintext = "portable vault payload".repeat(512).getBytes(StandardCharsets.UTF_8);
        Path plainPath = tempDir.resolve("plain.txt");
        Files.write(plainPath, plaintext);
        Path encPath = tempDir.resolve("plain.txt.enc");
        fileEncryptionService.encryptFile(plainPath.toFile(), encPath.toFile(), aliceFileKey);
        Path hencPath = tempDir.resolve("plain.txt.henc");
        fileEncryptionService.encryptFileForRecipient(plainPath.toFile(), hencPath.toFile(),
                aliceKeyPair.getPublic());
        String hybridEnvelope = cryptoService.encryptHybridText("for alice only",
                aliceKeyPair.getPublic());

        Path vaultPath = tempDir.resolve("alice.vault");
        vaultService.exportVault(alice.getId(), "AlicePass123".toCharArray(),
                "VaultPass456".toCharArray(), vaultPath.toFile());
        String container = Files.readString(vaultPath, StandardCharsets.UTF_8);
        assertTrue(container.startsWith("CRYP-VAULT-V1:" + SecurityDefaults.PBKDF2_ITERATIONS + ":"),
                "Vault container must record the vault PBKDF2 iteration count");

        CryptoService.clearKeyMaterial(aliceFileKey);
        CryptoService.clearKeyMaterial(aliceMasterKey);

        // Restore onto a "different machine": brand-new empty database.
        database.close();
        deleteDbFile();
        openFreshDatabase();

        User bob = vaultService.importVault(vaultPath.toFile(), "VaultPass456".toCharArray(),
                "bob", "BobPass789".toCharArray());
        assertEquals("bob", bob.getUsername());
        assertEquals(SecurityDefaults.PBKDF2_ITERATIONS, bob.getIterations());
        assertNotEquals(alice.getSalt(), bob.getSalt());

        User bobLogin = userService.login("bob", "BobPass789");
        assertNotNull(bobLogin);
        assertNull(userService.login("bob", "AlicePass123"));
        SecretKey bobMasterKey = cryptoService.deriveMasterKey(
                "BobPass789".toCharArray(), bobLogin.getSalt(), bobLogin.getIterations());

        assertArrayEquals(aliceRsaPrivateBytes, unwrapWithAad(bob.getEncryptedRSAPrivateKey(),
                bobMasterKey, KeyWrapContext.rsaPrivateKey("bob")),
                "Restored RSA private key must be byte-identical to the original");

        SecretKey bobFileKey = new SecretKeySpec(unwrapWithAad(bob.getEncryptedFileKey(),
                bobMasterKey, KeyWrapContext.fileKey("bob")), "AES");
        Path decryptedEnc = tempDir.resolve("decrypted-enc.txt");
        fileEncryptionService.decryptFile(encPath.toFile(), decryptedEnc.toFile(), bobFileKey);
        assertArrayEquals(plaintext, Files.readAllBytes(decryptedEnc));

        PrivateKey bobRsaPrivate = toKeyPair(
                unwrapWithAad(bob.getEncryptedRSAPublicKey(), bobMasterKey,
                        KeyWrapContext.rsaPublicKey("bob")),
                unwrapWithAad(bob.getEncryptedRSAPrivateKey(), bobMasterKey,
                        KeyWrapContext.rsaPrivateKey("bob"))).getPrivate();
        Path decryptedHenc = tempDir.resolve("decrypted-henc.txt");
        fileEncryptionService.decryptHybridFile(hencPath.toFile(), decryptedHenc.toFile(), bobRsaPrivate);
        assertArrayEquals(plaintext, Files.readAllBytes(decryptedHenc));

        assertEquals("for alice only", cryptoService.decryptHybridText(hybridEnvelope, bobRsaPrivate));

        CryptoService.clearKeyMaterial(bobFileKey);
        CryptoService.clearKeyMaterial(bobMasterKey);
    }

    @Test
    void exportImportRoundTripRestoresIdenticalRawKeysUnderNewUsername() throws Exception {
        Fixture fixture = createUser("carol", "CarolPass123", LOW_ITERATIONS, true);
        Path vaultPath = tempDir.resolve("carol.vault");

        vaultService.exportVault(fixture.user().getId(), "CarolPass123".toCharArray(),
                "VaultPass456".toCharArray(), vaultPath.toFile());

        User restored = vaultService.importVault(vaultPath.toFile(), "VaultPass456".toCharArray(),
                "carol2", "CarolNew789".toCharArray());
        assertEquals("carol2", restored.getUsername());
        assertEquals(SecurityDefaults.PBKDF2_ITERATIONS, restored.getIterations());
        assertNotEquals(fixture.user().getEncryptedAESKey(), restored.getEncryptedAESKey(),
                "Keys must be re-wrapped under the new account master key and username AAD");

        SecretKey restoredMaster = cryptoService.deriveMasterKey(
                "CarolNew789".toCharArray(), restored.getSalt(), restored.getIterations());
        assertArrayEquals(fixture.aesKeyBytes(), unwrapWithAad(restored.getEncryptedAESKey(),
                restoredMaster, KeyWrapContext.aesKey("carol2")));
        assertArrayEquals(fixture.rsaPublicBytes(), unwrapWithAad(restored.getEncryptedRSAPublicKey(),
                restoredMaster, KeyWrapContext.rsaPublicKey("carol2")));
        assertArrayEquals(fixture.rsaPrivateBytes(), unwrapWithAad(restored.getEncryptedRSAPrivateKey(),
                restoredMaster, KeyWrapContext.rsaPrivateKey("carol2")));
        assertArrayEquals(fixture.blowfishKeyBytes(), unwrapWithAad(restored.getEncryptedBlowfishKey(),
                restoredMaster, KeyWrapContext.blowfishKey("carol2")));
        assertArrayEquals(fixture.fileKeyBytes(), unwrapWithAad(restored.getEncryptedFileKey(),
                restoredMaster, KeyWrapContext.fileKey("carol2")));
        CryptoService.clearKeyMaterial(restoredMaster);

        assertNotNull(userService.login("carol2", "CarolNew789"));
        assertNoTemporaryFilesLeftBehind();
    }

    @Test
    void legacyNoAadWrappedKeysExportAndRestore() throws Exception {
        Fixture fixture = createUser("legacy", "LegacyPass123", LOW_ITERATIONS, false);
        Path vaultPath = tempDir.resolve("legacy.vault");

        vaultService.exportVault(fixture.user().getId(), "LegacyPass123".toCharArray(),
                "VaultPass456".toCharArray(), vaultPath.toFile());
        User restored = vaultService.importVault(vaultPath.toFile(), "VaultPass456".toCharArray(),
                "legacy2", "LegacyNew789".toCharArray());

        SecretKey restoredMaster = cryptoService.deriveMasterKey(
                "LegacyNew789".toCharArray(), restored.getSalt(), restored.getIterations());
        assertArrayEquals(fixture.fileKeyBytes(), unwrapWithAad(restored.getEncryptedFileKey(),
                restoredMaster, KeyWrapContext.fileKey("legacy2")));
        CryptoService.clearKeyMaterial(restoredMaster);
        assertNotNull(userService.login("legacy2", "LegacyNew789"));
    }

    @Test
    void importDefaultsTargetUsernameToEmbeddedVaultUsername() throws Exception {
        Fixture fixture = createUser("dave", "DavePass123", LOW_ITERATIONS, true);
        Path vaultPath = tempDir.resolve("dave.vault");
        vaultService.exportVault(fixture.user().getId(), "DavePass123".toCharArray(),
                "VaultPass456".toCharArray(), vaultPath.toFile());

        database.close();
        deleteDbFile();
        openFreshDatabase();

        User restored = vaultService.importVault(vaultPath.toFile(), "VaultPass456".toCharArray(),
                "  ", "DaveNew789".toCharArray());
        assertEquals("dave", restored.getUsername());
        assertNotNull(userService.login("dave", "DaveNew789"));
    }

    @Test
    void wrongAccountPasswordOnExportIsRejectedAndCreatesNoFile() throws Exception {
        Fixture fixture = createUser("erin", "ErinPass123", LOW_ITERATIONS, true);
        Path vaultPath = tempDir.resolve("erin.vault");

        assertThrows(SecurityException.class, () -> vaultService.exportVault(
                fixture.user().getId(), "WrongPass123".toCharArray(),
                "VaultPass456".toCharArray(), vaultPath.toFile()));
        assertFalse(Files.exists(vaultPath));
    }

    @Test
    void weakVaultPasswordOnExportIsRejected() throws Exception {
        Fixture fixture = createUser("frank", "FrankPass123", LOW_ITERATIONS, true);
        Path vaultPath = tempDir.resolve("frank.vault");

        assertThrows(IllegalArgumentException.class, () -> vaultService.exportVault(
                fixture.user().getId(), "FrankPass123".toCharArray(),
                "weak".toCharArray(), vaultPath.toFile()));
        assertFalse(Files.exists(vaultPath));
    }

    @Test
    void exportUnknownUserIsRejected() {
        Path vaultPath = tempDir.resolve("ghost.vault");
        assertThrows(IllegalArgumentException.class, () -> vaultService.exportVault(
                999_999, "SomePass123".toCharArray(), "VaultPass456".toCharArray(), vaultPath.toFile()));
        assertFalse(Files.exists(vaultPath));
    }

    @Test
    void wrongVaultPasswordOnImportIsRejectedAndCreatesNoUser() throws Exception {
        Path vaultPath = exportFixtureVault("grace", "GracePass123");

        assertThrows(SecurityException.class, () -> vaultService.importVault(
                vaultPath.toFile(), "WrongVault1".toCharArray(), "grace2",
                "GraceNew789".toCharArray()));
        assertTrue(database.findByUsername("grace2").isEmpty());
    }

    @Test
    void tamperedCiphertextIsRejected() throws Exception {
        Path vaultPath = exportFixtureVault("heidi", "HeidiPass123");
        String tampered = flipFirstCharOfLastSegment(Files.readString(vaultPath));
        Files.writeString(vaultPath, tampered);

        assertThrows(SecurityException.class, () -> vaultService.importVault(
                vaultPath.toFile(), "VaultPass456".toCharArray(), "heidi2",
                "HeidiNew789".toCharArray()));
        assertTrue(database.findByUsername("heidi2").isEmpty());
    }

    @Test
    void tamperedHeaderIterationsIsRejected() throws Exception {
        Path vaultPath = exportFixtureVault("ivan", "IvanPass123");
        String tampered = Files.readString(vaultPath)
                .replace(":" + SecurityDefaults.PBKDF2_ITERATIONS + ":", ":600001:");
        Files.writeString(vaultPath, tampered);

        assertThrows(SecurityException.class, () -> vaultService.importVault(
                vaultPath.toFile(), "VaultPass456".toCharArray(), "ivan2",
                "IvanNew789".toCharArray()));
    }

    @Test
    void tamperedUsernameSegmentIsRejected() throws Exception {
        Path vaultPath = exportFixtureVault("judy", "JudyPass123");
        String[] parts = Files.readString(vaultPath).trim().split(":", -1);
        String usernameField = parts[4];
        parts[4] = (usernameField.charAt(0) == 'A' ? 'B' : 'A') + usernameField.substring(1);
        Files.writeString(vaultPath, String.join(":", parts));

        assertThrows(SecurityException.class, () -> vaultService.importVault(
                vaultPath.toFile(), "VaultPass456".toCharArray(), "judy2",
                "JudyNew789".toCharArray()));
    }

    @Test
    void duplicateTargetUsernameIsRejectedAndExistingUserUntouched() throws Exception {
        Fixture fixture = createUser("karl", "KarlPass123", LOW_ITERATIONS, true);
        User before = database.findById(fixture.user().getId()).orElseThrow();
        Path vaultPath = tempDir.resolve("karl.vault");
        vaultService.exportVault(fixture.user().getId(), "KarlPass123".toCharArray(),
                "VaultPass456".toCharArray(), vaultPath.toFile());

        assertThrows(IllegalArgumentException.class, () -> vaultService.importVault(
                vaultPath.toFile(), "VaultPass456".toCharArray(), "karl",
                "KarlNew789".toCharArray()));

        User after = database.findByUsername("karl").orElseThrow();
        assertEquals(before.getPasswordHash(), after.getPasswordHash());
        assertEquals(before.getSalt(), after.getSalt());
        assertEquals(before.getEncryptedFileKey(), after.getEncryptedFileKey());
    }

    @Test
    void malformedVaultFilesAreRejected() throws Exception {
        Path garbage = tempDir.resolve("garbage.vault");
        Files.writeString(garbage, "this is not a vault");
        assertThrows(IllegalArgumentException.class, () -> vaultService.importVault(
                garbage.toFile(), "VaultPass456".toCharArray(), "mallory",
                "Mallory789".toCharArray()));

        Path valid = exportFixtureVault("laura", "LauraPass123");
        String container = Files.readString(valid);
        Path truncated = tempDir.resolve("truncated.vault");
        Files.writeString(truncated, container.substring(0, container.lastIndexOf(':')));
        assertThrows(IllegalArgumentException.class, () -> vaultService.importVault(
                truncated.toFile(), "VaultPass456".toCharArray(), "laura2",
                "LauraNew789".toCharArray()));

        Path badIterations = tempDir.resolve("baditer.vault");
        Files.writeString(badIterations, container.replace(":" + SecurityDefaults.PBKDF2_ITERATIONS + ":", ":abc:"));
        assertThrows(IllegalArgumentException.class, () -> vaultService.importVault(
                badIterations.toFile(), "VaultPass456".toCharArray(), "laura2",
                "LauraNew789".toCharArray()));

        assertTrue(database.findByUsername("mallory").isEmpty());
        assertTrue(database.findByUsername("laura2").isEmpty());
    }

    @Test
    void weakNewAccountPasswordOnImportIsRejected() throws Exception {
        Path vaultPath = exportFixtureVault("mike", "MikePass123");

        assertThrows(IllegalArgumentException.class, () -> vaultService.importVault(
                vaultPath.toFile(), "VaultPass456".toCharArray(), "mike2",
                "weak".toCharArray()));
        assertTrue(database.findByUsername("mike2").isEmpty());
    }

    @Test
    void missingVaultFileIsRejected() {
        Path missing = tempDir.resolve("does-not-exist.vault");
        assertThrows(Exception.class, () -> vaultService.importVault(
                missing.toFile(), "VaultPass456".toCharArray(), "nobody",
                "Nobody789".toCharArray()));
    }

    private Path exportFixtureVault(String username, String password) throws Exception {
        Fixture fixture = createUser(username, password, LOW_ITERATIONS, true);
        Path vaultPath = tempDir.resolve(username + ".vault");
        vaultService.exportVault(fixture.user().getId(), password.toCharArray(),
                "VaultPass456".toCharArray(), vaultPath.toFile());
        return vaultPath;
    }

    private void assertNoTemporaryFilesLeftBehind() throws Exception {
        try (var stream = Files.list(tempDir)) {
            assertEquals(0, stream.filter(path -> path.getFileName().toString().endsWith(".tmp")).count(),
                    "Atomic vault writes must not leave temp files behind");
        }
    }

    private void openFreshDatabase() {
        database = new Database();
        cryptoService = new CryptoService();
        userService = new UserService(database, cryptoService);
        vaultService = new VaultService(database, cryptoService);
    }

    private byte[] unwrapWithAad(String wrapped, SecretKey masterKey, byte[] aad) throws Exception {
        return cryptoService.decryptWithMasterKey(wrapped, masterKey, aad);
    }

    private static KeyPair toKeyPair(byte[] publicBytes, byte[] privateBytes) throws Exception {
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        PublicKey publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(publicBytes));
        PrivateKey privateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(privateBytes));
        return new KeyPair(publicKey, privateKey);
    }

    private static String flipFirstCharOfLastSegment(String container) {
        int lastColon = container.trim().lastIndexOf(':');
        String head = container.substring(0, lastColon + 1);
        String tail = container.substring(lastColon + 1).trim();
        char replacement = tail.charAt(0) == 'A' ? 'B' : 'A';
        return head + replacement + tail.substring(1);
    }

    private Fixture createUser(String username, String password, int iterations, boolean aadWrapped)
            throws Exception {
        String salt = cryptoService.generateSalt();
        SecretKey masterKey = cryptoService.deriveMasterKey(password.toCharArray(), salt, iterations);

        SecretKey aesKey = cryptoService.generateAESKey();
        KeyPair rsaKeyPair = cryptoService.generateRSAKeyPair();
        SecretKey blowfishKey = cryptoService.generateBlowfishKey();
        SecretKey fileKey = new FileEncryptionService().generateFileEncryptionKey();

        byte[] aesBytes = aesKey.getEncoded();
        byte[] rsaPublicBytes = rsaKeyPair.getPublic().getEncoded();
        byte[] rsaPrivateBytes = rsaKeyPair.getPrivate().getEncoded();
        byte[] blowfishBytes = blowfishKey.getEncoded();
        byte[] fileBytes = fileKey.getEncoded();

        String hash = BCrypt.hashpw(password, BCrypt.gensalt());
        User user = new User(0, username, hash, salt);
        user.setEncryptedAESKey(wrap(aesBytes, masterKey, aadWrapped ? KeyWrapContext.aesKey(username) : null));
        user.setEncryptedRSAPublicKey(wrap(rsaPublicBytes, masterKey,
                aadWrapped ? KeyWrapContext.rsaPublicKey(username) : null));
        user.setEncryptedRSAPrivateKey(wrap(rsaPrivateBytes, masterKey,
                aadWrapped ? KeyWrapContext.rsaPrivateKey(username) : null));
        user.setEncryptedBlowfishKey(wrap(blowfishBytes, masterKey,
                aadWrapped ? KeyWrapContext.blowfishKey(username) : null));
        user.setEncryptedFileKey(wrap(fileBytes, masterKey,
                aadWrapped ? KeyWrapContext.fileKey(username) : null));
        user.setIterations(iterations);

        User saved = database.save(user);
        CryptoService.clearKeyMaterial(masterKey);
        return new Fixture(saved, aesBytes, rsaPublicBytes, rsaPrivateBytes, blowfishBytes, fileBytes);
    }

    private String wrap(byte[] rawKey, SecretKey masterKey, byte[] aad) {
        return aad == null
                ? cryptoService.encryptWithMasterKey(rawKey, masterKey)
                : cryptoService.encryptWithMasterKey(rawKey, masterKey, aad);
    }

    private void deleteDbFile() {
        File file = new File(DB_FILE);
        if (file.exists()) {
            assertTrue(file.delete(), "Failed to delete " + DB_FILE);
        }
    }

    private record Fixture(User user, byte[] aesKeyBytes, byte[] rsaPublicBytes,
                           byte[] rsaPrivateBytes, byte[] blowfishKeyBytes, byte[] fileKeyBytes) {
    }
}
