package com.project021.demo1.service;

import java.io.File;
import java.security.KeyPair;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;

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
import org.mindrot.jbcrypt.BCrypt;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.spy;

import com.project021.demo1.database.Database;
import com.project021.demo1.model.User;
import com.project021.demo1.utils.KeyWrapContext;
import com.project021.demo1.utils.SecurityDefaults;

class UserServicePasswordChangeTest {

    private static final String DB_FILE = "test_crypto.db";
    private static final int LOW_ITERATIONS = 1000;

    private Database database;
    private CryptoService cryptoService;
    private UserService userService;

    @BeforeEach
    void setUp() {
        deleteDbFile();
        database = new Database();
        cryptoService = new CryptoService();
        userService = new UserService(database, cryptoService);
    }

    @AfterEach
    void tearDown() {
        database.close();
        deleteDbFile();
    }

    @Test
    void successfulChangeRotatesSaltHashIterationsAndAadWrappedKeys() throws Exception {
        Fixture fixture = createUser("rotate-user", "OldPass123", LOW_ITERATIONS, true);
        User before = database.findById(fixture.userId()).orElseThrow();

        UserService.PasswordChangeResult result =
                userService.changePassword(fixture.userId(), "OldPass123", "NewPass456");

        User updated = result.user();
        assertEquals(fixture.userId(), updated.getId());
        assertEquals("rotate-user", updated.getUsername());
        assertNotEquals(before.getSalt(), updated.getSalt());
        assertEquals(SecurityDefaults.PBKDF2_ITERATIONS, updated.getIterations());
        assertNotEquals(before.getPasswordHash(), updated.getPasswordHash());
        assertTrue(BCrypt.checkpw("NewPass456", updated.getPasswordHash()));
        assertFalse(BCrypt.checkpw("OldPass123", updated.getPasswordHash()));

        SecretKey expectedNewMaster = cryptoService.deriveMasterKey(
                "NewPass456".toCharArray(), updated.getSalt(), SecurityDefaults.PBKDF2_ITERATIONS);
        assertArrayEquals(expectedNewMaster.getEncoded(), result.newMasterKey().getEncoded());
        cryptoService.clearKey(expectedNewMaster);

        assertAllKeysUnwrapWithAad(updated, result.newMasterKey(), fixture);
        assertNotEquals(before.getEncryptedAESKey(), updated.getEncryptedAESKey());
        assertNotEquals(before.getEncryptedFileKey(), updated.getEncryptedFileKey());

        SecretKey oldMaster = cryptoService.deriveMasterKey(
                "OldPass123".toCharArray(), before.getSalt(), LOW_ITERATIONS);
        assertThrows(AEADBadTagException.class, () -> cryptoService.decryptWithMasterKey(
                updated.getEncryptedAESKey(), oldMaster, KeyWrapContext.aesKey("rotate-user")));
        cryptoService.clearKey(oldMaster);

        User persisted = database.findById(fixture.userId()).orElseThrow();
        assertEquals(updated.getSalt(), persisted.getSalt());
        assertEquals(updated.getPasswordHash(), persisted.getPasswordHash());
        assertEquals(updated.getIterations(), persisted.getIterations());
        assertEquals(updated.getEncryptedAESKey(), persisted.getEncryptedAESKey());
        assertEquals(updated.getEncryptedRSAPublicKey(), persisted.getEncryptedRSAPublicKey());
        assertEquals(updated.getEncryptedRSAPrivateKey(), persisted.getEncryptedRSAPrivateKey());
        assertEquals(updated.getEncryptedBlowfishKey(), persisted.getEncryptedBlowfishKey());
        assertEquals(updated.getEncryptedFileKey(), persisted.getEncryptedFileKey());

        assertNotNull(userService.login("rotate-user", "NewPass456"));
        assertNull(userService.login("rotate-user", "OldPass123"));

        cryptoService.clearKey(result.newMasterKey());
    }

    @Test
    void legacyKeysWithoutAadAreUpgradedToAadWrappedKeys() throws Exception {
        Fixture fixture = createUser("legacy-user", "Legacy123", LOW_ITERATIONS, false);

        SecretKey oldMaster = cryptoService.deriveMasterKey(
                "Legacy123".toCharArray(), fixture.salt(), LOW_ITERATIONS);
        assertArrayEquals(fixture.aesKeyBytes(), cryptoService.decryptWithMasterKey(
                fixture.user().getEncryptedAESKey(), oldMaster));
        cryptoService.clearKey(oldMaster);

        UserService.PasswordChangeResult result =
                userService.changePassword(fixture.userId(), "Legacy123", "Upgraded456");

        assertAllKeysUnwrapWithAad(result.user(), result.newMasterKey(), fixture);
        assertThrows(AEADBadTagException.class, () -> cryptoService.decryptWithMasterKey(
                result.user().getEncryptedAESKey(), result.newMasterKey()));
        assertThrows(AEADBadTagException.class, () -> cryptoService.decryptWithMasterKey(
                result.user().getEncryptedFileKey(), result.newMasterKey()));

        cryptoService.clearKey(result.newMasterKey());
    }

    @Test
    void wrongCurrentPasswordIsRejectedAndDatabaseIsUntouched() throws Exception {
        Fixture fixture = createUser("wrong-current", "Correct123", LOW_ITERATIONS, true);
        User before = database.findById(fixture.userId()).orElseThrow();

        assertThrows(SecurityException.class,
                () -> userService.changePassword(fixture.userId(), "WrongPass1", "BrandNew123"));

        assertRowUnchanged(fixture.userId(), before);
    }

    @Test
    void weakNewPasswordIsRejectedAndDatabaseIsUntouched() throws Exception {
        Fixture fixture = createUser("weak-new", "Strong123", LOW_ITERATIONS, true);
        User before = database.findById(fixture.userId()).orElseThrow();

        assertThrows(IllegalArgumentException.class,
                () -> userService.changePassword(fixture.userId(), "Strong123", "short1"));
        assertThrows(IllegalArgumentException.class,
                () -> userService.changePassword(fixture.userId(), "Strong123", "onlyletters"));
        assertThrows(IllegalArgumentException.class,
                () -> userService.changePassword(fixture.userId(), "Strong123", "12345678"));

        assertRowUnchanged(fixture.userId(), before);
    }

    @Test
    void identicalNewPasswordIsRejectedAndDatabaseIsUntouched() throws Exception {
        Fixture fixture = createUser("same-new", "SamePass123", LOW_ITERATIONS, true);
        User before = database.findById(fixture.userId()).orElseThrow();

        assertThrows(IllegalArgumentException.class,
                () -> userService.changePassword(fixture.userId(), "SamePass123", "SamePass123"));

        assertRowUnchanged(fixture.userId(), before);
    }

    @Test
    void emptyAndNullPasswordsAreRejected() throws Exception {
        Fixture fixture = createUser("empty-new", "Strong123", LOW_ITERATIONS, true);

        assertThrows(IllegalArgumentException.class,
                () -> userService.changePassword(fixture.userId(), "", "BrandNew123"));
        assertThrows(IllegalArgumentException.class,
                () -> userService.changePassword(fixture.userId(), "Strong123", ""));
        assertThrows(IllegalArgumentException.class,
                () -> userService.changePassword(fixture.userId(), null, "BrandNew123"));
        assertThrows(IllegalArgumentException.class,
                () -> userService.changePassword(fixture.userId(), "Strong123", null));
        assertThrows(IllegalArgumentException.class,
                () -> userService.changePassword(0, "Strong123", "BrandNew123"));
    }

    @Test
    void unknownUserIsRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> userService.changePassword(999_999, "Strong123", "BrandNew123"));
    }

    @Test
    void databaseFailureMidTransactionRollsBackCredentials() throws Exception {
        Fixture fixture = createUser("rollback-user", "Strong123", LOW_ITERATIONS, true);
        User before = database.findById(fixture.userId()).orElseThrow();

        Database spyDatabase = spy(database);
        doAnswer(invocation -> {
            Connection connection = invocation.getArgument(0);
            User attempted = invocation.getArgument(1);
            try (PreparedStatement statement = connection.prepareStatement(
                    "UPDATE users SET password_hash = 'partial-failure', salt = 'partial' WHERE id = ?")) {
                statement.setInt(1, attempted.getId());
                statement.executeUpdate();
            }
            throw new SQLException("simulated mid-transaction failure");
        }).when(spyDatabase).updateCredentialsAndKeys(any(Connection.class), any(User.class));

        UserService spyUserService = new UserService(spyDatabase, cryptoService);
        assertThrows(RuntimeException.class,
                () -> spyUserService.changePassword(fixture.userId(), "Strong123", "BrandNew123"));

        assertRowUnchanged(fixture.userId(), before);
    }

    @Test
    void stringOverloadLeavesCallerCharArrayUntouchedAndSucceedsViaCharArrayOverload() throws Exception {
        Fixture fixture = createUser("char-user", "Strong123", LOW_ITERATIONS, true);

        char[] current = "Strong123".toCharArray();
        char[] replacement = "BrandNew123".toCharArray();
        UserService.PasswordChangeResult result =
                userService.changePassword(fixture.userId(), current, replacement);

        assertEquals("Strong123", new String(current));
        assertEquals("BrandNew123", new String(replacement));
        assertNotNull(result.newMasterKey());
        cryptoService.clearKey(result.newMasterKey());
    }

    private void assertAllKeysUnwrapWithAad(User user, SecretKey masterKey, Fixture fixture) throws Exception {
        String username = user.getUsername();
        assertArrayEquals(fixture.aesKeyBytes(), cryptoService.decryptWithMasterKey(
                user.getEncryptedAESKey(), masterKey, KeyWrapContext.aesKey(username)));
        assertArrayEquals(fixture.rsaPublicBytes(), cryptoService.decryptWithMasterKey(
                user.getEncryptedRSAPublicKey(), masterKey, KeyWrapContext.rsaPublicKey(username)));
        assertArrayEquals(fixture.rsaPrivateBytes(), cryptoService.decryptWithMasterKey(
                user.getEncryptedRSAPrivateKey(), masterKey, KeyWrapContext.rsaPrivateKey(username)));
        assertArrayEquals(fixture.blowfishKeyBytes(), cryptoService.decryptWithMasterKey(
                user.getEncryptedBlowfishKey(), masterKey, KeyWrapContext.blowfishKey(username)));
        assertArrayEquals(fixture.fileKeyBytes(), cryptoService.decryptWithMasterKey(
                user.getEncryptedFileKey(), masterKey, KeyWrapContext.fileKey(username)));
    }

    private void assertRowUnchanged(int userId, User before) {
        User after = database.findById(userId).orElseThrow();
        assertEquals(before.getPasswordHash(), after.getPasswordHash());
        assertEquals(before.getSalt(), after.getSalt());
        assertEquals(before.getIterations(), after.getIterations());
        assertEquals(before.getEncryptedAESKey(), after.getEncryptedAESKey());
        assertEquals(before.getEncryptedRSAPublicKey(), after.getEncryptedRSAPublicKey());
        assertEquals(before.getEncryptedRSAPrivateKey(), after.getEncryptedRSAPrivateKey());
        assertEquals(before.getEncryptedBlowfishKey(), after.getEncryptedBlowfishKey());
        assertEquals(before.getEncryptedFileKey(), after.getEncryptedFileKey());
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
        user.setEncryptedAESKey(wrap(aesBytes, masterKey,
                aadWrapped ? KeyWrapContext.aesKey(username) : null));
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
        cryptoService.clearKey(masterKey);
        return new Fixture(saved.getId(), saved, salt, aesBytes, rsaPublicBytes,
                rsaPrivateBytes, blowfishBytes, fileBytes);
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

    private record Fixture(int userId, User user, String salt, byte[] aesKeyBytes,
                           byte[] rsaPublicBytes, byte[] rsaPrivateBytes,
                           byte[] blowfishKeyBytes, byte[] fileKeyBytes) {
    }
}
