package com.project021.demo1.database;

import java.io.File;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.project021.demo1.model.User;

class DatabaseCredentialsTest {

    private static final String DB_FILE = "test_crypto.db";

    private Database database;

    @BeforeEach
    void setUp() {
        deleteDbFile();
        database = new Database();
    }

    @AfterEach
    void tearDown() {
        database.close();
        deleteDbFile();
    }

    @Test
    void findByIdReturnsPersistedUser() throws Exception {
        User saved = insertUser("find-by-id");

        User found = database.findById(saved.getId()).orElseThrow();

        assertEquals(saved.getId(), found.getId());
        assertEquals("find-by-id", found.getUsername());
        assertEquals("hash", found.getPasswordHash());
        assertEquals("salt", found.getSalt());
        assertEquals("enc-aes", found.getEncryptedAESKey());
        assertEquals("enc-file", found.getEncryptedFileKey());
        assertEquals(1234, found.getIterations());
    }

    @Test
    void findByIdReturnsEmptyForMissingUser() {
        assertTrue(database.findById(999_999).isEmpty());
    }

    @Test
    void updateCredentialsAndKeysPersistsInsideTransaction() throws Exception {
        User saved = insertUser("update-creds");
        User updated = replacement(saved);

        database.executeInTransaction(connection -> {
            database.updateCredentialsAndKeys(connection, updated);
            return null;
        });

        User found = database.findById(saved.getId()).orElseThrow();
        assertEquals("new-hash", found.getPasswordHash());
        assertEquals("new-salt", found.getSalt());
        assertEquals(600000, found.getIterations());
        assertEquals("new-aes", found.getEncryptedAESKey());
        assertEquals("new-rsa-pub", found.getEncryptedRSAPublicKey());
        assertEquals("new-rsa-priv", found.getEncryptedRSAPrivateKey());
        assertEquals("new-blowfish", found.getEncryptedBlowfishKey());
        assertEquals("new-file", found.getEncryptedFileKey());
    }

    @Test
    void updateCredentialsAndKeysRollsBackWhenTransactionCallbackThrows() throws Exception {
        User saved = insertUser("rollback-creds");
        User updated = replacement(saved);

        assertThrows(IllegalStateException.class, () -> database.executeInTransaction(connection -> {
            database.updateCredentialsAndKeys(connection, updated);
            throw new IllegalStateException("boom");
        }));

        User found = database.findById(saved.getId()).orElseThrow();
        assertEquals("hash", found.getPasswordHash());
        assertEquals("salt", found.getSalt());
        assertEquals(1234, found.getIterations());
        assertEquals("enc-aes", found.getEncryptedAESKey());
        assertEquals("enc-file", found.getEncryptedFileKey());
    }

    private User insertUser(String username) throws Exception {
        User user = new User(0, username, "hash", "salt");
        user.setEncryptedAESKey("enc-aes");
        user.setEncryptedRSAPublicKey("enc-rsa-pub");
        user.setEncryptedRSAPrivateKey("enc-rsa-priv");
        user.setEncryptedBlowfishKey("enc-blowfish");
        user.setEncryptedFileKey("enc-file");
        user.setIterations(1234);
        return database.save(user);
    }

    private User replacement(User original) {
        User updated = new User(original.getId(), original.getUsername(), "new-hash", "new-salt");
        updated.setEncryptedAESKey("new-aes");
        updated.setEncryptedRSAPublicKey("new-rsa-pub");
        updated.setEncryptedRSAPrivateKey("new-rsa-priv");
        updated.setEncryptedBlowfishKey("new-blowfish");
        updated.setEncryptedFileKey("new-file");
        updated.setIterations(600000);
        return updated;
    }

    private void deleteDbFile() {
        File file = new File(DB_FILE);
        if (file.exists()) {
            file.delete();
        }
    }
}
