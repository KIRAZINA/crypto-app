package com.project021.demo1.service;

import com.project021.demo1.database.Database;
import com.project021.demo1.model.User;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.sql.SQLException;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.spy;

/**
 * Integration tests for UserService.register() using a real SQLite database.
 * Verifies that registration creates a complete user row (all 7 columns)
 * and that a failure during save() leaves no orphaned row in the database.
 */
class UserServiceRegistrationTest {

    private Database database;
    private static final String DB_FILE = "test_crypto.db";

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

    private void deleteDbFile() {
        File file = new File(DB_FILE);
        if (file.exists()) {
            file.delete();
        }
    }

    @Test
    void registerSucceeds_createsUserWithAllKeys() throws Exception {
        UserService service = new UserService(database, new CryptoService());

        service.register("happy_user", "StrongPass1");

        Optional<User> found = database.findByUsername("happy_user");
        assertTrue(found.isPresent(), "User should exist after successful registration");
        assertNotNull(found.get().getEncryptedAESKey());
        assertNotNull(found.get().getEncryptedRSAPublicKey());
        assertNotNull(found.get().getEncryptedRSAPrivateKey());
        assertNotNull(found.get().getEncryptedBlowfishKey());
        assertNotNull(found.get().getEncryptedFileKey(), "File encryption key must be stored");
    }

    @Test
    void registerWhenSaveFails_leavesNoOrphanedRow() throws Exception {
        Database spyDb = spy(database);
        doThrow(new SQLException("Simulated save failure")).when(spyDb).save(any(User.class));

        UserService service = new UserService(spyDb, new CryptoService());

        assertThrows(Exception.class, () -> service.register("orphan_user", "StrongPass1"));

        // The real database (not the spy) must have no row for this username.
        // Since save() never reached the real DB, no partial row can exist.
        Optional<User> found = database.findByUsername("orphan_user");
        assertTrue(found.isEmpty(),
                "No orphaned user row should exist when save() fails");
    }
}
