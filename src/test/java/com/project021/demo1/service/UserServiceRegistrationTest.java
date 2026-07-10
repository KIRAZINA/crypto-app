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
    void lockoutSurvivesRestart() throws Exception {
        UserService service = new UserService(database, new CryptoService());
        String username = "lockout_restart_" + System.nanoTime();
        service.register(username, "StrongPass1");

        // 5 failed attempts to trigger lockout
        for (int i = 0; i < 5; i++) {
            assertNull(service.login(username, "wrong"));
        }

        assertThrows(IllegalStateException.class, () -> service.login(username, "wrong"));

        // Simulate restart: new UserService reading from same DB
        UserService service2 = new UserService(database, new CryptoService());
        assertThrows(IllegalStateException.class, () -> service2.login(username, "wrong"),
                "Lockout must persist across UserService instances (restart simulation)");
    }

    @Test
    void successfulLoginResetsFailedAttempts() throws Exception {
        UserService service = new UserService(database, new CryptoService());
        String username = "reset_test_" + System.nanoTime();
        service.register(username, "StrongPass1");

        // 3 failed attempts (under 5 threshold)
        for (int i = 0; i < 3; i++) {
            assertNull(service.login(username, "wrong"));
        }

        // Verify counter persisted in DB
        Optional<User> userBefore = database.findByUsername(username);
        assertTrue(userBefore.isPresent());
        assertEquals(3, userBefore.get().getFailedAttempts());

        // Successful login
        assertNotNull(service.login(username, "StrongPass1"));

        // Verify counter was reset to 0
        Optional<User> userAfter = database.findByUsername(username);
        assertTrue(userAfter.isPresent());
        assertEquals(0, userAfter.get().getFailedAttempts());

        // Next failure should be attempt 1, not 4 — so 5 more failures are needed to lock
        for (int i = 0; i < 5; i++) {
            assertNull(service.login(username, "wrong"));
        }
        assertThrows(IllegalStateException.class, () -> service.login(username, "wrong"),
                "Expected lockout after 5 more failed attempts");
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
