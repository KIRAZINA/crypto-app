package com.project021.demo1.database;

import com.project021.demo1.model.User;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.sql.SQLException;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class DatabaseTest {

    private Database database;
    private static final String DB_FILE = "test_crypto.db";

    @BeforeEach
    void setUp() {
        // Ensure clean state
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
    void testSaveAndFindUser() throws SQLException {
        User user = new User(0, "testdb", "hash", "salt");
        User saved = database.save(user);
        
        assertNotNull(saved);
        assertTrue(saved.getId() > 0);
        
        Optional<User> found = database.findByUsername("testdb");
        assertTrue(found.isPresent());
        assertEquals(saved.getId(), found.get().getId());
    }

    @Test
    void testUpdateKeys() throws SQLException {
        User user = new User(0, "keyuser", "hash", "salt");
        User saved = database.save(user);
        
        saved.setEncryptedAESKey("aes");
        saved.setEncryptedRSAPublicKey("pub");
        saved.setEncryptedRSAPrivateKey("priv");
        saved.setEncryptedBlowfishKey("blow");
        
        database.updateKeys(saved);
        
        Optional<User> found = database.findByUsername("keyuser");
        assertTrue(found.isPresent());
        assertEquals("aes", found.get().getEncryptedAESKey());
        assertEquals("pub", found.get().getEncryptedRSAPublicKey());
    }
    
    @Test
    void testDuplicateUsername() throws SQLException {
        User user1 = new User(0, "dup", "hash", "salt");
        database.save(user1);
        
        User user2 = new User(0, "dup", "hash2", "salt2");
        assertThrows(RuntimeException.class, () -> database.save(user2));
    }
}
