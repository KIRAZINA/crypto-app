package com.project021.demo1.database;

import java.io.File;
import java.time.LocalDateTime;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.project021.demo1.model.EncryptedFile;
import com.project021.demo1.model.User;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DatabasePaginationTest {

    private static final String DB_FILE = "test_crypto.db";

    private Database database;
    private int userId;

    @BeforeEach
    void setUp() throws Exception {
        deleteDbFile();
        database = new Database();
        userId = database.save(new User(0, "page-user", "hash", "salt")).getId();

        for (int i = 0; i < 5; i++) {
            database.saveEncryptedFile(new EncryptedFile(0, userId, "file-" + i,
                    "/tmp/file-" + i, "AES-256-GCM", 100 + i,
                    LocalDateTime.of(2026, 1, 1, 10, i)));
        }
    }

    @AfterEach
    void tearDown() {
        database.close();
        deleteDbFile();
    }

    @Test
    void paginationReturnsNewestFirstWithLimitAndOffset() {
        List<EncryptedFile> firstPage = database.getEncryptedFilesByUserId(userId, 2, 0);
        List<EncryptedFile> secondPage = database.getEncryptedFilesByUserId(userId, 2, 2);
        List<EncryptedFile> thirdPage = database.getEncryptedFilesByUserId(userId, 2, 4);

        assertEquals(2, firstPage.size());
        assertEquals("file-4", firstPage.get(0).getOriginalFileName());
        assertEquals("file-3", firstPage.get(1).getOriginalFileName());

        assertEquals(2, secondPage.size());
        assertEquals("file-2", secondPage.get(0).getOriginalFileName());
        assertEquals("file-1", secondPage.get(1).getOriginalFileName());

        assertEquals(1, thirdPage.size());
        assertEquals("file-0", thirdPage.get(0).getOriginalFileName());
    }

    @Test
    void countMatchesOwnedRowsAndConvenienceQueryReturnsAll() {
        assertEquals(5, database.countEncryptedFilesByUserId(userId));
        assertEquals(5, database.getEncryptedFilesByUserId(userId).size());
    }

    @Test
    void invalidPaginationArgumentsAreRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> database.getEncryptedFilesByUserId(userId, 0, 0));
        assertThrows(IllegalArgumentException.class,
                () -> database.getEncryptedFilesByUserId(userId, 10, -1));
    }

    @Test
    void deletionIsScopedToOwningUser() throws Exception {
        int otherUserId = database.save(new User(0, "other-user", "hash", "salt")).getId();
        EncryptedFile otherFile = database.saveEncryptedFile(
                new EncryptedFile(0, otherUserId, "other.txt", "/tmp/other", "AES", 10,
                        LocalDateTime.of(2026, 1, 2, 10, 0)));

        EncryptedFile ownedFile = database.getEncryptedFilesByUserId(userId, 1, 0).get(0);

        assertFalse(database.deleteEncryptedFile(ownedFile.getId(), otherUserId),
                "another user must not be able to delete the row");
        assertEquals(5, database.countEncryptedFilesByUserId(userId));

        assertTrue(database.deleteEncryptedFile(ownedFile.getId(), userId));
        assertEquals(4, database.countEncryptedFilesByUserId(userId));
        assertEquals(1, database.countEncryptedFilesByUserId(otherUserId));

        assertTrue(database.deleteEncryptedFile(otherFile.getId(), otherUserId));
    }

    private void deleteDbFile() {
        File file = new File(DB_FILE);
        if (file.exists()) {
            file.delete();
        }
    }
}
