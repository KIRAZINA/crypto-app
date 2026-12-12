package com.project021.demo1.database;

import java.io.File;
import java.sql.PreparedStatement;
import java.sql.SQLException;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DatabaseTransactionTest {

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
    void commitPersistsChanges() {
        database.executeInTransaction(connection -> {
            insertUser(connection, "tx-commit");
            return null;
        });

        assertTrue(database.findByUsername("tx-commit").isPresent());
    }

    @Test
    void rollbackDiscardsChangesOnRuntimeException() {
        assertThrows(IllegalStateException.class, () -> database.executeInTransaction(connection -> {
            insertUser(connection, "tx-runtime-rollback");
            throw new IllegalStateException("boom");
        }));

        assertTrue(database.findByUsername("tx-runtime-rollback").isEmpty());
    }

    @Test
    void rollbackDiscardsChangesAndWrapsCheckedException() {
        RuntimeException thrown = assertThrows(RuntimeException.class,
                () -> database.executeInTransaction(connection -> {
                    insertUser(connection, "tx-checked-rollback");
                    throw new SQLException("simulated failure");
                }));

        assertInstanceOf(SQLException.class, thrown.getCause());
        assertTrue(database.findByUsername("tx-checked-rollback").isEmpty());
    }

    @Test
    void transactionHelperKeepsPooledConnectionUsable() {
        database.executeInTransaction(connection -> {
            insertUser(connection, "tx-first");
            return null;
        });
        database.executeInTransaction(connection -> {
            insertUser(connection, "tx-second");
            return null;
        });

        assertEquals(2, countUsers());
    }

    private void insertUser(java.sql.Connection connection, String username) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "INSERT INTO users(username, password_hash, salt) VALUES(?, ?, ?)")) {
            statement.setString(1, username);
            statement.setString(2, "hash");
            statement.setString(3, "salt");
            statement.executeUpdate();
        }
    }

    private int countUsers() {
        return database.executeInTransaction(connection -> {
            try (PreparedStatement statement = connection.prepareStatement("SELECT COUNT(*) FROM users");
                 var rs = statement.executeQuery()) {
                return rs.next() ? rs.getInt(1) : 0;
            }
        });
    }

    private void deleteDbFile() {
        File file = new File(DB_FILE);
        if (file.exists()) {
            file.delete();
        }
    }
}
