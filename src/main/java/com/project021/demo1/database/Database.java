package com.project021.demo1.database;

import java.io.InputStream;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Properties;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.project021.demo1.model.EncryptedFile;
import com.project021.demo1.model.User;
import com.project021.demo1.utils.SecurityDefaults;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;

public class Database {
    private static final Logger logger = LoggerFactory.getLogger(Database.class);
    private static final int SUPPORTED_SCHEMA_VERSION = 1;

    private final HikariDataSource dataSource;
    private final int schemaVersion;

    public Database() {
        try {
            Properties prop = loadDatabaseProperties();
            this.schemaVersion = parseSchemaVersion(prop);

            HikariConfig config = new HikariConfig();
            config.setJdbcUrl(prop.getProperty("db.url", "jdbc:sqlite:crypto.db"));
            config.setDriverClassName(prop.getProperty("db.driver", "org.sqlite.JDBC"));
            config.setMaximumPoolSize(10);
            config.setPoolName("CryptoAppPool");

            this.dataSource = new HikariDataSource(config);
            initializeDatabase();
            logger.info("Database ready (configured schema version: {})", schemaVersion);
        } catch (Exception e) {
            logger.error("Database initialization failed", e);
            throw new RuntimeException("Database initialization error", e);
        }
    }

    private static int parseSchemaVersion(Properties prop) {
        String raw = prop.getProperty("db.schema.version", "1");
        try {
            int version = Integer.parseInt(raw.trim());
            if (version < 1) {
                logger.warn("Invalid db.schema.version '{}': must be >= 1. Using 1.", raw);
                return 1;
            }
            if (version > SUPPORTED_SCHEMA_VERSION) {
                logger.warn("Configured db.schema.version {} is newer than the supported version {}. " +
                        "Proceeding without migrations.", version, SUPPORTED_SCHEMA_VERSION);
            }
            return version;
        } catch (NumberFormatException e) {
            logger.warn("Invalid db.schema.version '{}': expecting an integer. Using 1.", raw);
            return 1;
        }
    }

    private Properties loadDatabaseProperties() {
        Properties prop = new Properties();
        InputStream input = Database.class.getResourceAsStream("/com/project021/demo1/database.properties");

        if (input == null) {
            logger.warn("database.properties not found, using defaults (jdbc:sqlite:crypto.db)");
            prop.setProperty("db.driver", "org.sqlite.JDBC");
            prop.setProperty("db.url", "jdbc:sqlite:crypto.db");
            prop.setProperty("db.schema.version", "1");
        } else {
            try {
                prop.load(input);
                input.close();
            } catch (Exception e) {
                logger.warn("Failed to load database.properties, using defaults", e);
                prop.setProperty("db.driver", "org.sqlite.JDBC");
                prop.setProperty("db.url", "jdbc:sqlite:crypto.db");
                prop.setProperty("db.schema.version", "1");
            }
        }
        return prop;
    }

    private void initializeDatabase() {
        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement()) {

            DatabaseMetaData meta = conn.getMetaData();
            ResultSet tables = meta.getTables(null, null, "users", null);

            if (!tables.next()) {
                stmt.execute("CREATE TABLE users (" +
                        "id INTEGER PRIMARY KEY AUTOINCREMENT," +
                        "username TEXT UNIQUE NOT NULL," +
                        "password_hash TEXT NOT NULL," +
                        "salt TEXT NOT NULL," +
                        "aes_key TEXT," +
                        "rsa_public_key TEXT," +
                        "rsa_private_key TEXT," +
                        "blowfish_key TEXT," +
                        "file_key TEXT," +
                        "failed_attempts INTEGER DEFAULT 0," +
                        "locked_until TEXT," +
                        "iterations INTEGER NOT NULL DEFAULT " + SecurityDefaults.PBKDF2_ITERATIONS + ")");
                logger.info("Created users table");
            } else {
                ResultSet columns = meta.getColumns(null, null, "users", "salt");
                if (!columns.next()) {
                    stmt.execute("ALTER TABLE users ADD COLUMN salt TEXT DEFAULT ''");
                    logger.info("Added salt column to users table");
                }
            }

            // Add file_key column if migrating from older schema
            ResultSet fileKeyCol = meta.getColumns(null, null, "users", "file_key");
            if (!fileKeyCol.next()) {
                stmt.execute("ALTER TABLE users ADD COLUMN file_key TEXT");
                logger.info("Added file_key column to users table");
            }

            // Add failed_attempts column if migrating from older schema
            ResultSet failedAttemptsCol = meta.getColumns(null, null, "users", "failed_attempts");
            if (!failedAttemptsCol.next()) {
                stmt.execute("ALTER TABLE users ADD COLUMN failed_attempts INTEGER DEFAULT 0");
                logger.info("Added failed_attempts column to users table");
            }

            // Add locked_until column if migrating from older schema
            ResultSet lockedUntilCol = meta.getColumns(null, null, "users", "locked_until");
            if (!lockedUntilCol.next()) {
                stmt.execute("ALTER TABLE users ADD COLUMN locked_until TEXT");
                logger.info("Added locked_until column to users table");
            }

            // Add iterations column if migrating from older schema (default = current SecurityDefaults.PBKDF2_ITERATIONS)
            ResultSet iterationsCol = meta.getColumns(null, null, "users", "iterations");
            if (!iterationsCol.next()) {
                stmt.execute("ALTER TABLE users ADD COLUMN iterations INTEGER NOT NULL DEFAULT " + SecurityDefaults.PBKDF2_ITERATIONS);
                logger.info("Added iterations column to users table");
            }

            // Warn for existing users with below-current iteration counts.
            // Re-wrapping requires the plaintext password, so we cannot reconcile
            // silently — the user must change their password to re-derive at the
            // current default.
            try (PreparedStatement check = conn.prepareStatement(
                    "SELECT COUNT(*) FROM users WHERE iterations < ?")) {
                check.setInt(1, SecurityDefaults.PBKDF2_ITERATIONS);
                try (ResultSet rs = check.executeQuery()) {
                    if (rs.next() && rs.getInt(1) > 0) {
                        logger.warn("{} user(s) have PBKDF2 iteration counts below the current default ({}). " +
                                "Their keys will not be re-wrapped automatically; a password change re-derives them at the current setting.",
                                rs.getInt(1), SecurityDefaults.PBKDF2_ITERATIONS);
                    }
                }
            }

            // Create encrypted_files table if not exists
            tables = meta.getTables(null, null, "encrypted_files", null);
            if (!tables.next()) {
                stmt.execute("CREATE TABLE encrypted_files (" +
                        "id INTEGER PRIMARY KEY AUTOINCREMENT," +
                        "user_id INTEGER NOT NULL," +
                        "original_name TEXT NOT NULL," +
                        "encrypted_path TEXT NOT NULL," +
                        "algorithm TEXT NOT NULL," +
                        "file_size INTEGER NOT NULL," +
                        "created_at TEXT NOT NULL," +
                        "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE)");
                logger.info("Created encrypted_files table");
            }

            // Keep history pagination queries efficient. IF NOT EXISTS makes the
            // statement safe to run on every startup.
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_encrypted_files_user_created " +
                    "ON encrypted_files(user_id, created_at DESC)");
            logger.info("Ensured encrypted_files(user_id, created_at) index");
        } catch (SQLException e) {
            logger.error("Schema initialization failed", e);
            throw new RuntimeException("Table creation error: " + e.getMessage(), e);
        }
    }
    
    public void close() {
        if (dataSource != null && !dataSource.isClosed()) {
            dataSource.close();
        }
    }

    /**
     * Executes {@code callback} inside a single explicit transaction.
     *
     * <p>Auto-commit is disabled before invoking the callback, committed when it
     * returns normally, rolled back when it throws, and the original auto-commit
     * flag is always restored before the connection returns to the pool.</p>
     *
     * @param callback transactional work
     * @param <T>      result type
     * @return the callback's result
     * @throws RuntimeException if the transaction cannot be started, committed,
     *                          rolled back, or the callback throws
     */
    public <T> T executeInTransaction(SqlTransactionCallback<T> callback) {
        if (callback == null) {
            throw new IllegalArgumentException("Transaction callback cannot be null");
        }

        try (Connection conn = dataSource.getConnection()) {
            boolean originalAutoCommit = conn.getAutoCommit();
            conn.setAutoCommit(false);
            try {
                T result = callback.execute(conn);
                conn.commit();
                return result;
            } catch (Exception e) {
                try {
                    conn.rollback();
                } catch (SQLException rollbackError) {
                    e.addSuppressed(rollbackError);
                    logger.warn("Transaction rollback failed", rollbackError);
                }
                if (e instanceof RuntimeException runtimeException) {
                    throw runtimeException;
                }
                throw new RuntimeException("Database transaction failed", e);
            } finally {
                try {
                    conn.setAutoCommit(originalAutoCommit);
                } catch (SQLException restoreError) {
                    logger.warn("Failed to restore auto-commit state", restoreError);
                }
            }
        } catch (SQLException e) {
            throw new RuntimeException("Database transaction failed", e);
        }
    }

    public Optional<User> findByUsername(String username) {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement("SELECT * FROM users WHERE username = ?")) {
            
            pstmt.setString(1, username);
            try (ResultSet rs = pstmt.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapUser(rs));
                }
            }
        } catch (SQLException e) {
            logger.error("Error finding user by username", e);
        }
        return Optional.empty();
    }

    /**
     * Finds a user by primary key using a parameterized query.
     */
    public Optional<User> findById(int userId) {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement("SELECT * FROM users WHERE id = ?")) {

            pstmt.setInt(1, userId);
            try (ResultSet rs = pstmt.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapUser(rs));
                }
            }
        } catch (SQLException e) {
            logger.error("Error finding user by id", e);
        }
        return Optional.empty();
    }

    private static User mapUser(ResultSet rs) throws SQLException {
        User user = new User(
                rs.getInt("id"),
                rs.getString("username"),
                rs.getString("password_hash"),
                rs.getString("salt")
        );
        user.setEncryptedAESKey(rs.getString("aes_key"));
        user.setEncryptedRSAPublicKey(rs.getString("rsa_public_key"));
        user.setEncryptedRSAPrivateKey(rs.getString("rsa_private_key"));
        user.setEncryptedBlowfishKey(rs.getString("blowfish_key"));
        user.setEncryptedFileKey(rs.getString("file_key"));
        user.setFailedAttempts(rs.getInt("failed_attempts"));
        user.setLockedUntil(rs.getString("locked_until"));
        user.setIterations(rs.getInt("iterations"));
        return user;
    }

    /**
     * Updates every credential and wrapped-key column for a user using the
     * supplied transaction-scoped connection.
     *
     * <p>This method deliberately does not open or commit its own transaction.
     * Call it from {@link #executeInTransaction(SqlTransactionCallback)} so the
     * password hash, salt, iteration count, and all five wrapped keys commit or
     * roll back together.</p>
     *
     * @param conn connection with auto-commit disabled
     * @param user user carrying the new values
     * @throws SQLException when the row does not exist or the update fails
     */
    public void updateCredentialsAndKeys(Connection conn, User user) throws SQLException {
        if (conn == null) {
            throw new IllegalArgumentException("Connection cannot be null");
        }
        if (user == null) {
            throw new IllegalArgumentException("User cannot be null");
        }

        try (PreparedStatement pstmt = conn.prepareStatement(
                "UPDATE users SET password_hash = ?, salt = ?, iterations = ?, " +
                        "aes_key = ?, rsa_public_key = ?, rsa_private_key = ?, " +
                        "blowfish_key = ?, file_key = ? WHERE id = ?")) {
            pstmt.setString(1, user.getPasswordHash());
            pstmt.setString(2, user.getSalt());
            pstmt.setInt(3, user.getIterations());
            pstmt.setString(4, user.getEncryptedAESKey());
            pstmt.setString(5, user.getEncryptedRSAPublicKey());
            pstmt.setString(6, user.getEncryptedRSAPrivateKey());
            pstmt.setString(7, user.getEncryptedBlowfishKey());
            pstmt.setString(8, user.getEncryptedFileKey());
            pstmt.setInt(9, user.getId());

            if (pstmt.executeUpdate() == 0) {
                throw new SQLException("Updating credentials failed, no rows affected.");
            }
        }
    }

    public User save(User user) throws SQLException {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(
                     "INSERT INTO users(username, password_hash, salt, aes_key, rsa_public_key, rsa_private_key, blowfish_key, file_key, iterations) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)", 
                     Statement.RETURN_GENERATED_KEYS)) {

            pstmt.setString(1, user.getUsername());
            pstmt.setString(2, user.getPasswordHash());
            pstmt.setString(3, user.getSalt());
            pstmt.setString(4, user.getEncryptedAESKey());
            pstmt.setString(5, user.getEncryptedRSAPublicKey());
            pstmt.setString(6, user.getEncryptedRSAPrivateKey());
            pstmt.setString(7, user.getEncryptedBlowfishKey());
            pstmt.setString(8, user.getEncryptedFileKey());
            pstmt.setInt(9, user.getIterations() > 0 ? user.getIterations() : SecurityDefaults.PBKDF2_ITERATIONS);

            int affectedRows = pstmt.executeUpdate();
            if (affectedRows == 0) {
                throw new SQLException("Creating user failed, no rows affected.");
            }

            try (ResultSet generatedKeys = pstmt.getGeneratedKeys()) {
                if (generatedKeys.next()) {
                    int id = generatedKeys.getInt(1);
                    User saved = new User(id, user.getUsername(), user.getPasswordHash(), user.getSalt());
                    saved.setEncryptedAESKey(user.getEncryptedAESKey());
                    saved.setEncryptedRSAPublicKey(user.getEncryptedRSAPublicKey());
                    saved.setEncryptedRSAPrivateKey(user.getEncryptedRSAPrivateKey());
                    saved.setEncryptedBlowfishKey(user.getEncryptedBlowfishKey());
                    saved.setEncryptedFileKey(user.getEncryptedFileKey());
                    saved.setIterations(user.getIterations());
                    return saved;
                } else {
                    throw new SQLException("Creating user failed, no ID obtained.");
                }
            }
        }
    }

    public void updateKeys(User user) {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(
                     "UPDATE users SET aes_key = ?, rsa_public_key = ?, rsa_private_key = ?, blowfish_key = ? WHERE id = ?")) {
            pstmt.setString(1, user.getEncryptedAESKey());
            pstmt.setString(2, user.getEncryptedRSAPublicKey());
            pstmt.setString(3, user.getEncryptedRSAPrivateKey());
            pstmt.setString(4, user.getEncryptedBlowfishKey());
            pstmt.setInt(5, user.getId());
            pstmt.executeUpdate();
        } catch (SQLException e) {
            logger.error("Error updating user keys", e);
            throw new RuntimeException("Error updating user keys", e);
        }
    }

    public void updateIterations(int userId, int iterations) {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(
                     "UPDATE users SET iterations = ? WHERE id = ?")) {
            pstmt.setInt(1, iterations);
            pstmt.setInt(2, userId);
            pstmt.executeUpdate();
        } catch (SQLException e) {
            logger.error("Error updating iterations", e);
            throw new RuntimeException("Error updating iterations", e);
        }
    }

    public void updateFailedAttempts(int userId, int failedAttempts, String lockedUntil) {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(
                     "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?")) {
            pstmt.setInt(1, failedAttempts);
            if (lockedUntil != null) {
                pstmt.setString(2, lockedUntil);
            } else {
                pstmt.setNull(2, java.sql.Types.VARCHAR);
            }
            pstmt.setInt(3, userId);
            pstmt.executeUpdate();
        } catch (SQLException e) {
            logger.error("Error updating failed attempts", e);
            throw new RuntimeException("Error updating failed attempts", e);
        }
    }

    /**
     * Saves an encrypted file record to the database.
     */
    public EncryptedFile saveEncryptedFile(EncryptedFile encryptedFile) throws SQLException {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(
                     "INSERT INTO encrypted_files(user_id, original_name, encrypted_path, algorithm, file_size, created_at) VALUES(?, ?, ?, ?, ?, ?)",
                     Statement.RETURN_GENERATED_KEYS)) {

            pstmt.setInt(1, encryptedFile.getUserId());
            pstmt.setString(2, encryptedFile.getOriginalFileName());
            pstmt.setString(3, encryptedFile.getEncryptedFilePath());
            pstmt.setString(4, encryptedFile.getAlgorithm());
            pstmt.setLong(5, encryptedFile.getFileSize());
            pstmt.setString(6, encryptedFile.getCreatedAt().toString());

            int affectedRows = pstmt.executeUpdate();
            if (affectedRows == 0) {
                throw new SQLException("Creating encrypted file record failed, no rows affected.");
            }

            try (ResultSet generatedKeys = pstmt.getGeneratedKeys()) {
                if (generatedKeys.next()) {
                    int id = generatedKeys.getInt(1);
                    return new EncryptedFile(id, encryptedFile.getUserId(), encryptedFile.getOriginalFileName(),
                            encryptedFile.getEncryptedFilePath(), encryptedFile.getAlgorithm(),
                            encryptedFile.getFileSize(), encryptedFile.getCreatedAt());
                } else {
                    throw new SQLException("Creating encrypted file record failed, no ID obtained.");
                }
            }
        }
    }

    /**
     * Gets all encrypted files for a user. Convenience delegate retained for
     * callers that do not paginate.
     */
    public List<EncryptedFile> getEncryptedFilesByUserId(int userId) {
        return getEncryptedFilesByUserId(userId, Integer.MAX_VALUE, 0);
    }

    /**
     * Gets one page of encrypted files for a user, newest first.
     *
     * @param userId owner id
     * @param limit  maximum rows to return (must be positive)
     * @param offset zero-based row offset (must not be negative)
     * @return page rows, or an empty list if none match
     */
    public List<EncryptedFile> getEncryptedFilesByUserId(int userId, int limit, int offset) {
        if (limit <= 0) {
            throw new IllegalArgumentException("limit must be positive");
        }
        if (offset < 0) {
            throw new IllegalArgumentException("offset must not be negative");
        }

        List<EncryptedFile> files = new ArrayList<>();
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(
                     "SELECT * FROM encrypted_files WHERE user_id = ? " +
                             "ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?")) {

            pstmt.setInt(1, userId);
            pstmt.setInt(2, limit);
            pstmt.setInt(3, offset);
            try (ResultSet rs = pstmt.executeQuery()) {
                while (rs.next()) {
                    files.add(new EncryptedFile(
                            rs.getInt("id"),
                            rs.getInt("user_id"),
                            rs.getString("original_name"),
                            rs.getString("encrypted_path"),
                            rs.getString("algorithm"),
                            rs.getLong("file_size"),
                            LocalDateTime.parse(rs.getString("created_at"))
                    ));
                }
            }
        } catch (SQLException e) {
            logger.error("Error getting encrypted files page", e);
        }
        return files;
    }

    /**
     * Counts all encrypted file records owned by a user.
     */
    public int countEncryptedFilesByUserId(int userId) {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(
                     "SELECT COUNT(*) FROM encrypted_files WHERE user_id = ?")) {
            pstmt.setInt(1, userId);
            try (ResultSet rs = pstmt.executeQuery()) {
                return rs.next() ? rs.getInt(1) : 0;
            }
        } catch (SQLException e) {
            logger.error("Error counting encrypted files", e);
            return 0;
        }
    }

    /**
     * Deletes an encrypted file record only when it belongs to {@code userId}.
     *
     * <p>The ownership predicate is part of the SQL statement so a stale or
     * forged UI selection cannot delete another user's row.</p>
     *
     * @return {@code true} when a row was deleted
     */
    public boolean deleteEncryptedFile(int fileId, int userId) {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(
                     "DELETE FROM encrypted_files WHERE id = ? AND user_id = ?")) {
            pstmt.setInt(1, fileId);
            pstmt.setInt(2, userId);
            return pstmt.executeUpdate() > 0;
        } catch (SQLException e) {
            logger.error("Error deleting encrypted file", e);
            throw new RuntimeException("Error deleting encrypted file", e);
        }
    }
}
