package com.project021.demo1.database;

import com.project021.demo1.model.User;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.InputStream;
import java.sql.*;
import java.util.Optional;
import java.util.Properties;

public class Database {
    private static final Logger logger = LoggerFactory.getLogger(Database.class);
    private final HikariDataSource dataSource;

    public Database() {
        try {
            InputStream input = Database.class.getResourceAsStream("/com/project021/demo1/database.properties");
            if (input == null) {
                throw new RuntimeException("Configuration file not found!");
            }
            Properties prop = new Properties();
            prop.load(input);

            HikariConfig config = new HikariConfig();
            config.setJdbcUrl(prop.getProperty("db.url"));
            config.setDriverClassName(prop.getProperty("db.driver"));
            config.setMaximumPoolSize(10);
            config.setPoolName("CryptoAppPool");
            
            this.dataSource = new HikariDataSource(config);
            initializeDatabase();
        } catch (Exception e) {
            logger.error("Database initialization failed", e);
            throw new RuntimeException("Database initialization error", e);
        }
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
                        "blowfish_key TEXT)");
                logger.info("Created users table");
            } else {
                ResultSet columns = meta.getColumns(null, null, "users", "salt");
                if (!columns.next()) {
                    stmt.execute("ALTER TABLE users ADD COLUMN salt TEXT DEFAULT ''");
                    logger.info("Added salt column to users table");
                }
            }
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

    public Optional<User> findByUsername(String username) {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement("SELECT * FROM users WHERE username = ?")) {
            
            pstmt.setString(1, username);
            try (ResultSet rs = pstmt.executeQuery()) {
                if (rs.next()) {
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
                    return Optional.of(user);
                }
            }
        } catch (SQLException e) {
            logger.error("Error finding user by username", e);
        }
        return Optional.empty();
    }

    public User save(User user) throws SQLException {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(
                     "INSERT INTO users(username, password_hash, salt) VALUES(?, ?, ?)", 
                     Statement.RETURN_GENERATED_KEYS)) {

            pstmt.setString(1, user.getUsername());
            pstmt.setString(2, user.getPasswordHash());
            pstmt.setString(3, user.getSalt());
            
            int affectedRows = pstmt.executeUpdate();
            if (affectedRows == 0) {
                throw new SQLException("Creating user failed, no rows affected.");
            }

            try (ResultSet generatedKeys = pstmt.getGeneratedKeys()) {
                if (generatedKeys.next()) {
                    int id = generatedKeys.getInt(1);
                    return new User(id, user.getUsername(), user.getPasswordHash(), user.getSalt());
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
}
