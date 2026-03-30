# Crypto App

Desktop JavaFX application for user authentication, text encryption/decryption, and file encryption.
The project uses SQLite for storage, HikariCP for connection pooling, and JCA-based cryptography.

## Features

### Authentication
- User registration with BCrypt password hashing
- User login with credential validation
- Master key derivation with `PBKDF2WithHmacSHA256`
- Per-user encrypted AES, RSA, and Blowfish keys stored in SQLite

### Cryptography
- AES text encryption/decryption with GCM mode
- RSA text encryption/decryption with OAEP SHA-256 padding
- Blowfish text encryption/decryption with CBC mode
- AES-GCM file encryption/decryption with progress reporting

### UI
- Login screen
- Registration screen
- Main text encryption screen
- File encryption screen with history table
- Copy-to-clipboard actions for text and encrypted file paths

### Persistence
- SQLite database
- Automatic schema initialization
- Encrypted file history per user
- HikariCP connection pooling

## Tech Stack

| Component | Technology |
| --- | --- |
| Language | Java 17 |
| UI | JavaFX 17 |
| Build | Maven |
| Database | SQLite |
| Connection Pool | HikariCP |
| Password Hashing | BCrypt |
| Crypto | JCA, AES-GCM, RSA-OAEP, Blowfish-CBC |
| Logging | SLF4J + `slf4j-simple` |
| Testing | JUnit 5, Mockito, TestFX, JaCoCo |

## Project Structure

```text
src/
  main/
    java/
      module-info.java
      com/project021/demo1/
        MainApp.java
        Launcher.java
        controller/
        database/
        model/
        service/
        utils/
    resources/
      com/project021/demo1/
        css/
        views/
      META-INF/
      simplelogger.properties
  test/
    java/
      com/project021/demo1/
    resources/
      com/project021/demo1/database.properties
```

## Configuration

The application expects a local runtime config file at:

```text
src/main/resources/com/project021/demo1/database.properties
```

Example content:

```properties
db.driver=org.sqlite.JDBC
db.url=jdbc:sqlite:crypto.db
db.schema.version=1
```

This file is intentionally ignored by git, so local database paths and machine-specific settings do not end up in GitHub.

Test configuration is stored separately in:

```text
src/test/resources/com/project021/demo1/database.properties
```

By default it points to `test_crypto.db`.

## Run

Requirements:
- Java 17
- Maven 3.8+

Run the app:

```bash
mvn clean javafx:run
```

Run all tests:

```bash
mvn test
```

Generate coverage report:

```bash
mvn test jacoco:report
```

## Current Notes

- The project now uses Java modules via `module-info.java`.
- JavaFX tests run on the module path with the extra export needed by TestFX.
- Logging is configured to keep normal test and app startup output quieter.
- Local SQLite databases such as `crypto.db` and `test_crypto.db` are ignored by git.

## Git Hygiene

The repository is set up so these local/generated items should not be committed:
- IDE folders such as `.idea/` and `.vscode/`
- local helper folders such as `.qwen/`
- runtime databases `*.db`
- local runtime config `src/main/resources/com/project021/demo1/database.properties`
- Maven/IDE build output such as `target/`, `build/`, and `out/`
