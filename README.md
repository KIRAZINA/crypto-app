# 📌 Crypto App — JavaFX Encryption Tool

A desktop application built with **JavaFX**, **SQLite**, and **Java Cryptography Architecture (JCA)**.  
It provides user authentication, secure key storage, and text encryption/decryption using multiple algorithms.

This project is designed as a clean, modular Java application suitable for learning, portfolio use, or further extension.

---

## 🚀 Features

### 🔐 User Authentication
- Registration with **BCrypt** password hashing
- Login with validation
- **PBKDF2** key derivation for secure master key generation
- Per‑user cryptographic keys stored securely in the database (encrypted with master key)

### 🔑 Cryptography
The app supports three encryption algorithms:

- **AES** (128‑bit) - **GCM Mode** for authenticated encryption
- **RSA** (2048‑bit)
- **Blowfish** (128‑bit) - **CBC Mode**

Each user receives:
- A **master AES key** derived from their password (not stored in DB)
- Encrypted AES, RSA, and Blowfish keys stored in SQLite
- Automatic key generation on first login

### 🧩 UI (JavaFX)
- Login window
- Registration window
- Main encryption/decryption interface
- Dark theme with modern styling
- Copy‑to‑clipboard buttons

### 🗄 Database
- SQLite local database
- **HikariCP** connection pooling for performance
- Automatic schema creation and migration
- Secure storage of encrypted keys

---

## 🛠 Technologies Used

| Component | Technology |
|----------|------------|
| UI | JavaFX 17 |
| Build Tool | Maven |
| Database | SQLite (sqlite‑jdbc) |
| Connection Pool | HikariCP |
| Password Hashing | BCrypt |
| Cryptography | AES-GCM, RSA, Blowfish-CBC (JCA) |
| Logging | SLF4J |
| Testing | JUnit 5, Mockito, TestFX, Jacoco |
| Language Level | Java 17 |

---

## 📂 Project Structure

```
src/
 ├── main/
 │    ├── java/com/project021/demo1/
 │    │     ├── MainApp.java
 │    │     ├── controller/   (UI Logic)
 │    │     ├── database/     (Data Access)
 │    │     ├── model/        (Data Models)
 │    │     ├── service/      (Business Logic & Crypto)
 │    │     └── utils/        (Dependency Injection)
 │    └── resources/com/project021/demo1/
 │          ├── views/*.fxml
 │          └── database.properties
 └── test/
      └── java/com/project021/demo1/
            ├── controller/   (UI Integration Tests)
            ├── service/      (Unit Tests)
            └── ...
```

---

## ⚙️ Setup & Running

### 1. Install Requirements
- Java **17**
- Maven **3.8+**

### 2. Create the configuration file

The application requires a file:

```
src/main/resources/com/project021/demo1/database.properties
```

This file **must exist** and contain at least:

```
db.driver=org.sqlite.JDBC
db.url=jdbc:sqlite:crypto.db
db.schema.version=1
```

> ⚠️ The file is intentionally **not included** in the repository.  
> You must create it manually before running the application.

### 3. Run the application

Use Maven:

```bash
mvn clean javafx:run
```

### 4. Run Tests

To execute all unit, integration, and E2E tests:

```bash
mvn clean test
```

To generate code coverage report (Jacoco):

```bash
mvn clean test jacoco:report
```

---

## 📝 Changelog (Feb 2026)

### Latest Updates (Minor Fixes & Testing)
1.  **Testing**:
    *   Achieved >80% code coverage.
    *   Added **Unit Tests** for all Controllers (`AuthController`, `RegisterController`, `MainController`) using TestFX and Mockito.
    *   Added **Integration Tests** for `Database` and `ServiceContainer`.
    *   Added **E2E Tests** for Login and Registration flows.
    *   Configured **Jacoco** for coverage reporting.
2.  **Code Quality**:
    *   Verified clean architecture compliance (layered design).
    *   Fixed minor linter warnings and unused imports.
    *   Ensured consistent dependency injection usage.

### Fixed Critical & Major Defects
1.  **Security**:
    *   Removed `master_key` column from database. Master key is now derived from password using **PBKDF2WithHmacSHA256**.
    *   Replaced insecure **ECB** mode with **GCM** (AES) and **CBC** (Blowfish).
    *   Added **Salt** to user records for secure password hashing and key derivation.
    *   Implemented secure random number generation.
    *   Cleared sensitive keys from memory on logout.

2.  **Architecture**:
    *   Introduced **Service Layer** (`UserService`, `CryptoService`) to separate business logic from UI controllers.
    *   Implemented **Dependency Injection** via `ServiceContainer`.
    *   Resolved cyclic dependency between `Database` and `MainController`.
    *   Added **HikariCP** for database connection pooling.

3.  **Code Quality**:
    *   Unified logging using **SLF4J**.
    *   Refactored giant methods in controllers.
    *   Added unit tests for `CryptoService`.
