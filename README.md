# Crypto App

Desktop JavaFX application for text and file encryption with user authentication.

---

## 📥 Download

### Latest Release: [v1.0.1](https://github.com/KIRAZINA/crypto-app/releases/latest)

👉 **[Download CryptoApp-1.0.1-Portable.zip](https://github.com/KIRAZINA/crypto-app/releases/latest)**

### How to Use

1. **Download** the ZIP file from [Releases](https://github.com/KIRAZINA/crypto-app/releases/latest)
2. **Extract** to any folder
3. **Run** `run.bat` (Windows) or `java -jar CryptoApp-1.0.1.jar` (any OS)
4. **Requires Java 17+** — [download here](https://adoptium.net/) if needed

That's it. No installation, no setup. Just download and run.

---

## Features

### Authentication
- User registration with BCrypt password hashing
- User login with credential validation
- Master key derivation with `PBKDF2WithHmacSHA256`
- Per-user encrypted AES, RSA, and Blowfish keys stored in SQLite
- **Rate limiting:** Account locks for 60 seconds after 5 failed attempts

### Cryptography
- **AES-256** text encryption/decryption with GCM mode
- **RSA-2048** text encryption/decryption with OAEP SHA-256 padding
- **Blowfish** text encryption/decryption with CBC mode + HMAC-SHA256 integrity check
- **AES-256-GCM** file encryption/decryption with progress reporting
- Secure key clearing from memory on logout

### UI
- Modern dark theme with glassmorphism design
- Login and registration screens
- Text encryption screen with algorithm selector
- File encryption screen with drag-and-drop support
- Encryption history table with file details
- Copy-to-clipboard actions for text and encrypted file paths

### Persistence
- SQLite database with automatic schema initialization
- Encrypted file history per user
- HikariCP connection pooling
- Graceful database fallback if configuration is missing

---

## 📸 Screenshots

> Add screenshots here showing the main features of the application.

| Login | Text Encryption | File Encryption |
|-------|----------------|-----------------|
| ![Login](docs/screenshots/login.png) | ![Text Encryption](docs/screenshots/text-encrypt.png) | ![File Encryption](docs/screenshots/file-encrypt.png) |

---

## Tech Stack

| Component | Technology |
| --- | --- |
| Language | Java 17 |
| UI | JavaFX 17 |
| Build | Maven |
| Database | SQLite |
| Connection Pool | HikariCP |
| Password Hashing | BCrypt |
| Crypto | JCA, AES-256-GCM, RSA-OAEP, Blowfish-CBC + HMAC |
| Logging | SLF4J + `slf4j-simple` |
| Testing | JUnit 5, Mockito, TestFX, JaCoCo |

---

## Project Structure

```text
crypto-app/
├── src/
│   ├── main/
│   │   ├── java/
│   │   │   ├── module-info.java
│   │   │   └── com/project021/demo1/
│   │   │       ├── Launcher.java
│   │   │       ├── MainApp.java
│   │   │       ├── controller/
│   │   │       ├── database/
│   │   │       ├── model/
│   │   │       ├── service/
│   │   │       └── utils/
│   │   └── resources/
│   │       └── com/project021/demo1/
│   │           ├── css/
│   │           ├── views/
│   │           └── database.properties.example
│   └── test/
│       └── java/
│           └── com/project021/demo1/
├── build-installer.bat        # Build EXE installer
├── build-portable.bat         # Build portable ZIP
├── RELEASE_GUIDE.md           # Detailed release instructions
├── CHANGELOG.md               # Version history
└── pom.xml
```

---

## 🛠 Development

### Requirements

- **Java 17** (JDK)
- **Maven 3.8+**

### Setup

```bash
# Clone the repository
git clone https://github.com/KIRAZINA/crypto-app.git
cd crypto-app

# Run the application
mvn clean javafx:run

# Run tests
mvn test

# Generate coverage report
mvn test jacoco:report
```

### Building for Distribution

**Build portable JAR:**
```bash
# Windows
build-portable.bat

# Manual
mvn clean package -Pdist-jar -DskipTests
```

**Build Windows EXE installer:**
```bash
# Windows (requires WiX Toolset)
build-installer.bat

# Manual
mvn clean package -Pdist-jar -DskipTests
"%JAVA_HOME%\bin\jpackage" --type exe --input target/dependencies ^
    --main-jar CryptoApp-1.0.1.jar --name CryptoApp --app-version 1.0.1
```

See [RELEASE_GUIDE.md](RELEASE_GUIDE.md) for detailed instructions.

---

## Configuration

The application uses a local runtime config file at:

```text
src/main/resources/com/project021/demo1/database.properties
```

An example is provided at `database.properties.example`. If no config file exists, the application uses defaults:

```properties
db.driver=org.sqlite.JDBC
db.url=jdbc:sqlite:crypto.db
db.schema.version=1
```

This file is intentionally ignored by git.

Test configuration is stored separately in:

```text
src/test/resources/com/project021/demo1/database.properties
```

---

## Security

Crypto App implements several security best practices:

- **Password hashing:** BCrypt with automatic salt generation
- **Master key derivation:** PBKDF2WithHmacSHA256 with 600,000 iterations
- **Key encryption:** User keys are encrypted with the master key before storage
- **Data integrity:** Blowfish encryption includes HMAC-SHA256 for tamper detection
- **Memory security:** Cryptographic keys are cleared from memory on logout
- **Rate limiting:** Account lockout after 5 failed login attempts

---

## 📝 Changelog

See [CHANGELOG.md](CHANGELOG.md) for a list of changes.

---

## 📄 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

---

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add some amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

## 🐛 Bug Reports

If you find a bug, please open an issue with:
- Steps to reproduce
- Expected behavior
- Actual behavior
- Screenshots (if applicable)
- Your environment (OS, Java version)

---

## Git Hygiene

The repository is set up so these local/generated items should not be committed:
- IDE folders such as `.idea/` and `.vscode/`
- Local helper folders such as `.qwen/`
- Runtime databases `*.db`
- Local runtime config `database.properties` (but `.example` is tracked)
- Maven/IDE build output such as `target/`, `build/`, and `out/`
- Installer output in `target/installer/`
