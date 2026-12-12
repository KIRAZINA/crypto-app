# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.1] — 2026-04-06

### 🐛 Bug Fixes

#### User Interface
- Fixed text visibility in input/output fields by setting dark background for TextArea controls
- Fixed FXML loading error in file encryption window by correcting button disable property

#### Stability
- Added session validation before opening file encryption window
- Improved error handling for encryption history loading

#### Maintenance
- Synchronized build scripts, manifest, and documentation with version `1.0.1`
- Corrected PBKDF2 documentation to `600,000` iterations
- Hardened in-memory key clearing (`Destroyable` support, RSA private key and file-session cleanup)
- Added global uncaught-exception logging and graceful shutdown handling
- Verified test suite: 66 tests, 0 failures

---

## [1.0.0] — 2026-04-05

### 🎉 Initial Release

#### Authentication
- User registration with BCrypt password hashing
- User login with credential validation
- Master key derivation with PBKDF2WithHmacSHA256 (600,000 iterations)
- Per-user encrypted AES, RSA, and Blowfish keys stored in SQLite
- Rate limiting: Account locks for 60 seconds after 5 failed login attempts

#### Cryptography
- **AES-256-GCM** text encryption/decryption
- **RSA-2048-OAEP** text encryption/decryption with SHA-256 padding
- **Blowfish-CBC + HMAC-SHA256** text encryption/decryption with integrity verification
- **AES-256-GCM** file encryption/decryption with progress reporting
- Input size validation for RSA encryption (max 190 bytes)
- Secure key clearing from memory on logout

#### User Interface
- Modern dark theme with glassmorphism design
- Login screen with credential validation
- Registration screen with password confirmation
- Text encryption screen with algorithm selector (AES/RSA/Blowfish)
- File encryption screen with drag-and-drop support
- File decryption with progress bars
- Encryption history table with file details
- Copy-to-clipboard for text and encrypted file paths
- File size formatting (B, KB, MB, GB)

#### Data Persistence
- SQLite database with automatic schema initialization
- Encrypted file history per user
- HikariCP connection pooling
- Graceful database fallback if configuration file is missing
- Separate test database for unit tests

#### Developer Experience
- Full test suite: Unit, Integration, E2E
- JaCoCo code coverage reporting
- Java Platform Module System (module-info.java)
- Maven profiles for portable JAR and EXE installer distributions
- Build scripts: `build-portable.bat`, `build-installer.bat`
- Comprehensive documentation: README, RELEASE_GUIDE, CHANGELOG

#### Security
- Password hashing with BCrypt
- Master key derivation with PBKDF2WithHmacSHA256
- All user keys encrypted with master key before database storage
- HMAC-SHA256 integrity verification for Blowfish encryption
- Rate limiting for login attempts
- Memory-safe key clearing on logout

---

## [Unreleased]

### Changed
- Renamed "Delete Selected" to "Remove from History" in file encryption history table — clarifies that the action removes the DB record only, not the encrypted file on disk.

### Planned
- CI/CD pipeline with GitHub Actions
- Automatic release building
- Cross-platform installer (macOS, Linux)
- Password strength meter in registration form
- Support for decrypting files from history
- Export/import encryption history
- Application icon

---

[Unreleased]: https://github.com/KIRAZINA/crypto-app/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/KIRAZINA/crypto-app/releases/tag/v1.0.0
