# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.1.0] — 2026-12-12

### 🎉 Major Release — Hardened Crypto, Hybrid Encryption & Vault Portability

Six development sprints consolidated into the 1.1.0 release.

#### 🔐 Cryptography & Key Management
- Chunked **AES-256-GCM v2** file format (`.enc`): 64 KiB authenticated chunks, per-chunk nonce derivation, header/index/final-flag AAD binding, atomic temp-file output, legacy v1 decryption fallback
- **Context-bound AAD key wrapping** for all five per-user keys (`username + purpose`), PBKDF2-HMAC-SHA256 at **600,000 iterations**, BCrypt password hashing
- Wipeable `char[]` password handling throughout; raw key buffers and `SecretKey` instances zeroed in `finally` blocks
- **Transactional password change** with master-key re-wrapping (fresh salt, AAD + legacy fallback unwrap, atomic credential/key update, live session handoff)
- **5-minute session inactivity auto-lock** (`SessionTimeoutManager`) with full key clearing on logout, navigation, window close, and shutdown

#### 🔑 Hybrid Asymmetric Encryption & PEM Exchange
- PEM public key export/import (64-char wrapped X.509, ≥2048-bit RSA enforcement) and SHA-256 colon-hex fingerprints with a "My Public Key" dialog and live recipient fingerprint verification
- `CRYP-HYBRID-V1` text envelopes: ephemeral AES-256 + RSA-OAEP-SHA256 wrapping removes the 190-byte direct-RSA limit
- `CRYH` hybrid `.henc` files: OAEP-wrapped ephemeral key header followed by the v2 chunked stream; private-key auto-detection in the decrypt API

#### 💾 Encrypted Vault Backup & Restore
- Portable `CRYP-VAULT-V1` export/import (`.vault`): vault-password-derived AES-256-GCM encryption (600k PBKDF2, random salt/IV, header AAD) of the five raw keys + username + timestamp, atomic file writes
- Restore re-wraps keys under a new account master key/username and persists a fresh login-ready account; wrong-password, tamper, duplicate-username, and malformed-file rejection covered by tests

#### 🧱 Architecture & UI
- Constructor-injected controllers via a composition-root factory, managed executor for all DB/file/crypto work (never on the FX thread), explicit SQLite transactions
- Modern dark JavaFX UI: auth, text, and file encryption screens with drag-and-drop, progress reporting, encryption history, hybrid recipient flows, and vault dialogs

#### ✅ Verification
- Full suite: **189 tests, 0 failures, 0 errors** (`mvn clean test`), including an end-to-end portability test (register → encrypt `.enc` + `.henc` → export vault → restore into a fresh database → decrypt both)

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
