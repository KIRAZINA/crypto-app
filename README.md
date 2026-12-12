# Crypto App

Desktop JavaFX application for authenticated text and file encryption with
per-user accounts, hybrid RSA public-key exchange, and portable encrypted
vault backups. Built on Java 17 / JavaFX 17 with an embedded SQLite database.

---

## Download

### Latest Release: [v1.1.0](https://github.com/KIRAZINA/crypto-app/releases/latest)

### How to Use

1. **Download** the ZIP file from [Releases](https://github.com/KIRAZINA/crypto-app/releases/latest)
2. **Extract** to any folder
3. **Run** `run.bat` (Windows) or `java -jar CryptoApp-1.1.0.jar` (any OS)
4. **Requires Java 17+** — [download here](https://adoptium.net/) if needed

That's it. No installation, no setup. Just download and run.

---

## Features

### Authentication & Account Security
- User registration and login with **BCrypt** password hashing and rate limiting
  (account locks for 60 seconds after 5 failed attempts)
- Master key derivation with **PBKDF2WithHmacSHA256 at 600,000 iterations**
- All five per-user keys (AES, RSA public/private, Blowfish, dedicated file key)
  are wrapped under the master key with **context-bound AAD** (`username + purpose`),
  so a wrapped key cannot be transplanted between users or purposes; pre-AAD
  legacy accounts are migrated transparently on login/password change
- Passwords are handled as wipeable `char[]` buffers end-to-end (never `String`
  copies owned by the app) and every temporary password/key buffer is zeroed
  in `finally` blocks
- **Transactional password change**: verifies the current password, re-wraps all
  five keys under a fresh salt and new master key, and persists hash, salt,
  iterations, and keys atomically in one SQLite transaction — the active session
  continues without re-login
- **Session inactivity auto-lock**: after 5 minutes without mouse/keyboard
  activity the session securely clears all in-memory keys, returns to the login
  screen, and shows "Session locked due to inactivity."

### Text Encryption
- **AES-256-GCM** (authenticated) text encryption/decryption
- **RSA-2048 OAEP-SHA256** direct encryption (up to 190 bytes)
- **Blowfish-CBC + HMAC-SHA256** integrity-protected encryption
- **Hybrid (Recipient RSA)** encryption for arbitrary-length text: a fresh
  ephemeral AES-256 key encrypts the message with AES-GCM (AAD-bound version
  header) and is itself wrapped with the recipient's RSA public key, producing
  a self-contained `CRYP-HYBRID-V1:` envelope. Decryption uses your own RSA
  private key — no 190-byte limit

### Public Key Exchange (PEM)
- **"My Public Key"** dialog exports your RSA public key as standard PEM
  (`-----BEGIN PUBLIC KEY-----`, Base64 wrapped at 64 characters) with a
  one-click **Copy PEM** button
- SHA-256 **fingerprints** (colon-separated uppercase hex of the X.509 encoding)
  are displayed for out-of-band verification; the recipient fingerprint is
  shown live while pasting a recipient PEM before hybrid encryption
- PEM import validates framing and rejects malformed PEM and RSA keys
  weaker than 2048 bits

### File Encryption
- **Chunked AES-256-GCM v2 format (`.enc`)**: 64 KiB authenticated chunks with
  per-chunk nonces derived from a random base IV, header/chunk-index/final-flag
  AAD binding, streaming progress, and atomic temp-file-then-move output so a
  failed decryption never leaves partial plaintext behind
- **Legacy v1 fallback**: pre-v2 single-IV `.enc` files still decrypt
- **Hybrid files (`.henc`)**: encrypt for any RSA recipient — a `CRYH` binary
  header (magic, version, wrapped ephemeral-key length, OAEP-wrapped AES-256
  key) followed by the same v2 chunked stream under the ephemeral key.
  Decrypt `.henc` files with your own private key
- Drag-and-drop file selection, progress bars, per-user encryption history
  table with pagination, and copy-path actions

### Vault Backup & Restore (Account Portability)
- **Export Vault** (main screen): verify your account password, set a separate
  vault backup password, and download a self-contained `.vault` file
  (`CRYP-VAULT-V1:<iterations>:<salt>:<iv>:<username>:<ciphertext>`). The five
  raw keys, username, and export timestamp are serialized and encrypted with
  AES-256-GCM under a key derived from the vault password (PBKDF2, 600,000
  iterations, fresh random salt/IV, header-bound AAD) and written atomically
- **Restore from Vault** (login screen): pick a `.vault` file, enter the vault
  password, an optional target username (defaults to the vault's username),
  and a new local account password. The restored keys are re-wrapped under the
  new account's master key and persisted as a fresh account — then you can log
  in and decrypt all previously encrypted `.enc`/`.henc` files and hybrid
  messages, on any machine

### UI & Persistence
- Modern dark theme with glassmorphism design; login, registration, text
  encryption, and file encryption screens
- Clean constructor-injected controllers (composition-root factory), all
  database/file/crypto work off the JavaFX Application Thread on a managed
  executor, explicit SQLite transactions
- SQLite database with automatic schema initialization and HikariCP pooling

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
| Cryptography | JCA — AES-256-GCM, RSA-OAEP-SHA256, Blowfish-CBC+HMAC, PBKDF2 (600k) |
| Logging | SLF4J + `slf4j-simple` |
| Testing | JUnit 5, Mockito, TestFX, JaCoCo |

---

## Building & Testing

```bash
mvn clean test    # full suite: 189 tests, 0 failures
mvn package       # build the application jar
```

---

## Security Notes

- Never share your vault password or an exported `.vault` file: together they
  are sufficient to restore your full cryptographic identity.
- Verify SHA-256 public-key fingerprints out-of-band before trusting a
  recipient PEM for hybrid encryption.
- Session keys are cleared on logout, navigation, window close, and inactivity
  auto-lock; ephemeral hybrid session keys are wiped after every operation.
