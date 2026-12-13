# Crypto App — Tauri 2.0 Edition

A memory-safe Rust + React/TypeScript/Tailwind desktop rewrite of the Java
`com.project021:crypto-app` v1.1.0, wire-compatible with it: an existing Java
`crypto.db`, `.enc`/`.henc` files, and `.vault` backups can be used directly,
and everything produced here decrypts in the Java app.

> **Legacy JavaFX v1.1.0** is preserved, frozen and read-only, in the
> [`legacy-javafx`](../../tree/legacy-javafx) branch and the
> [`v1.1.0-java`](../../tag/v1.1.0-java) tag of this repository. This
> `main` branch contains only the Tauri rewrite.

## Architecture

```
┌──────────────────────────── React 18 + TS + Tailwind v4 ─────────────────────────────┐
│  App.tsx (session bootstrap) ── AuthScreen ── Workspace (3 tabs)                      │
│  TextCipherTab · FileCipherTab (Channel progress, history) · SecurityTab              │
│  api/tauriClient.ts (typed invoke wrappers) · hooks/useInactivityLock (5 min)         │
└───────────────────────────────▲ IPC ({ code, message } errors) ───────────────────────┘
                                │ 14 tauri::command handlers
┌───────────────────────────────┴────────────── Rust (src-tauri) ───────────────────────┐
│  commands/  auth · crypto · files · vault        (PBKDF2/file I/O via spawn_blocking)│
│  state.rs   AppState { Database, RwLock<Option<ActiveSession>> }                     │
│             ActiveSession = ZeroizeOnDrop — secrets wiped on lock/drop               │
│  db/mod.rs  rusqlite (bundled) — Java-identical schema + column migrations            │
│  crypto/    kdf · symmetric · asymmetric · file_crypto · vault  (Java-compatible)     │
└─────────────────────────────────────────────────────────────────────────────────────┘
```

Raw keys **never cross IPC**. The frontend only ever receives
`UserSessionInfo { user_id, username, public_key_pem, public_key_fingerprint }`,
ciphertext, plaintext the user typed, and file-history metadata.

## Cryptographic compatibility with Java v1.1.0

| Format | Java (v1.1.0) | Rust (this app) |
|---|---|---|
| Master key | PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte salt | identical (`crypto::kdf`) |
| Key wrapping | AES-256-GCM, AAD `"{username}:{purpose}"` (legacy rows: no AAD, auto-migrated on password change) | identical, incl. legacy fallback |
| AES text | Base64(IV₁₂ ‖ ct‖tag) | identical |
| Blowfish text | Base64(IV₈ ‖ Blowfish-CBC/PKCS5 ‖ HMAC-SHA256₃₂); sub-keys `HMAC(key,"encryption"/"authentication")` | identical (encrypt-then-MAC) |
| RSA text | RSA-2048 OAEP, ≤190-byte plaintext | identical — note Java's `OAEPWithSHA-256AndMGF1Padding` uses **MGF1-SHA1**, mirrored in Rust |
| Hybrid text | `CRYP-HYBRID-V1:<wrapped>:<iv>:<ct>`, AAD `CRYP-HYBRID-TEXT-V1` | identical |
| Personal files | `CRYP` v2: 25-byte header, 64 KiB chunks, nonce = baseIV[0..8]‖BE32(i), AAD = header‖BE64(i)‖last; legacy v1 = IV₁₂‖one-shot GCM | identical (v1 read-only fallback) |
| Hybrid files | `CRYH` ‖ 0x01 ‖ len16 ‖ RSA-wrapped ephemeral AES-256 key ‖ v2 stream | identical |
| Vault backup | `CRYP-VAULT-V1:<iter>:<salt>:<iv>:<user>:<ct>`, AAD `CRYP-VAULT-V1:<user>`, newline payload | identical |
| Database | SQLite `users` / `encrypted_files` + index, `iterations`, lockout columns | opens Java `crypto.db` in place; idempotent migrations |
| Account lockout | 5 failed attempts → 60 s lock (DB-persisted `Instant` text) | identical |

Compatibility is proven by tests, not by inspection: `tests/cross_java.rs`
decrypts fixtures produced by the **actual Java services**, and
`tests/sprint2_db.rs` logs in a user stored in a **Java-created `crypto.db`**
(jBCrypt hash, AAD-wrapped keys, 1,000-iteration row).

## Build & test

### Prerequisites
- Node 18+, npm
- Rust (MSVC toolchain recommended on Windows: install *Visual Studio Build
  Tools* with the “Desktop development with C++” workload so `link.exe` and
  the Windows SDK are available)

### Commands
```bash
npm install
npm run tauri dev        # desktop dev mode (Vite on :1420)
npm run build            # tsc --noEmit + production frontend bundle
cd src-tauri && cargo test
```

### Windows GNU toolchain: one-command release build

On a Windows machine without MSVC `link.exe`, build and launch with a single
command (from the repo root):

```powershell
npm run build:win-gnu   # full pipeline -> release-bin\crypto-app-tauri.exe
npm run run:win-gnu     # same pipeline, then launches the app
```

`build:win-gnu` runs `scripts/build-win-gnu.ps1`, which:

1. Creates a short-path junction `C:\crypto-dev` → this repo when the real
   path contains spaces/parentheses (MinGW `windres`/`gcc` break on those),
   and removes it again when the build finishes.
2. Exports `RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-gnu` (falling back to
   any installed `*-windows-gnu` toolchain) and `CFLAGS=-g0` (bundled
   `libsqlite3-sys` trips a MinGW DWARF ICE otherwise).
3. Runs `npm install` if needed, then `npx tsc --noEmit` and `npm run build`
   so a fresh `dist/` exists before Rust compiles.
4. Runs `cargo clean -p crypto-app-tauri` so `tauri::generate_context!()`
   always embeds the just-built `dist/` assets, then `cargo test`, then
   `cargo build --release --features tauri/custom-protocol`.
5. Copies the standalone binary plus its required `WebView2Loader.dll`
   companion to `release-bin\` (keep the two files together and double-click
   `crypto-app-tauri.exe` to run; no installer needed beyond the Microsoft
   Edge WebView2 runtime, preinstalled with Edge on Windows 10/11).

Useful switches when calling the script directly:
`powershell -ExecutionPolicy Bypass -File scripts/build-win-gnu.ps1 -SkipTests -Launch -KeepJunction`.

Expected: `cargo test` → **54 passed, 0 failed** (36 unit + 9 cross-Java +
7 auth lifecycle + 2 database), `npx tsc --noEmit` → 0 errors,
`npm run build` → clean production bundle, and `release-bin\crypto-app-tauri.exe`
starts without an `asset not found: index.html` error. `npm run build` and
Vite dev also work from the real path or through the junction
(`resolve.preserveSymlinks` is enabled in `vite.config.ts`).

## Security model

- **Zeroized session**: `ActiveSession` implements `ZeroizeOnDrop`; every
  secret field is `Zeroizing<Vec<u8>>`. Logout, 5-minute inactivity
  auto-lock, session replacement, and process exit all wipe key material.
- **Keys never leave Rust**: the UI exchanges only public keys, ciphertext,
  and metadata. No localStorage/sessionStorage secret storage; password
  form fields are cleared immediately after submission.
- **Authenticated wrapping**: each user key is AES-256-GCM-wrapped under a
  PBKDF2 master key (600,000 iterations) with purpose-bound AAD
  (`alice:AES_KEY`, …), preventing key swapping between users/roles.
- **Password rotation** re-wraps all keys atomically in one SQLite
  transaction with a fresh salt; raw data keys are unchanged, so existing
  files remain readable, and legacy no-AAD rows are migrated.
- **File integrity**: chunked v2 format binds every chunk to the header,
  its index, and its last-chunk flag via AAD; tampering fails closed and
  partial output is deleted (temp-file + atomic rename).
- **Account lockout**: 5 failed logins persist a 60-second lock in SQLite.
- **Native dialogs** are capability-scoped (`dialog:default`); the fs
  plugin is limited to read/write-text-file inside `$HOME`, `$DESKTOP`,
  `$DOWNLOAD`, `$DOCUMENT` scopes.
- Typed `AppError { code, message }` over IPC — no panics cross the
  boundary (`unwrap`/`panic!` are banned in production code).

## Project layout

```
src/                      React frontend
  api/tauriClient.ts      typed invoke() wrappers + error normalization
  types/ipc.ts            exact Rust↔TS contract interfaces
  hooks/useInactivityLock.ts
  components/             AuthScreen, Workspace, TextCipherTab,
                          FileCipherTab, SecurityTab, Toast, shared helpers
src-tauri/src/
  commands/               auth.rs crypto.rs files.rs vault.rs (14 commands)
  crypto/                 kdf symmetric asymmetric file_crypto vault error
  db/mod.rs               SQLite persistence (Java schema)
  state.rs                AppState, ActiveSession, AuthService
  error.rs                AppError
  lib.rs                  Tauri builder, plugin/dialog/fs setup, handler registry
src-tauri/tests/          cross_java.rs sprint2_auth.rs sprint2_db.rs + fixtures/
```

## Sprint history

- `ec30a70` Sprint 1 — Tauri scaffold + Java-compatible Rust crypto engine
- `e92142b` Sprint 2 — SQLite persistence, zeroized sessions, 14 IPC commands
- Sprint 3 — React/TS/Tailwind workspace UI, native dialogs, streaming
  progress, inactivity auto-lock, this README
