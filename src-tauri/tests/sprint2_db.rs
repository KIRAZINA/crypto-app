//! Sprint 2 persistence tests: file-backed reopen and opening a
//! `crypto.db` created by the original Java application (real Java DDL,
//! jBCrypt hash, AAD-wrapped keys, non-default iteration count).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crypto_app_tauri_lib::crypto::kdf::hash_password;
use crypto_app_tauri_lib::db::{Database, NewUser};
use crypto_app_tauri_lib::state::{AppState, AuthService};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_path(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "crypto-app-tauri-sprint2-{}-{label}-{n}.db",
        std::process::id()
    ))
}

fn seq(start: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| start.wrapping_add(i as u8)).collect()
}

#[test]
fn file_backed_database_reopens_with_data() {
    let path = temp_path("reopen");
    let _ = std::fs::remove_file(&path);
    {
        let db = Database::open(&path).expect("open");
        let hash = hash_password("Password42").expect("hash");
        db.create_user(&NewUser {
            username: "persisted".to_string(),
            password_hash: hash,
            salt: "c2FsdHNhbHRzYWx0c2FsdA==".to_string(),
            iterations: 1000,
            aes_key: None,
            rsa_public_key: None,
            rsa_private_key: None,
            blowfish_key: None,
            file_key: None,
        })
        .expect("create");
    }
    let db = Database::open(&path).expect("reopen");
    let user = db
        .find_user_by_username("persisted")
        .expect("find")
        .expect("some");
    assert_eq!(user.iterations, 1000);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn java_created_crypto_db_opens_and_logs_in() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("java_crypto.db");
    let copy = temp_path("java-copy");
    let _ = std::fs::remove_file(&copy);
    std::fs::copy(&fixture, &copy).expect("copy fixture");

    let db = Database::open(&copy).expect("open java db");
    let record = db
        .find_user_by_username("javauser")
        .expect("find")
        .expect("java user present");
    assert_eq!(record.id, 1);
    assert_eq!(record.iterations, 1000);

    let state = AppState::new(db);
    let info = AuthService::login(&state, "javauser", "JavaCompat42").expect("java login");
    assert_eq!(info.username, "javauser");
    assert_eq!(
        info.public_key_fingerprint,
        "B8:DE:6B:85:F4:F1:FE:B7:65:D1:16:91:08:2F:EA:80:CA:A3:C8:98:C2:1C:93:C0:5D:9D:58:9C:2A:37:C6:29"
    );

    let snapshot = state.snapshot_keys().expect("snapshot");
    assert_eq!(&*snapshot.aes_key, &seq(0x30, 32)[..]);
    assert_eq!(&*snapshot.blowfish_key, &seq(0x50, 16)[..]);
    assert_eq!(&*snapshot.file_key, &seq(0x60, 32)[..]);

    let files = state
        .db()
        .get_encrypted_files_paginated(record.id, 10, 0)
        .expect("files");
    assert_eq!(files.len(), 3);
    assert_eq!(files[0].original_name, "doc2.bin");
    assert_eq!(files[0].algorithm, "CRYP-HYBRID-V1");
    assert_eq!(files[1].original_name, "doc1.txt");
    assert_eq!(files[2].original_name, "doc3.txt");
    let last_page = state
        .db()
        .get_encrypted_files_paginated(record.id, 2, 2)
        .expect("last page");
    assert_eq!(last_page.len(), 1);
    assert_eq!(last_page[0].original_name, "doc3.txt");

    // Java-written timestamps remain Java-parseable strings untouched.
    assert_eq!(files[1].created_at, "2026-01-02T03:04:05.123");

    let _ = std::fs::remove_file(&copy);
}
