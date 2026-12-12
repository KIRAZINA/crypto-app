//! Sprint 2 auth/session lifecycle tests: registration, lockout,
//! password change (incl. legacy no-AAD migration and rollback),
//! logout, and the two-database vault export/import flow.

use std::sync::atomic::{AtomicU64, Ordering};

use crypto_app_tauri_lib::crypto::asymmetric;
use crypto_app_tauri_lib::crypto::kdf::{
    decrypt_with_master_key, derive_master_key, encrypt_with_master_key, generate_salt,
    hash_password,
};
use crypto_app_tauri_lib::db::{CredentialUpdate, Database, NewUser};
use crypto_app_tauri_lib::error::AppError;
use crypto_app_tauri_lib::state::{AppState, AuthService};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn fresh_state() -> AppState {
    AppState::new(Database::open_in_memory().expect("in-memory db"))
}

fn seq(start: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| start.wrapping_add(i as u8)).collect()
}

fn err_code<T>(result: Result<T, AppError>) -> String {
    match result {
        Ok(_) => panic!("expected Err"),
        Err(e) => e.code,
    }
}

#[test]
fn register_login_logout_lifecycle() {
    let state = fresh_state();
    let info = AuthService::register(&state, "alice", "Password42").expect("register");
    assert_eq!(info.username, "alice");
    assert!(info
        .public_key_pem
        .starts_with("-----BEGIN PUBLIC KEY-----"));
    assert_eq!(info.public_key_fingerprint.len(), 95);
    assert!(state.session_info().expect("info").is_some());

    // Duplicate registration is rejected and keeps the live session.
    let dup = AuthService::register(&state, "alice", "Password42");
    assert_eq!(err_code(dup), "CONFLICT");
    assert_eq!(
        state.session_info().expect("info").expect("some").username,
        "alice"
    );

    let snapshot = state.snapshot_keys().expect("snapshot");
    assert_eq!(snapshot.aes_key.len(), 32);
    assert_eq!(snapshot.blowfish_key.len(), 16);
    assert_eq!(snapshot.file_key.len(), 32);

    AuthService::logout(&state).expect("logout");
    assert!(state.session_info().expect("info").is_none());
    assert_eq!(err_code(state.snapshot_keys()), "UNAUTHORIZED");

    assert_eq!(
        err_code(AuthService::login(&state, "alice", "WrongPass1")),
        "INVALID_CREDENTIALS"
    );
    let info = AuthService::login(&state, "alice", "Password42").expect("login");
    assert_eq!(info.user_id, snapshot.user_id);
    let snap2 = state.snapshot_keys().expect("snapshot2");
    assert_eq!(&*snap2.aes_key, &*snapshot.aes_key);
    assert_eq!(&*snap2.rsa_private_der, &*snapshot.rsa_private_der);
}

#[test]
fn weak_passwords_and_empty_username_rejected() {
    let state = fresh_state();
    for pw in ["short1", "onlyletters", "12345678"] {
        assert_eq!(
            err_code(AuthService::register(&state, "alice", pw)),
            "VALIDATION",
            "password {pw} must be rejected"
        );
    }
    assert_eq!(
        err_code(AuthService::register(&state, "  ", "Password42")),
        "VALIDATION"
    );
    assert!(state
        .db()
        .find_user_by_username("alice")
        .expect("find")
        .is_none());
}

#[test]
fn lockout_after_five_failed_attempts_then_expiry() {
    let state = fresh_state();
    AuthService::register(&state, "bob", "Password42").expect("register");
    AuthService::logout(&state).expect("logout");

    for _ in 0..5 {
        assert_eq!(
            err_code(AuthService::login(&state, "bob", "WrongPass1")),
            "INVALID_CREDENTIALS"
        );
    }
    let locked = state
        .db()
        .find_user_by_username("bob")
        .expect("find")
        .expect("some");
    assert_eq!(locked.failed_attempts, 5);
    assert!(locked.locked_until.is_some());

    // Even the correct password is refused while locked.
    assert_eq!(
        err_code(AuthService::login(&state, "bob", "Password42")),
        "ACCOUNT_LOCKED"
    );

    // Backdate the lock (simulate the 60 s window expiring).
    state
        .db()
        .update_failed_attempts(locked.id, 5, Some("1970-01-01T00:00:00Z"))
        .expect("backdate lock");
    AuthService::login(&state, "bob", "Password42").expect("login after expiry");
    let after = state
        .db()
        .find_user_by_username("bob")
        .expect("find")
        .expect("some");
    assert_eq!(after.failed_attempts, 0);
    assert_eq!(after.locked_until, None);
    assert_eq!(after.iterations, 600_000);
}

#[test]
fn password_change_rotates_wrapping_but_keeps_raw_keys() {
    let state = fresh_state();
    AuthService::register(&state, "carol", "OldPass42").expect("register");
    let before = state.snapshot_keys().expect("snapshot");
    let record_before = state
        .db()
        .find_user_by_username("carol")
        .expect("find")
        .expect("some");

    // Wrong current password: error and zero persistence change.
    let err = AuthService::change_password(&state, "NotThePass1", "NewPass42");
    assert_eq!(err_code(err), "INVALID_CREDENTIALS");
    let record_mid = state
        .db()
        .find_user_by_username("carol")
        .expect("find")
        .expect("some");
    assert_eq!(record_mid, record_before);

    AuthService::change_password(&state, "OldPass42", "NewPass42").expect("change password");
    let after = state.snapshot_keys().expect("snapshot after");
    assert_eq!(&*after.aes_key, &*before.aes_key);
    assert_eq!(&*after.file_key, &*before.file_key);
    assert_eq!(&*after.rsa_private_der, &*before.rsa_private_der);
    assert_eq!(&*after.rsa_public_der, &before.rsa_public_der[..]);

    AuthService::logout(&state).expect("logout");
    assert!(AuthService::login(&state, "carol", "OldPass42").is_err());
    AuthService::login(&state, "carol", "NewPass42").expect("login new password");
    let relogged = state.snapshot_keys().expect("snapshot relogged");
    assert_eq!(&*relogged.aes_key, &*before.aes_key);
}

#[test]
fn password_change_rolls_back_when_unwrap_fails() {
    let state = fresh_state();
    AuthService::register(&state, "dave", "Password42").expect("register");
    let record = state
        .db()
        .find_user_by_username("dave")
        .expect("find")
        .expect("some");

    // Corrupt the wrapped AES key directly in storage (valid Base64,
    // invalid GCM) while logged in; the next password change must fail
    // during unwrapping and leave every stored column untouched.
    state
        .db()
        .update_credentials_and_keys(
            record.id,
            &CredentialUpdate {
                password_hash: record.password_hash.clone(),
                salt: record.salt.clone(),
                iterations: record.iterations,
                aes_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
                rsa_public_key: record.rsa_public_key.clone().expect("pub"),
                rsa_private_key: record.rsa_private_key.clone().expect("priv"),
                blowfish_key: record.blowfish_key.clone().expect("bf"),
                file_key: record.file_key.clone().expect("file"),
            },
        )
        .expect("corrupt stored key");
    let corrupted = state
        .db()
        .find_user_by_username("dave")
        .expect("find")
        .expect("some");

    assert!(AuthService::change_password(&state, "Password42", "NewPass42").is_err());
    let after = state
        .db()
        .find_user_by_username("dave")
        .expect("find")
        .expect("some");
    assert_eq!(after, corrupted);
}

/// Builds a legacy user whose keys were wrapped WITHOUT AAD (pre-Sprint-3
/// Java rows) at a low iteration count for speed.
fn legacy_state() -> (AppState, Vec<u8>, Vec<u8>, Vec<u8>) {
    let state = fresh_state();
    let password = "Legacy42";
    let salt = generate_salt();
    let iterations = 1000;
    let master = derive_master_key(password.as_bytes(), &salt, iterations).expect("master");
    let aes = seq(0x40, 32);
    let blowfish = seq(0x70, 16);
    let file = seq(0x80, 32);
    let (pub_der, priv_der) = asymmetric::generate_rsa_keypair().expect("rsa");
    let wrap = |data: &[u8]| encrypt_with_master_key(data, &master, None).expect("wrap");
    state
        .db()
        .create_user(&NewUser {
            username: "legacy".to_string(),
            password_hash: hash_password(password).expect("hash"),
            salt,
            iterations: iterations as i64,
            aes_key: Some(wrap(&aes)),
            rsa_public_key: Some(wrap(&pub_der)),
            rsa_private_key: Some(wrap(&priv_der)),
            blowfish_key: Some(wrap(&blowfish)),
            file_key: Some(wrap(&file)),
        })
        .expect("create legacy user");
    (state, aes, blowfish, file)
}

#[test]
fn legacy_no_aad_keys_login_and_migrate_on_password_change() {
    let (state, aes, _bf, _file) = legacy_state();

    // Legacy fallback unwrap lets the user log in.
    AuthService::login(&state, "legacy", "Legacy42").expect("legacy login");
    let snapshot = state.snapshot_keys().expect("snapshot");
    assert_eq!(&*snapshot.aes_key, &aes[..]);

    // Password change re-wraps with AAD bindings.
    AuthService::change_password(&state, "Legacy42", "Migrated42").expect("change");
    let record = state
        .db()
        .find_user_by_username("legacy")
        .expect("find")
        .expect("some");
    assert_eq!(record.iterations, 600_000);

    let new_master = derive_master_key(b"Migrated42", &record.salt, 600_000).expect("new master");
    let aad = crypto_app_tauri_lib::crypto::key_wrap_aad(
        "legacy",
        crypto_app_tauri_lib::crypto::purposes::AES_KEY,
    );
    let unwrapped = decrypt_with_master_key(
        record.aes_key.as_deref().expect("aes wrapped"),
        &new_master,
        Some(&aad),
    )
    .expect("AAD unwrap after migration");
    assert_eq!(&*unwrapped, &aes[..]);
    assert!(decrypt_with_master_key(
        record.aes_key.as_deref().expect("aes wrapped"),
        &new_master,
        None
    )
    .is_err());
}

#[test]
fn vault_export_import_across_two_databases() {
    let state1 = fresh_state();
    AuthService::register(&state1, "erin", "Account42").expect("register");
    let before = state1.snapshot_keys().expect("snapshot");

    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let vault_path = std::env::temp_dir().join(format!(
        "crypto-app-tauri-sprint2-vault-{}-{n}.vault",
        std::process::id()
    ));

    // Wrong account password cannot export.
    assert!(AuthService::export_vault(&state1, "WrongAcc1", "VaultPass42", &vault_path).is_err());
    AuthService::export_vault(&state1, "Account42", "VaultPass42", &vault_path).expect("export");

    let state2 = fresh_state();
    // Wrong vault password cannot import.
    assert!(AuthService::import_vault(
        &state2,
        &vault_path,
        "WrongVault1",
        Some("erin2"),
        "Start42abc"
    )
    .is_err());

    let info = AuthService::import_vault(
        &state2,
        &vault_path,
        "VaultPass42",
        Some("erin2"),
        "Start42abc",
    )
    .expect("import");
    assert_eq!(info.username, "erin2");
    let after = state2.snapshot_keys().expect("snapshot2");
    assert_eq!(&*after.aes_key, &*before.aes_key);
    assert_eq!(&*after.blowfish_key, &*before.blowfish_key);
    assert_eq!(&*after.file_key, &*before.file_key);
    assert_eq!(&*after.rsa_private_der, &*before.rsa_private_der);
    assert_eq!(&*after.rsa_public_der, &before.rsa_public_der[..]);

    AuthService::logout(&state2).expect("logout2");
    AuthService::login(&state2, "erin2", "Start42abc").expect("login imported user");
    let _ = std::fs::remove_file(&vault_path);
}
