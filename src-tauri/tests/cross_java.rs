//! Cross-compatibility tests: every fixture in `tests/fixtures/` was
//! produced by the original Java services (CryptoService,
//! FileEncryptionService, and the CRYP-VAULT-V1 container construction)
//! with the fixed keys below. Decrypting them here proves byte-level
//! wire compatibility with the Java implementation.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crypto_app_tauri_lib::crypto::asymmetric::{
    compute_public_key_fingerprint, decrypt_hybrid_text, decrypt_rsa, import_private_key_der,
    import_public_key_der, import_public_key_pem, public_key_der,
};
use crypto_app_tauri_lib::crypto::file_crypto::{decrypt_file, decrypt_file_with_private_key};
use crypto_app_tauri_lib::crypto::kdf::{decrypt_with_master_key, derive_master_key};
use crypto_app_tauri_lib::crypto::symmetric::{decrypt_aes, decrypt_blowfish};
use crypto_app_tauri_lib::crypto::vault::import_vault_from_str;
use crypto_app_tauri_lib::crypto::{key_wrap_aad, purposes};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn fixture_text(name: &str) -> String {
    std::fs::read_to_string(fixture(name))
        .unwrap_or_else(|e| panic!("read fixture {name}: {e}"))
        .trim()
        .to_string()
}

fn seq(start: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| start.wrapping_add(i as u8)).collect()
}

fn aes_key() -> Vec<u8> {
    seq(0x00, 32)
}
fn blowfish_key() -> Vec<u8> {
    seq(0x10, 16)
}
fn file_key() -> Vec<u8> {
    seq(0x20, 32)
}

static COUNTER: AtomicU64 = AtomicU64::new(0);
fn temp_out(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "crypto-app-tauri-cross-{}-{label}-{n}",
        std::process::id()
    ))
}

#[test]
fn java_aes_text_decrypts() {
    let pt = decrypt_aes(&fixture_text("cross_aes.txt"), &aes_key()).expect("AES decrypt");
    assert_eq!(pt, "cross-compat AES payload");
}

#[test]
fn java_blowfish_text_decrypts() {
    let pt = decrypt_blowfish(&fixture_text("cross_blowfish.txt"), &blowfish_key())
        .expect("Blowfish decrypt");
    assert_eq!(pt, "cross-compat Blowfish payload");
}

#[test]
fn java_wrapped_key_with_aad_decrypts() {
    // Fixture salt bytes 0xA0..0xAF, Base64 "oKGio6SlpqeoqaqrrK2urw==", 1000 iterations.
    let master = derive_master_key(b"CrossCompat42", "oKGio6SlpqeoqaqrrK2urw==", 1000)
        .expect("derive master key");
    let aad = key_wrap_aad("alice", purposes::AES_KEY);
    let pt = decrypt_with_master_key(&fixture_text("cross_wrapped_aad.txt"), &master, Some(&aad))
        .expect("wrapped decrypt");
    assert_eq!(&*pt, b"wrapped-cross-key-material");

    // The same ciphertext must not unwrap under a different AAD binding.
    let wrong_aad = key_wrap_aad("bob", purposes::AES_KEY);
    assert!(decrypt_with_master_key(
        &fixture_text("cross_wrapped_aad.txt"),
        &master,
        Some(&wrong_aad)
    )
    .is_err());
}

#[test]
fn java_rsa_text_and_hybrid_text_decrypt() {
    let priv_der = std::fs::read(fixture("cross_privkey.der")).expect("read priv der");
    let priv_key = import_private_key_der(&priv_der).expect("import priv");

    let pt = decrypt_rsa(&fixture_text("cross_rsa.txt"), &priv_key).expect("RSA decrypt");
    assert_eq!(pt, "rsa cross payload");

    let hybrid =
        decrypt_hybrid_text(&fixture_text("cross_hybrid.txt"), &priv_key).expect("hybrid decrypt");
    assert_eq!(hybrid, "hybrid cross payload");
}

#[test]
fn java_pem_imports_and_fingerprint_matches() {
    let pem = fixture_text("cross_pubkey.pem");
    let pub_key = import_public_key_pem(&pem).expect("PEM import");
    let der = public_key_der(&pub_key).expect("public der");
    assert_eq!(
        compute_public_key_fingerprint(&der),
        fixture_text("cross_pubkey_fingerprint.txt")
    );
    // Re-importing through the DER path yields the same key.
    let again = import_public_key_der(&der).expect("DER import");
    assert_eq!(public_key_der(&again).expect("der"), der);
}

#[test]
fn java_legacy_v1_file_decrypts() {
    let out = temp_out("legacy");
    decrypt_file(&fixture("cross_legacy.enc"), &out, &file_key()).expect("legacy decrypt");
    assert_eq!(
        std::fs::read(&out).expect("read out"),
        b"legacy cross payload: the quick brown fox"
    );
    let _ = std::fs::remove_file(&out);
}

#[test]
fn java_v2_file_decrypts() {
    let out = temp_out("v2");
    decrypt_file(&fixture("cross_v2.enc"), &out, &file_key()).expect("v2 decrypt");
    let expected: Vec<u8> = (0..150_000usize).map(|i| (i % 251) as u8).collect();
    assert_eq!(std::fs::read(&out).expect("read out"), expected);
    let _ = std::fs::remove_file(&out);
}

#[test]
fn java_hybrid_file_decrypts() {
    let priv_der = std::fs::read(fixture("cross_privkey.der")).expect("read priv der");
    let priv_key = import_private_key_der(&priv_der).expect("import priv");
    let out = temp_out("henc");
    decrypt_file_with_private_key(&fixture("cross_henc.henc"), &out, &priv_key)
        .expect("hybrid decrypt");
    let expected: Vec<u8> = (0..70_000usize).map(|i| (i % 253) as u8).collect();
    assert_eq!(std::fs::read(&out).expect("read out"), expected);
    let _ = std::fs::remove_file(&out);
}

#[test]
fn java_vault_imports() {
    let container = fixture_text("cross_vault.vault");
    let contents = import_vault_from_str(&container, b"VaultCross42").expect("vault import");
    assert_eq!(contents.username, "alice");
    assert_eq!(contents.exported_at_ms, 1735689600000);
    assert_eq!(&*contents.keys.aes_key, &aes_key()[..]);
    assert_eq!(&*contents.keys.blowfish_key, &blowfish_key()[..]);
    assert_eq!(&*contents.keys.file_key, &file_key()[..]);
    assert_eq!(
        &*contents.keys.rsa_private_key,
        &std::fs::read(fixture("cross_privkey.der")).expect("read priv der")[..]
    );
    let pub_key = import_public_key_pem(&fixture_text("cross_pubkey.pem")).expect("pem");
    assert_eq!(
        contents.keys.rsa_public_key,
        public_key_der(&pub_key).expect("der")
    );

    assert!(import_vault_from_str(&container, b"WrongVault42").is_err());
}
