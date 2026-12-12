pub mod asymmetric;
pub mod error;
pub mod file_crypto;
pub mod kdf;
pub mod symmetric;
pub mod vault;

pub use error::{CryptoError, CryptoResult};

/// Canonical AAD binding a master-key-wrapped secret to its owner and
/// purpose: UTF-8 `"{username}:{purpose}"` (mirrors Java `KeyWrapContext`).
pub fn key_wrap_aad(username: &str, purpose: &str) -> Vec<u8> {
    format!("{username}:{purpose}").into_bytes()
}

pub mod purposes {
    pub const AES_KEY: &str = "AES_KEY";
    pub const RSA_PUBLIC_KEY: &str = "RSA_PUBLIC_KEY";
    pub const RSA_PRIVATE_KEY: &str = "RSA_PRIVATE_KEY";
    pub const BLOWFISH_KEY: &str = "BLOWFISH_KEY";
    pub const FILE_KEY: &str = "FILE_KEY";
}
