use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::error::{CryptoError, CryptoResult};
use super::symmetric::{gcm_decrypt, gcm_encrypt, GCM_IV_LENGTH, GCM_TAG_LENGTH};

pub const SALT_LENGTH: usize = 16;
pub const KEY_LENGTH: usize = 32;
/// Matches Java `SecurityDefaults.PBKDF2_ITERATIONS`.
pub const DEFAULT_ITERATIONS: u32 = 600_000;

/// Generates a 16-byte random salt, Base64-encoded (Java-compatible).
pub fn generate_salt() -> String {
    let mut salt = [0u8; SALT_LENGTH];
    OsRng.fill_bytes(&mut salt);
    B64.encode(salt)
}

/// PBKDF2-HMAC-SHA256 key derivation producing a 32-byte master key.
/// `password` is taken as raw bytes (UTF-8); Java's PBEKeySpec encoding is
/// byte-identical for ASCII passwords.
pub fn derive_master_key(
    password: &[u8],
    salt_b64: &str,
    iterations: u32,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    if password.is_empty() {
        return Err(CryptoError::InvalidArgument(
            "password cannot be empty".to_string(),
        ));
    }
    if iterations == 0 {
        return Err(CryptoError::InvalidArgument(
            "iterations must be greater than zero".to_string(),
        ));
    }
    let salt = B64.decode(salt_b64)?;
    if salt.is_empty() {
        return Err(CryptoError::InvalidArgument(
            "salt cannot be empty".to_string(),
        ));
    }
    let mut out = Zeroizing::new(vec![0u8; KEY_LENGTH]);
    pbkdf2::pbkdf2_hmac::<Sha256>(password, &salt, iterations, &mut out);
    Ok(out)
}

/// Encrypts with a master key: Base64(IV[12] || ciphertext||tag), optional AAD.
pub fn encrypt_with_master_key(
    data: &[u8],
    master_key: &[u8],
    aad: Option<&[u8]>,
) -> CryptoResult<String> {
    let mut iv = [0u8; GCM_IV_LENGTH];
    OsRng.fill_bytes(&mut iv);
    let ct = gcm_encrypt(master_key, &iv, data, aad.unwrap_or(&[]))?;
    let mut out = Vec::with_capacity(iv.len() + ct.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(B64.encode(out))
}

/// Decrypts a master-key ciphertext produced by `encrypt_with_master_key`.
pub fn decrypt_with_master_key(
    encrypted_data: &str,
    master_key: &[u8],
    aad: Option<&[u8]>,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    let decoded = B64.decode(encrypted_data)?;
    if decoded.len() < GCM_IV_LENGTH + GCM_TAG_LENGTH {
        return Err(CryptoError::MalformedCiphertext(
            "master-key ciphertext too short".to_string(),
        ));
    }
    let (iv, ct) = decoded.split_at(GCM_IV_LENGTH);
    let pt = gcm_decrypt(master_key, iv, ct, aad.unwrap_or(&[]))?;
    Ok(Zeroizing::new(pt))
}

/// Hashes a password with bcrypt at the default cost (Java jBCrypt uses the
/// default gensalt cost of 10, which matches `bcrypt` crate defaults).
pub fn hash_password(password: &str) -> CryptoResult<String> {
    bcrypt::hash(password, bcrypt::DEFAULT_COST)
        .map_err(|e| CryptoError::InvalidArgument(format!("bcrypt hashing failed: {e}")))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    bcrypt::verify(password, hash).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::key_wrap_aad;

    #[test]
    fn salt_is_16_bytes_base64() {
        let salt = generate_salt();
        assert_eq!(B64.decode(salt).expect("decode").len(), 16);
        assert_ne!(generate_salt(), generate_salt());
    }

    #[test]
    fn derive_and_encrypt_round_trip_low_iterations() {
        let salt = generate_salt();
        let key = derive_master_key(b"correct horse battery staple", &salt, 1_000).expect("derive");
        let aad = key_wrap_aad("alice", crate::crypto::purposes::AES_KEY);
        let ct = encrypt_with_master_key(b"wrapped secret", &key, Some(&aad)).expect("encrypt");
        let pt = decrypt_with_master_key(&ct, &key, Some(&aad)).expect("decrypt");
        assert_eq!(&*pt, b"wrapped secret");
    }

    #[test]
    fn wrong_aad_fails() {
        let salt = generate_salt();
        let key = derive_master_key(b"password123", &salt, 1_000).expect("derive");
        let ct = encrypt_with_master_key(
            b"data",
            &key,
            Some(&key_wrap_aad("alice", crate::crypto::purposes::AES_KEY)),
        )
        .expect("encrypt");
        assert!(decrypt_with_master_key(
            &ct,
            &key,
            Some(&key_wrap_aad("bob", crate::crypto::purposes::AES_KEY))
        )
        .is_err());
    }

    #[test]
    fn empty_password_rejected() {
        let salt = generate_salt();
        assert!(derive_master_key(b"", &salt, 1_000).is_err());
    }

    #[test]
    fn bcrypt_hash_verify_round_trip() {
        let hash = hash_password("hunter2").expect("hash");
        assert!(verify_password("hunter2", &hash));
        assert!(!verify_password("hunter3", &hash));
    }
}
