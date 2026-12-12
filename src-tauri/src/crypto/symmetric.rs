use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use blowfish::{
    cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit},
    Blowfish,
};
use cbc::{Decryptor, Encryptor};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::error::{CryptoError, CryptoResult};

pub const GCM_IV_LENGTH: usize = 12;
pub const GCM_TAG_LENGTH: usize = 16;
pub const AES_KEY_LENGTH: usize = 32;
pub const BLOWFISH_KEY_LENGTH: usize = 16;
pub const BLOWFISH_IV_LENGTH: usize = 8;
pub const HMAC_LENGTH: usize = 32;

type BlowfishCbcEnc = Encryptor<Blowfish>;
type BlowfishCbcDec = Decryptor<Blowfish>;
type HmacSha256 = Hmac<Sha256>;

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    OsRng.fill_bytes(&mut buf);
    buf
}

pub fn aes256(key: &[u8]) -> CryptoResult<Aes256Gcm> {
    if key.len() != AES_KEY_LENGTH {
        return Err(CryptoError::InvalidKeyLength {
            expected: AES_KEY_LENGTH,
            actual: key.len(),
        });
    }
    Ok(
        Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength {
            expected: AES_KEY_LENGTH,
            actual: key.len(),
        })?,
    )
}

/// AES-256-GCM encryption with an explicit IV; returns ciphertext||tag.
pub(crate) fn gcm_encrypt(
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> CryptoResult<Vec<u8>> {
    if iv.len() != GCM_IV_LENGTH {
        return Err(CryptoError::InvalidIvLength {
            expected: GCM_IV_LENGTH,
            actual: iv.len(),
        });
    }
    let cipher = aes256(key)?;
    cipher
        .encrypt(
            Nonce::from_slice(iv),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// AES-256-GCM decryption with an explicit IV; input is ciphertext||tag.
pub(crate) fn gcm_decrypt(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> CryptoResult<Vec<u8>> {
    if iv.len() != GCM_IV_LENGTH {
        return Err(CryptoError::InvalidIvLength {
            expected: GCM_IV_LENGTH,
            actual: iv.len(),
        });
    }
    if ciphertext.len() < GCM_TAG_LENGTH {
        return Err(CryptoError::MalformedCiphertext(
            "ciphertext shorter than GCM tag".to_string(),
        ));
    }
    let cipher = aes256(key)?;
    cipher
        .decrypt(
            Nonce::from_slice(iv),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

pub fn generate_aes_key() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(random_bytes(AES_KEY_LENGTH))
}

pub fn generate_blowfish_key() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(random_bytes(BLOWFISH_KEY_LENGTH))
}

/// Java-compatible AES text encryption: Base64(IV[12] || ciphertext||tag),
/// no AAD.
pub fn encrypt_aes(input: &str, key: &[u8]) -> CryptoResult<String> {
    let iv = random_bytes(GCM_IV_LENGTH);
    let ct = gcm_encrypt(key, &iv, input.as_bytes(), &[])?;
    let mut out = Vec::with_capacity(iv.len() + ct.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(B64.encode(out))
}

pub fn decrypt_aes(input: &str, key: &[u8]) -> CryptoResult<String> {
    let decoded = B64.decode(input)?;
    if decoded.len() < GCM_IV_LENGTH + GCM_TAG_LENGTH {
        return Err(CryptoError::MalformedCiphertext(
            "AES ciphertext too short".to_string(),
        ));
    }
    let (iv, ct) = decoded.split_at(GCM_IV_LENGTH);
    let pt = gcm_decrypt(key, iv, ct, &[])?;
    String::from_utf8(pt)
        .map_err(|_| CryptoError::MalformedCiphertext("plaintext is not valid UTF-8".into()))
}

fn derive_subkey(source_key: &[u8], context: &str) -> CryptoResult<Vec<u8>> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(source_key).map_err(|_| {
        CryptoError::InvalidKeyLength {
            expected: source_key.len(),
            actual: source_key.len(),
        }
    })?;
    mac.update(context.as_bytes());
    Ok(mac.finalize().into_bytes().to_vec())
}

fn compute_hmac(data: &[u8], blowfish_key: &[u8]) -> CryptoResult<Vec<u8>> {
    let auth_key = derive_subkey(blowfish_key, "authentication")?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&auth_key).map_err(|_| {
        CryptoError::InvalidKeyLength {
            expected: auth_key.len(),
            actual: auth_key.len(),
        }
    })?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Java-compatible Blowfish text encryption:
/// Base64(IV[8] || Blowfish-CBC/PKCS5 ciphertext || HMAC-SHA256[32]).
/// The CBC key is HMAC-SHA256(key, "encryption") (32 bytes) and the MAC key
/// is HMAC-SHA256(key, "authentication"), matching the Java service.
pub fn encrypt_blowfish(input: &str, key: &[u8]) -> CryptoResult<String> {
    let enc_key = derive_subkey(key, "encryption")?;
    let iv = random_bytes(BLOWFISH_IV_LENGTH);
    let cipher = BlowfishCbcEnc::new_from_slices(&enc_key, &iv).map_err(|_| {
        CryptoError::InvalidKeyLength {
            expected: enc_key.len(),
            actual: enc_key.len(),
        }
    })?;
    let ct =
        cipher.encrypt_padded_vec_mut::<blowfish::cipher::block_padding::Pkcs7>(input.as_bytes());

    let mut iv_and_ct = Vec::with_capacity(iv.len() + ct.len());
    iv_and_ct.extend_from_slice(&iv);
    iv_and_ct.extend_from_slice(&ct);
    let mac = compute_hmac(&iv_and_ct, key)?;

    let mut out = iv_and_ct;
    out.extend_from_slice(&mac);
    Ok(B64.encode(out))
}

pub fn decrypt_blowfish(input: &str, key: &[u8]) -> CryptoResult<String> {
    let decoded = B64.decode(input)?;
    if decoded.len() <= BLOWFISH_IV_LENGTH + HMAC_LENGTH {
        return Err(CryptoError::MalformedCiphertext(
            "Blowfish ciphertext too short".to_string(),
        ));
    }
    let ct_len = decoded.len() - BLOWFISH_IV_LENGTH - HMAC_LENGTH;
    if ct_len % BLOWFISH_IV_LENGTH != 0 {
        return Err(CryptoError::MalformedCiphertext(
            "Blowfish ciphertext length is not a block multiple".to_string(),
        ));
    }
    let (iv, rest) = decoded.split_at(BLOWFISH_IV_LENGTH);
    let (ct, received_mac) = rest.split_at(ct_len);

    // Verify integrity before decrypting (encrypt-then-MAC), constant-time.
    let computed_mac = compute_hmac(&decoded[..BLOWFISH_IV_LENGTH + ct_len], key)?;
    if received_mac.ct_eq(computed_mac.as_slice()).unwrap_u8() != 1 {
        return Err(CryptoError::AuthenticationFailed);
    }

    let enc_key = derive_subkey(key, "encryption")?;
    let cipher = BlowfishCbcDec::new_from_slices(&enc_key, iv).map_err(|_| {
        CryptoError::InvalidIvLength {
            expected: BLOWFISH_IV_LENGTH,
            actual: iv.len(),
        }
    })?;
    let pt = cipher
        .decrypt_padded_vec_mut::<blowfish::cipher::block_padding::Pkcs7>(ct)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    String::from_utf8(pt)
        .map_err(|_| CryptoError::MalformedCiphertext("plaintext is not valid UTF-8".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_round_trip() {
        let key = generate_aes_key();
        let ct = encrypt_aes("hello aes", &key).expect("encrypt");
        assert_ne!(ct, "hello aes");
        let pt = decrypt_aes(&ct, &key).expect("decrypt");
        assert_eq!(pt, "hello aes");
    }

    #[test]
    fn aes_wrong_key_fails() {
        let key = generate_aes_key();
        let other = generate_aes_key();
        let ct = encrypt_aes("secret", &key).expect("encrypt");
        assert!(decrypt_aes(&ct, &other).is_err());
    }

    #[test]
    fn blowfish_round_trip() {
        let key = generate_blowfish_key();
        let ct = encrypt_blowfish("hello blowfish", &key).expect("encrypt");
        let pt = decrypt_blowfish(&ct, &key).expect("decrypt");
        assert_eq!(pt, "hello blowfish");
    }

    #[test]
    fn blowfish_tamper_fails_authentication() {
        let key = generate_blowfish_key();
        let mut ct = encrypt_blowfish("integrity matters", &key).expect("encrypt");
        // Flip a character inside the Base64 body (not padding).
        let idx = 4;
        let replacement = if ct.as_bytes()[idx] == b'A' { 'B' } else { 'A' };
        ct.replace_range(idx..idx + 1, &replacement.to_string());
        let err = decrypt_blowfish(&ct, &key);
        assert!(matches!(err, Err(CryptoError::AuthenticationFailed)));
    }

    #[test]
    fn blowfish_wrong_key_fails() {
        let key = generate_blowfish_key();
        let other = generate_blowfish_key();
        let ct = encrypt_blowfish("secret", &key).expect("encrypt");
        assert!(decrypt_blowfish(&ct, &other).is_err());
    }

    #[test]
    fn invalid_key_length_rejected() {
        assert!(matches!(
            encrypt_aes("x", &[0u8; 16]),
            Err(CryptoError::InvalidKeyLength { .. })
        ));
    }
}
