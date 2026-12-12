use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::rngs::OsRng;
use rsa::{
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey},
    traits::PublicKeyParts,
    Oaep, RsaPrivateKey, RsaPublicKey,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::error::{CryptoError, CryptoResult};
use super::symmetric::{gcm_decrypt, gcm_encrypt, generate_aes_key, GCM_IV_LENGTH};

pub const PEM_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
pub const PEM_END: &str = "-----END PUBLIC KEY-----";
const PEM_LINE_LENGTH: usize = 64;
pub const MIN_RSA_BITS: usize = 2048;
pub const RSA_KEY_BITS: usize = 2048;
/// RSA-2048 with OAEP-SHA256 plaintext ceiling (Java-compatible).
pub const RSA_MAX_PLAINTEXT_BYTES: usize = 190;

pub const HYBRID_TEXT_PREFIX: &str = "CRYP-HYBRID-V1:";
const HYBRID_TEXT_AAD: &[u8] = b"CRYP-HYBRID-TEXT-V1";

fn rsa_err(e: impl std::fmt::Display) -> CryptoError {
    CryptoError::Rsa(e.to_string())
}

/// Generates a 2048-bit RSA keypair. Returns (SPKI DER public key,
/// PKCS#8 DER private key zeroized on drop).
pub fn generate_rsa_keypair() -> CryptoResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let priv_key = RsaPrivateKey::new(&mut OsRng, RSA_KEY_BITS).map_err(rsa_err)?;
    let pub_der = priv_key
        .to_public_key()
        .to_public_key_der()
        .map_err(rsa_err)?
        .as_bytes()
        .to_vec();
    let priv_der = priv_key
        .to_pkcs8_der()
        .map_err(rsa_err)?
        .as_bytes()
        .to_vec();
    Ok((pub_der, Zeroizing::new(priv_der)))
}

pub fn public_key_der(public_key: &RsaPublicKey) -> CryptoResult<Vec<u8>> {
    Ok(public_key
        .to_public_key_der()
        .map_err(rsa_err)?
        .as_bytes()
        .to_vec())
}

pub fn import_private_key_der(der: &[u8]) -> CryptoResult<RsaPrivateKey> {
    let key = RsaPrivateKey::from_pkcs8_der(der).map_err(rsa_err)?;
    if key.n().bits() < MIN_RSA_BITS {
        return Err(CryptoError::WeakKey {
            bits: key.n().bits(),
        });
    }
    Ok(key)
}

/// Exports an SPKI DER public key as PEM with 64-character lines.
pub fn export_public_key_pem(der: &[u8]) -> String {
    let encoded = B64.encode(der);
    let mut pem = String::with_capacity(encoded.len() + 64);
    pem.push_str(PEM_BEGIN);
    pem.push('\n');
    let mut offset = 0;
    while offset < encoded.len() {
        let end = (offset + PEM_LINE_LENGTH).min(encoded.len());
        pem.push_str(&encoded[offset..end]);
        pem.push('\n');
        offset = end;
    }
    pem.push_str(PEM_END);
    pem.push('\n');
    pem
}

/// Imports a PEM public key, enforcing the Java framing rules and the
/// 2048-bit minimum key size.
pub fn import_public_key_pem(pem: &str) -> CryptoResult<RsaPublicKey> {
    let trimmed = pem.trim();
    if !trimmed.starts_with(PEM_BEGIN) || !trimmed.ends_with(PEM_END) {
        return Err(CryptoError::MalformedPem(
            "expected '-----BEGIN PUBLIC KEY-----' / '-----END PUBLIC KEY-----' framing"
                .to_string(),
        ));
    }
    let body: String = trimmed[PEM_BEGIN.len()..trimmed.len() - PEM_END.len()]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if body.is_empty() {
        return Err(CryptoError::MalformedPem("empty key material".to_string()));
    }
    let der = B64
        .decode(&body)
        .map_err(|_| CryptoError::MalformedPem("Base64 decoding failed".to_string()))?;
    import_public_key_der(&der)
}

pub fn import_public_key_der(der: &[u8]) -> CryptoResult<RsaPublicKey> {
    let key = RsaPublicKey::from_public_key_der(der)
        .map_err(|_| CryptoError::MalformedPem("not an X.509 RSA public key".to_string()))?;
    let bits = key.n().bits();
    if bits < MIN_RSA_BITS {
        return Err(CryptoError::WeakKey { bits });
    }
    Ok(key)
}

/// Uppercase colon-separated SHA-256 fingerprint of the SPKI DER encoding.
pub fn compute_public_key_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(digest.len() * 3 - 1);
    for (i, byte) in digest.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

fn check_rsa_plaintext_len(len: usize) -> CryptoResult<()> {
    if len > RSA_MAX_PLAINTEXT_BYTES {
        return Err(CryptoError::PlaintextTooLong {
            actual: len,
            max: RSA_MAX_PLAINTEXT_BYTES,
        });
    }
    Ok(())
}

fn oaep() -> Oaep {
    // Java's shorthand transformation "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
    // pairs a SHA-256 OAEP digest with MGF1-SHA1 (SunJCE default), so the
    // Rust side must mirror that combination for wire compatibility.
    Oaep::new_with_mgf_hash::<Sha256, sha1::Sha1>()
}

/// RSA-OAEP-SHA256 text encryption; returns Base64(ciphertext).
pub fn encrypt_rsa(input: &str, public_key: &RsaPublicKey) -> CryptoResult<String> {
    let bytes = encrypt_rsa_bytes(input.as_bytes(), public_key)?;
    Ok(B64.encode(bytes))
}

pub fn decrypt_rsa(input: &str, private_key: &RsaPrivateKey) -> CryptoResult<String> {
    let decoded = B64.decode(input)?;
    let pt = decrypt_rsa_bytes(&decoded, private_key)?;
    String::from_utf8(pt.to_vec())
        .map_err(|_| CryptoError::MalformedCiphertext("plaintext is not valid UTF-8".into()))
}

/// Raw RSA-OAEP-SHA256 encryption (hybrid key wrapping).
pub fn encrypt_rsa_bytes(plaintext: &[u8], public_key: &RsaPublicKey) -> CryptoResult<Vec<u8>> {
    check_rsa_plaintext_len(plaintext.len())?;
    public_key
        .encrypt(&mut OsRng, oaep(), plaintext)
        .map_err(rsa_err)
}

pub fn decrypt_rsa_bytes(
    ciphertext: &[u8],
    private_key: &RsaPrivateKey,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    let pt = private_key
        .decrypt(oaep(), ciphertext)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(pt))
}

/// Hybrid text: `CRYP-HYBRID-V1:<wrappedKeyB64>:<ivB64>:<ciphertextB64>`
/// with AES-256-GCM AAD `CRYP-HYBRID-TEXT-V1`.
pub fn encrypt_hybrid_text(
    plaintext: &str,
    recipient_public_key: &RsaPublicKey,
) -> CryptoResult<String> {
    let ephemeral = generate_aes_key();
    let wrapped = encrypt_rsa_bytes(&ephemeral, recipient_public_key)?;
    let iv = super::symmetric::random_bytes(GCM_IV_LENGTH);
    let ct = gcm_encrypt(&ephemeral, &iv, plaintext.as_bytes(), HYBRID_TEXT_AAD)?;
    Ok(format!(
        "{}{}:{}:{}",
        HYBRID_TEXT_PREFIX,
        B64.encode(wrapped),
        B64.encode(iv),
        B64.encode(ct)
    ))
}

pub fn decrypt_hybrid_text(
    envelope: &str,
    recipient_private_key: &RsaPrivateKey,
) -> CryptoResult<String> {
    let rest = envelope.strip_prefix(HYBRID_TEXT_PREFIX).ok_or_else(|| {
        CryptoError::MalformedFormat("missing 'CRYP-HYBRID-V1:' prefix".to_string())
    })?;
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(CryptoError::MalformedFormat(
            "expected wrappedKey:iv:ciphertext fields".to_string(),
        ));
    }
    let decode_field = |field: &str, name: &str| -> CryptoResult<Vec<u8>> {
        B64.decode(field).map_err(|_| {
            CryptoError::MalformedFormat(format!("Base64 decoding failed for {name} field"))
        })
    };
    let wrapped = decode_field(parts[0], "wrapped key")?;
    let iv = decode_field(parts[1], "IV")?;
    let ct = decode_field(parts[2], "ciphertext")?;
    if iv.len() != GCM_IV_LENGTH {
        return Err(CryptoError::InvalidIvLength {
            expected: GCM_IV_LENGTH,
            actual: iv.len(),
        });
    }
    let ephemeral = decrypt_rsa_bytes(&wrapped, recipient_private_key)?;
    let pt = gcm_decrypt(&ephemeral, &iv, &ct, HYBRID_TEXT_AAD)?;
    String::from_utf8(pt)
        .map_err(|_| CryptoError::MalformedCiphertext("plaintext is not valid UTF-8".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    pub(crate) fn shared_keypair() -> &'static (Vec<u8>, Zeroizing<Vec<u8>>) {
        static KEYPAIR: OnceLock<(Vec<u8>, Zeroizing<Vec<u8>>)> = OnceLock::new();
        KEYPAIR.get_or_init(|| generate_rsa_keypair().expect("keygen"))
    }

    #[test]
    fn rsa_text_round_trip() {
        let (pub_der, priv_der) = shared_keypair();
        let pub_key = import_public_key_der(pub_der).expect("import pub");
        let priv_key = import_private_key_der(priv_der).expect("import priv");
        let ct = encrypt_rsa("rsa secret", &pub_key).expect("encrypt");
        assert_eq!(decrypt_rsa(&ct, &priv_key).expect("decrypt"), "rsa secret");
    }

    #[test]
    fn rsa_oversized_plaintext_rejected() {
        let (pub_der, _) = shared_keypair();
        let pub_key = import_public_key_der(pub_der).expect("import pub");
        let big = "a".repeat(RSA_MAX_PLAINTEXT_BYTES + 1);
        assert!(matches!(
            encrypt_rsa(&big, &pub_key),
            Err(CryptoError::PlaintextTooLong { .. })
        ));
    }

    #[test]
    fn pem_round_trip_and_fingerprint() {
        let (pub_der, _) = shared_keypair();
        let pem = export_public_key_pem(pub_der);
        assert!(pem.starts_with(PEM_BEGIN));
        let imported = import_public_key_pem(&pem).expect("pem import");
        assert_eq!(public_key_der(&imported).expect("der"), *pub_der);
        let fp = compute_public_key_fingerprint(pub_der);
        assert_eq!(fp.len(), 95);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit() || c == ':'));
        assert_eq!(fp, fp.to_uppercase());
    }

    #[test]
    fn pem_rejects_bad_framing() {
        assert!(matches!(
            import_public_key_pem("not a pem"),
            Err(CryptoError::MalformedPem(_))
        ));
    }

    #[test]
    fn hybrid_text_round_trip() {
        let (pub_der, priv_der) = shared_keypair();
        let pub_key = import_public_key_der(pub_der).expect("import pub");
        let priv_key = import_private_key_der(priv_der).expect("import priv");
        let envelope = encrypt_hybrid_text("hybrid hello", &pub_key).expect("hybrid encrypt");
        assert!(envelope.starts_with(HYBRID_TEXT_PREFIX));
        assert_eq!(
            decrypt_hybrid_text(&envelope, &priv_key).expect("hybrid decrypt"),
            "hybrid hello"
        );
    }
}
