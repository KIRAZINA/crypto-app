use std::collections::HashMap;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use zeroize::Zeroizing;

use super::error::{CryptoError, CryptoResult};
use super::kdf::{derive_master_key, generate_salt, DEFAULT_ITERATIONS};
use super::symmetric::{gcm_decrypt, gcm_encrypt, random_bytes};

pub const VAULT_PREFIX: &str = "CRYP-VAULT-V1";
const VAULT_IV_LENGTH: usize = 12;
const MAX_ITERATIONS: u32 = 5_000_000;
const MIN_SALT_LENGTH: usize = 8;

/// The five raw user keys carried by a vault backup.
pub struct VaultKeyBundle {
    pub aes_key: Zeroizing<Vec<u8>>,
    pub rsa_public_key: Vec<u8>,
    pub rsa_private_key: Zeroizing<Vec<u8>>,
    pub blowfish_key: Zeroizing<Vec<u8>>,
    pub file_key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for VaultKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKeyBundle")
            .field("aes_key_len", &self.aes_key.len())
            .field("rsa_public_key_len", &self.rsa_public_key.len())
            .field("rsa_private_key_len", &self.rsa_private_key.len())
            .field("blowfish_key_len", &self.blowfish_key.len())
            .field("file_key_len", &self.file_key.len())
            .finish_non_exhaustive()
    }
}

/// Decrypted vault contents: keys plus the embedded username/timestamp.
pub struct VaultContents {
    pub username: String,
    pub exported_at_ms: i64,
    pub keys: VaultKeyBundle,
}

fn aad_for(username: &str) -> Vec<u8> {
    format!("{VAULT_PREFIX}:{username}").into_bytes()
}

fn serialize_payload(username: &str, keys: &VaultKeyBundle, exported_at_ms: i64) -> Vec<u8> {
    let payload = format!(
        "username={}\nexportedAt={}\naesKey={}\nrsaPublicKey={}\nrsaPrivateKey={}\nblowfishKey={}\nfileKey={}",
        B64.encode(username.as_bytes()),
        exported_at_ms,
        B64.encode(&keys.aes_key),
        B64.encode(&keys.rsa_public_key),
        B64.encode(&keys.rsa_private_key),
        B64.encode(&keys.blowfish_key),
        B64.encode(&keys.file_key),
    );
    payload.into_bytes()
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Builds a `CRYP-VAULT-V1` container string for `username` under a key
/// derived from `vault_password` at the default PBKDF2 iteration count.
pub fn export_vault_to_string(
    username: &str,
    keys: &VaultKeyBundle,
    vault_password: &[u8],
) -> CryptoResult<String> {
    if username.trim().is_empty() {
        return Err(CryptoError::InvalidArgument(
            "username cannot be empty".to_string(),
        ));
    }
    if vault_password.is_empty() {
        return Err(CryptoError::InvalidArgument(
            "vault password cannot be empty".to_string(),
        ));
    }
    let salt_b64 = generate_salt();
    let master = derive_master_key(vault_password, &salt_b64, DEFAULT_ITERATIONS)?;
    let payload = Zeroizing::new(serialize_payload(username, keys, now_millis()));
    let iv = random_bytes(VAULT_IV_LENGTH);
    let ct = gcm_encrypt(&master, &iv, &payload, &aad_for(username))?;
    Ok(format!(
        "{VAULT_PREFIX}:{DEFAULT_ITERATIONS}:{salt_b64}:{}:{}:{}",
        B64.encode(iv),
        B64.encode(username.as_bytes()),
        B64.encode(ct)
    ))
}

fn decode_container_field(field: &str, name: &str) -> CryptoResult<Vec<u8>> {
    B64.decode(field).map_err(|_| {
        CryptoError::MalformedFormat(format!("Base64 decoding failed for {name} field"))
    })
}

/// Parses and decrypts a `CRYP-VAULT-V1` container, cross-checking the
/// header username against the embedded payload username.
pub fn import_vault_from_str(
    container_text: &str,
    vault_password: &[u8],
) -> CryptoResult<VaultContents> {
    if vault_password.is_empty() {
        return Err(CryptoError::InvalidArgument(
            "vault password cannot be empty".to_string(),
        ));
    }
    let trimmed = container_text.trim();
    if trimmed.is_empty() {
        return Err(CryptoError::MalformedFormat(
            "empty vault content".to_string(),
        ));
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 6 || parts[0] != VAULT_PREFIX {
        return Err(CryptoError::MalformedFormat(
            "expected CRYP-VAULT-V1:<iterations>:<salt>:<iv>:<username>:<ciphertext>".to_string(),
        ));
    }
    let iterations: u32 = parts[1]
        .parse()
        .map_err(|_| CryptoError::MalformedFormat("invalid iteration count".to_string()))?;
    if iterations == 0 || iterations > MAX_ITERATIONS {
        return Err(CryptoError::MalformedFormat(
            "iteration count out of range".to_string(),
        ));
    }
    let salt = decode_container_field(parts[2], "salt")?;
    if salt.len() < MIN_SALT_LENGTH {
        return Err(CryptoError::MalformedFormat("salt too short".to_string()));
    }
    let iv = decode_container_field(parts[3], "IV")?;
    if iv.len() != VAULT_IV_LENGTH {
        return Err(CryptoError::InvalidIvLength {
            expected: VAULT_IV_LENGTH,
            actual: iv.len(),
        });
    }
    let username_bytes = decode_container_field(parts[4], "username")?;
    let username = String::from_utf8(username_bytes)
        .map_err(|_| CryptoError::MalformedFormat("username is not valid UTF-8".into()))?;
    if username.trim().is_empty() {
        return Err(CryptoError::MalformedFormat("empty username".to_string()));
    }
    let cipher_text = decode_container_field(parts[5], "ciphertext")?;
    if cipher_text.is_empty() {
        return Err(CryptoError::MalformedFormat("empty ciphertext".to_string()));
    }

    let master = derive_master_key(vault_password, parts[2], iterations)?;
    let payload = gcm_decrypt(&master, &iv, &cipher_text, &aad_for(&username))
        .map_err(|_| CryptoError::DecryptionFailed)?;
    parse_payload(&payload, &username)
}

fn parse_payload(payload: &[u8], expected_username: &str) -> CryptoResult<VaultContents> {
    let text = String::from_utf8(payload.to_vec())
        .map_err(|_| CryptoError::MalformedFormat("vault payload is not valid UTF-8".into()))?;
    let mut fields: HashMap<String, String> = HashMap::new();
    for line in text.lines() {
        if let Some(sep) = line.find('=') {
            if sep > 0 {
                fields.insert(
                    line[..sep].trim().to_string(),
                    line[sep + 1..].trim().to_string(),
                );
            }
        }
    }
    let required = |name: &str| -> CryptoResult<String> {
        fields
            .get(name)
            .filter(|v| !v.is_empty())
            .cloned()
            .ok_or_else(|| {
                CryptoError::MalformedFormat(format!("corrupt vault payload: missing field {name}"))
            })
    };
    let decode_field = |name: &str| -> CryptoResult<Vec<u8>> {
        let value = required(name)?;
        B64.decode(&value).map_err(|_| {
            CryptoError::MalformedFormat(format!("corrupt vault payload: field {name}"))
        })
    };

    let embedded_username = String::from_utf8(decode_field("username")?)
        .map_err(|_| CryptoError::MalformedFormat("corrupt vault payload".into()))?;
    if embedded_username != expected_username {
        return Err(CryptoError::MalformedFormat(
            "vault payload username does not match the vault header".to_string(),
        ));
    }
    let exported_at_ms: i64 = fields
        .get("exportedAt")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    Ok(VaultContents {
        username: embedded_username,
        exported_at_ms,
        keys: VaultKeyBundle {
            aes_key: Zeroizing::new(decode_field("aesKey")?),
            rsa_public_key: decode_field("rsaPublicKey")?,
            rsa_private_key: Zeroizing::new(decode_field("rsaPrivateKey")?),
            blowfish_key: Zeroizing::new(decode_field("blowfishKey")?),
            file_key: Zeroizing::new(decode_field("fileKey")?),
        },
    })
}

/// Exports a vault container to `destination` atomically (temp + rename).
pub fn export_vault(
    username: &str,
    keys: &VaultKeyBundle,
    vault_password: &[u8],
    destination: &Path,
) -> CryptoResult<()> {
    let container = export_vault_to_string(username, keys, vault_password)?;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let name = destination
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".to_string());
    let temp = parent.join(format!("{name}.tmp-{}", hex::encode(random_bytes(8))));
    let result = (|| -> CryptoResult<()> {
        let mut file = std::fs::File::create(&temp)?;
        file.write_all(container.as_bytes())?;
        file.flush()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
        return result;
    }
    std::fs::rename(&temp, destination)?;
    Ok(())
}

/// Imports a vault container from disk.
pub fn import_vault(path: &Path, vault_password: &[u8]) -> CryptoResult<VaultContents> {
    let text = std::fs::read_to_string(path)?;
    import_vault_from_str(&text, vault_password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::symmetric::{generate_aes_key, generate_blowfish_key};

    fn sample_bundle() -> VaultKeyBundle {
        VaultKeyBundle {
            aes_key: generate_aes_key(),
            rsa_public_key: vec![1, 2, 3, 4],
            rsa_private_key: Zeroizing::new(vec![5, 6, 7, 8]),
            blowfish_key: generate_blowfish_key(),
            file_key: generate_aes_key(),
        }
    }

    #[test]
    fn vault_round_trip_low_level() {
        // Use a tiny iteration count by exporting through the string API is
        // fixed at DEFAULT_ITERATIONS; keep this test but it exercises the
        // real KDF (600k iterations, acceptable once).
        let keys = sample_bundle();
        let aes_before = keys.aes_key.clone();
        let container = export_vault_to_string("alice", &keys, b"VaultPass456").expect("export");
        assert!(container.starts_with("CRYP-VAULT-V1:600000:"));
        let contents = import_vault_from_str(&container, b"VaultPass456").expect("import");
        assert_eq!(contents.username, "alice");
        assert_eq!(contents.keys.aes_key, aes_before);
        assert_eq!(contents.keys.rsa_public_key, vec![1, 2, 3, 4]);
        assert!(contents.exported_at_ms > 0);
    }

    #[test]
    fn vault_wrong_password_fails() {
        let keys = sample_bundle();
        let container = export_vault_to_string("alice", &keys, b"VaultPass456").expect("export");
        assert!(import_vault_from_str(&container, b"WrongPass789").is_err());
    }
}
