use tauri::State;

use crate::crypto::asymmetric::{
    compute_public_key_fingerprint, decrypt_hybrid_text, decrypt_rsa, encrypt_hybrid_text,
    encrypt_rsa, import_public_key_pem, public_key_der,
};
use crate::crypto::symmetric::{decrypt_aes, decrypt_blowfish, encrypt_aes, encrypt_blowfish};
use crate::error::AppError;
use crate::state::AppState;

fn normalize(algorithm: &str) -> String {
    algorithm.trim().to_ascii_uppercase()
}

fn require_recipient_pem(recipient_pem: &Option<String>) -> Result<String, AppError> {
    recipient_pem
        .clone()
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| {
            AppError::validation("Recipient public key PEM is required for this algorithm")
        })
}

#[tauri::command]
pub fn encrypt_text(
    state: State<'_, AppState>,
    algorithm: String,
    plaintext: String,
    recipient_pem: Option<String>,
) -> Result<String, AppError> {
    match normalize(&algorithm).as_str() {
        "AES" => {
            let snapshot = state.snapshot_keys()?;
            encrypt_aes(&plaintext, &snapshot.aes_key).map_err(AppError::from)
        }
        "BLOWFISH" => {
            let snapshot = state.snapshot_keys()?;
            encrypt_blowfish(&plaintext, &snapshot.blowfish_key).map_err(AppError::from)
        }
        "RSA" => {
            let pem = require_recipient_pem(&recipient_pem)?;
            let public_key = import_public_key_pem(&pem).map_err(AppError::from)?;
            encrypt_rsa(&plaintext, &public_key).map_err(AppError::from)
        }
        "HYBRID" => {
            let pem = require_recipient_pem(&recipient_pem)?;
            let public_key = import_public_key_pem(&pem).map_err(AppError::from)?;
            encrypt_hybrid_text(&plaintext, &public_key).map_err(AppError::from)
        }
        other => Err(AppError::validation(format!(
            "Unsupported algorithm: {other}"
        ))),
    }
}

#[tauri::command]
pub fn decrypt_text(
    state: State<'_, AppState>,
    algorithm: String,
    ciphertext: String,
) -> Result<String, AppError> {
    match normalize(&algorithm).as_str() {
        "AES" => {
            let snapshot = state.snapshot_keys()?;
            decrypt_aes(&ciphertext, &snapshot.aes_key).map_err(AppError::from)
        }
        "BLOWFISH" => {
            let snapshot = state.snapshot_keys()?;
            decrypt_blowfish(&ciphertext, &snapshot.blowfish_key).map_err(AppError::from)
        }
        "RSA" => {
            let private_key = state.rsa_private_key()?;
            decrypt_rsa(&ciphertext, &private_key).map_err(AppError::from)
        }
        "HYBRID" => {
            let private_key = state.rsa_private_key()?;
            decrypt_hybrid_text(&ciphertext, &private_key).map_err(AppError::from)
        }
        other => Err(AppError::validation(format!(
            "Unsupported algorithm: {other}"
        ))),
    }
}

/// Validates a recipient PEM and returns its SHA-256 fingerprint so the UI
/// can preview exactly which key will receive a hybrid/RSA payload.
#[tauri::command]
pub fn inspect_recipient_pem(pem: String) -> Result<String, AppError> {
    let public_key = import_public_key_pem(&pem).map_err(AppError::from)?;
    let der = public_key_der(&public_key).map_err(AppError::from)?;
    Ok(compute_public_key_fingerprint(&der))
}
