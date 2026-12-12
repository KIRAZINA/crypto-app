use std::path::{Path, PathBuf};

use serde::Serialize;
use tauri::ipc::Channel;
use tauri::State;

use crate::crypto::asymmetric::import_public_key_pem;
use crate::crypto::file_crypto::{
    decrypt_file_with_private_key_progress, decrypt_file_with_progress,
    encrypt_file_for_recipient_with_progress, encrypt_file_with_progress,
};
use crate::db::{EncryptedFileRecord, NewEncryptedFile};
use crate::error::AppError;
use crate::state::{now_local_iso, AppState};

#[derive(Debug, Clone, Serialize)]
pub struct EncryptedFileDto {
    pub id: i64,
    pub user_id: i64,
    pub original_name: String,
    pub encrypted_path: String,
    pub algorithm: String,
    pub file_size: i64,
    pub created_at: String,
}

impl From<EncryptedFileRecord> for EncryptedFileDto {
    fn from(r: EncryptedFileRecord) -> Self {
        Self {
            id: r.id,
            user_id: r.user_id,
            original_name: r.original_name,
            encrypted_path: r.encrypted_path,
            algorithm: r.algorithm,
            file_size: r.file_size,
            created_at: r.created_at,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PaginatedFilesDto {
    pub files: Vec<EncryptedFileDto>,
    pub total: i64,
    pub limit: u32,
    pub offset: u32,
}

fn path_file_name(path: &Path) -> Result<String, AppError> {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| AppError::validation(format!("Invalid file path: {}", path.display())))
}

#[tauri::command]
pub async fn encrypt_file(
    state: State<'_, AppState>,
    input_path: String,
    output_dir: String,
    recipient_pem: Option<String>,
    on_progress: Channel<f64>,
) -> Result<EncryptedFileDto, AppError> {
    let state = (*state).clone();
    let snapshot = state.snapshot_keys()?;
    let input = PathBuf::from(&input_path);
    let original_name = path_file_name(&input)?;
    let hybrid = recipient_pem
        .as_ref()
        .map(|p| !p.trim().is_empty())
        .unwrap_or(false);
    let output_dir = PathBuf::from(&output_dir);
    std::fs::create_dir_all(&output_dir).map_err(AppError::from)?;
    let suffix = if hybrid { ".henc" } else { ".enc" };
    let output = output_dir.join(format!("{original_name}{suffix}"));

    let joined = tokio::task::spawn_blocking(move || -> Result<EncryptedFileDto, AppError> {
        let progress_channel = on_progress.clone();
        let cb = move |v: f64| {
            let _ = progress_channel.send(v);
        };
        if hybrid {
            let pem = recipient_pem.unwrap_or_default();
            let public_key = import_public_key_pem(&pem).map_err(AppError::from)?;
            encrypt_file_for_recipient_with_progress(&input, &output, &public_key, Some(&cb))
                .map_err(AppError::from)?;
        } else {
            encrypt_file_with_progress(&input, &output, &snapshot.file_key, Some(&cb))
                .map_err(AppError::from)?;
        }
        let file_size = std::fs::metadata(&output).map_err(AppError::from)?.len() as i64;
        let record = state
            .db()
            .save_encrypted_file(&NewEncryptedFile {
                user_id: snapshot.user_id,
                original_name: original_name.clone(),
                encrypted_path: output.to_string_lossy().into_owned(),
                algorithm: if hybrid {
                    "CRYP-HYBRID-V1".to_string()
                } else {
                    "AES-256-GCM".to_string()
                },
                file_size,
                created_at: now_local_iso(),
            })
            .map_err(AppError::from)?;
        Ok(record.into())
    })
    .await;
    joined.map_err(|e| AppError::internal(format!("background task failed: {e}")))?
}

#[tauri::command]
pub async fn decrypt_file(
    state: State<'_, AppState>,
    input_path: String,
    output_dir: String,
    is_hybrid: bool,
    on_progress: Channel<f64>,
) -> Result<String, AppError> {
    let state = (*state).clone();
    let snapshot = state.snapshot_keys()?;
    let input = PathBuf::from(&input_path);
    let input_name = path_file_name(&input)?;
    let plain_name = input_name
        .strip_suffix(".henc")
        .or_else(|| input_name.strip_suffix(".enc"))
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{input_name}.decrypted"));
    let output_dir = PathBuf::from(&output_dir);
    std::fs::create_dir_all(&output_dir).map_err(AppError::from)?;
    let output = output_dir.join(plain_name);

    let joined = tokio::task::spawn_blocking(move || -> Result<String, AppError> {
        let progress_channel = on_progress.clone();
        let cb = move |v: f64| {
            let _ = progress_channel.send(v);
        };
        if is_hybrid {
            let private_key =
                crate::crypto::asymmetric::import_private_key_der(&snapshot.rsa_private_der)
                    .map_err(AppError::from)?;
            decrypt_file_with_private_key_progress(&input, &output, &private_key, Some(&cb))
                .map_err(AppError::from)?;
        } else {
            decrypt_file_with_progress(&input, &output, &snapshot.file_key, Some(&cb))
                .map_err(AppError::from)?;
        }
        Ok(output.to_string_lossy().into_owned())
    })
    .await;
    joined.map_err(|e| AppError::internal(format!("background task failed: {e}")))?
}

#[tauri::command]
pub fn get_file_history(
    state: State<'_, AppState>,
    limit: u32,
    offset: u32,
) -> Result<PaginatedFilesDto, AppError> {
    let (user_id, _) = state.require_session_user()?;
    if limit == 0 {
        return Err(AppError::validation("limit must be positive"));
    }
    let files = state
        .db()
        .get_encrypted_files_paginated(user_id, limit as i64, offset as i64)
        .map_err(AppError::from)?;
    let total = state
        .db()
        .count_encrypted_files(user_id)
        .map_err(AppError::from)?;
    Ok(PaginatedFilesDto {
        files: files.into_iter().map(EncryptedFileDto::from).collect(),
        total,
        limit,
        offset,
    })
}

#[tauri::command]
pub fn delete_file_record(state: State<'_, AppState>, file_id: i64) -> Result<(), AppError> {
    let (user_id, _) = state.require_session_user()?;
    let deleted = state
        .db()
        .delete_encrypted_file(file_id, user_id)
        .map_err(AppError::from)?;
    if deleted {
        Ok(())
    } else {
        Err(AppError::not_found("Encrypted file record not found"))
    }
}
