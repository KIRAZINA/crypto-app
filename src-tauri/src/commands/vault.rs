use std::path::PathBuf;

use tauri::State;

use crate::error::AppError;
use crate::state::{AppState, AuthService, UserSessionInfo};

#[tauri::command]
pub async fn export_vault(
    state: State<'_, AppState>,
    account_password: String,
    vault_password: String,
    destination_path: String,
) -> Result<(), AppError> {
    let state = (*state).clone();
    let joined = tokio::task::spawn_blocking(move || {
        AuthService::export_vault(
            &state,
            &account_password,
            &vault_password,
            &PathBuf::from(destination_path),
        )
    })
    .await;
    joined.map_err(|e| AppError::internal(format!("background task failed: {e}")))?
}

#[tauri::command]
pub async fn import_vault(
    state: State<'_, AppState>,
    vault_path: String,
    vault_password: String,
    target_username: Option<String>,
    new_account_password: String,
) -> Result<UserSessionInfo, AppError> {
    let state = (*state).clone();
    let joined = tokio::task::spawn_blocking(move || {
        AuthService::import_vault(
            &state,
            &PathBuf::from(vault_path),
            &vault_password,
            target_username.as_deref(),
            &new_account_password,
        )
    })
    .await;
    joined.map_err(|e| AppError::internal(format!("background task failed: {e}")))?
}
