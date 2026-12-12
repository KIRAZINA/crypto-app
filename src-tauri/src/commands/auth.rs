use tauri::State;

use crate::error::AppError;
use crate::state::{AppState, AuthService, UserSessionInfo};

fn flatten_join<T>(joined: Result<T, tokio::task::JoinError>) -> Result<T, AppError> {
    joined.map_err(|e| AppError::internal(format!("background task failed: {e}")))
}

#[tauri::command]
pub async fn register_user(
    state: State<'_, AppState>,
    username: String,
    password: String,
) -> Result<UserSessionInfo, AppError> {
    let state = (*state).clone();
    let joined =
        tokio::task::spawn_blocking(move || AuthService::register(&state, &username, &password))
            .await;
    flatten_join(joined)?
}

#[tauri::command]
pub async fn login_user(
    state: State<'_, AppState>,
    username: String,
    password: String,
) -> Result<UserSessionInfo, AppError> {
    let state = (*state).clone();
    let joined =
        tokio::task::spawn_blocking(move || AuthService::login(&state, &username, &password)).await;
    flatten_join(joined)?
}

#[tauri::command]
pub fn logout_user(state: State<'_, AppState>) -> Result<(), AppError> {
    AuthService::logout(&state)
}

#[tauri::command]
pub fn get_session_status(state: State<'_, AppState>) -> Result<Option<UserSessionInfo>, AppError> {
    state.session_info()
}

#[tauri::command]
pub async fn change_password(
    state: State<'_, AppState>,
    current_password: String,
    new_password: String,
) -> Result<(), AppError> {
    let state = (*state).clone();
    let joined = tokio::task::spawn_blocking(move || {
        AuthService::change_password(&state, &current_password, &new_password)
    })
    .await;
    flatten_join(joined)?
}
