use serde::Serialize;

/// Structured error returned to the React frontend over Tauri IPC.
/// Serializes as `{ "code": "...", "message": "..." }`.
#[derive(Debug, Clone, Serialize)]
pub struct AppError {
    pub code: String,
    pub message: String,
}

impl AppError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new("VALIDATION", message)
    }

    pub fn invalid_credentials() -> Self {
        Self::new("INVALID_CREDENTIALS", "Invalid username or password")
    }

    pub fn account_locked(remaining_seconds: i64) -> Self {
        Self::new(
            "ACCOUNT_LOCKED",
            format!("Account temporarily locked. Try again in {remaining_seconds} seconds."),
        )
    }

    pub fn unauthorized() -> Self {
        Self::new("UNAUTHORIZED", "No active session. Please log in again.")
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new("NOT_FOUND", message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new("CONFLICT", message)
    }

    pub fn crypto(message: impl Into<String>) -> Self {
        Self::new("CRYPTO", message)
    }

    pub fn database(message: impl Into<String>) -> Self {
        Self::new("DATABASE", message)
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::new("IO", message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("INTERNAL", message)
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for AppError {}

impl From<crate::crypto::CryptoError> for AppError {
    fn from(e: crate::crypto::CryptoError) -> Self {
        AppError::new("CRYPTO", e.to_string())
    }
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        AppError::new("IO", e.to_string())
    }
}
