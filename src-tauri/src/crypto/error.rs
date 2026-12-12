use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },

    #[error("invalid IV length: expected {expected} bytes, got {actual}")]
    InvalidIvLength { expected: usize, actual: usize },

    #[error("decryption failed: authentication tag verification failed")]
    DecryptionFailed,

    #[error("authentication failed: data integrity check failed")]
    AuthenticationFailed,

    #[error("malformed ciphertext: {0}")]
    MalformedCiphertext(String),

    #[error("malformed PEM: {0}")]
    MalformedPem(String),

    #[error("malformed format: {0}")]
    MalformedFormat(String),

    #[error("plaintext too long: {actual} bytes exceeds maximum {max}")]
    PlaintextTooLong { actual: usize, max: usize },

    #[error("weak RSA key: {bits} bits (minimum 2048 required)")]
    WeakKey { bits: usize },

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("rsa error: {0}")]
    Rsa(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type CryptoResult<T> = Result<T, CryptoError>;
