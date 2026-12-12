use std::fmt;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::kdf::{
    decrypt_with_master_key, derive_master_key, encrypt_with_master_key, generate_salt,
    hash_password, verify_password, DEFAULT_ITERATIONS,
};
use crate::crypto::symmetric::generate_aes_key;
use crate::crypto::{key_wrap_aad, purposes};
use crate::db::{CredentialUpdate, Database, NewUser};
use crate::error::AppError;

pub const MAX_FAILED_ATTEMPTS: i64 = 5;
pub const LOCKOUT_SECONDS: i64 = 60;

/// In-memory authenticated session. Secret material lives in `Zeroizing`
/// buffers and is wiped when the session is dropped (logout, replacement,
/// or app shutdown). Raw keys are NEVER serialized to the frontend; only
/// `UserSessionInfo` (ids + public key material) crosses IPC.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ActiveSession {
    pub user_id: i64,
    #[zeroize(skip)]
    pub username: String,
    pub master_key: Zeroizing<Vec<u8>>,
    pub aes_key: Zeroizing<Vec<u8>>,
    pub blowfish_key: Zeroizing<Vec<u8>>,
    pub file_key: Zeroizing<Vec<u8>>,
    pub rsa_private_der: Zeroizing<Vec<u8>>,
    #[zeroize(skip)]
    pub rsa_public_der: Vec<u8>,
}

impl fmt::Debug for ActiveSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveSession")
            .field("user_id", &self.user_id)
            .field("username", &self.username)
            .field("master_key_len", &self.master_key.len())
            .field("aes_key_len", &self.aes_key.len())
            .field("blowfish_key_len", &self.blowfish_key.len())
            .field("file_key_len", &self.file_key.len())
            .field("rsa_private_der_len", &self.rsa_private_der.len())
            .field("rsa_public_der_len", &self.rsa_public_der.len())
            .finish_non_exhaustive()
    }
}

/// The only session data ever sent to the frontend.
#[derive(Debug, Clone, Serialize)]
pub struct UserSessionInfo {
    pub user_id: i64,
    pub username: String,
    pub public_key_pem: String,
    pub public_key_fingerprint: String,
}

impl UserSessionInfo {
    pub fn from_session(session: &ActiveSession) -> Self {
        Self {
            user_id: session.user_id,
            username: session.username.clone(),
            public_key_pem: crate::crypto::asymmetric::export_public_key_pem(
                &session.rsa_public_der,
            ),
            public_key_fingerprint: crate::crypto::asymmetric::compute_public_key_fingerprint(
                &session.rsa_public_der,
            ),
        }
    }
}

/// Cloned keys for backend operations (file/text crypto). Never leaves the
/// Rust process; dropped buffers are zeroized by `Zeroizing`.
pub struct SessionKeySnapshot {
    pub user_id: i64,
    pub username: String,
    pub aes_key: Zeroizing<Vec<u8>>,
    pub blowfish_key: Zeroizing<Vec<u8>>,
    pub file_key: Zeroizing<Vec<u8>>,
    pub rsa_private_der: Zeroizing<Vec<u8>>,
    pub rsa_public_der: Vec<u8>,
}

#[derive(Clone)]
pub struct AppState {
    db: Database,
    session: Arc<RwLock<Option<ActiveSession>>>,
}

impl AppState {
    pub fn new(db: Database) -> Self {
        Self {
            db,
            session: Arc::new(RwLock::new(None)),
        }
    }

    pub fn db(&self) -> &Database {
        &self.db
    }

    pub fn set_session(&self, session: ActiveSession) -> Result<(), AppError> {
        let mut guard = self
            .session
            .write()
            .map_err(|_| AppError::internal("session lock poisoned"))?;
        *guard = Some(session);
        Ok(())
    }

    /// Drops the active session immediately; `ZeroizeOnDrop` wipes key
    /// material before the memory is released.
    pub fn clear_session(&self) -> Result<(), AppError> {
        let mut guard = self
            .session
            .write()
            .map_err(|_| AppError::internal("session lock poisoned"))?;
        *guard = None;
        Ok(())
    }

    pub fn has_session(&self) -> Result<bool, AppError> {
        let guard = self
            .session
            .read()
            .map_err(|_| AppError::internal("session lock poisoned"))?;
        Ok(guard.is_some())
    }

    pub fn session_info(&self) -> Result<Option<UserSessionInfo>, AppError> {
        let guard = self
            .session
            .read()
            .map_err(|_| AppError::internal("session lock poisoned"))?;
        Ok(guard.as_ref().map(UserSessionInfo::from_session))
    }

    pub fn require_session_user(&self) -> Result<(i64, String), AppError> {
        let guard = self
            .session
            .read()
            .map_err(|_| AppError::internal("session lock poisoned"))?;
        match guard.as_ref() {
            Some(s) => Ok((s.user_id, s.username.clone())),
            None => Err(AppError::unauthorized()),
        }
    }

    pub fn snapshot_keys(&self) -> Result<SessionKeySnapshot, AppError> {
        let guard = self
            .session
            .read()
            .map_err(|_| AppError::internal("session lock poisoned"))?;
        match guard.as_ref() {
            Some(s) => Ok(SessionKeySnapshot {
                user_id: s.user_id,
                username: s.username.clone(),
                aes_key: Zeroizing::new(s.aes_key.to_vec()),
                blowfish_key: Zeroizing::new(s.blowfish_key.to_vec()),
                file_key: Zeroizing::new(s.file_key.to_vec()),
                rsa_private_der: Zeroizing::new(s.rsa_private_der.to_vec()),
                rsa_public_der: s.rsa_public_der.clone(),
            }),
            None => Err(AppError::unauthorized()),
        }
    }

    pub fn rsa_private_key(&self) -> Result<rsa::RsaPrivateKey, AppError> {
        let snapshot = self.snapshot_keys()?;
        crate::crypto::asymmetric::import_private_key_der(&snapshot.rsa_private_der)
            .map_err(AppError::from)
    }

    /// Replaces the master key of the live session (password change).
    /// Returns false when there is no matching session.
    fn replace_master_key(
        &self,
        user_id: i64,
        new_master: Zeroizing<Vec<u8>>,
    ) -> Result<bool, AppError> {
        let mut guard = self
            .session
            .write()
            .map_err(|_| AppError::internal("session lock poisoned"))?;
        match guard.as_mut() {
            Some(s) if s.user_id == user_id => {
                s.master_key = new_master;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

// ---------------------------------------------------------------------------
// Time helpers (Java Instant / LocalDateTime ISO-8601 compatibility)
// ---------------------------------------------------------------------------

fn now_parts() -> (i64, u32) {
    let now = SystemTime::now();
    match now.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            let secs = d.as_secs() as i64;
            if d.subsec_nanos() == 0 {
                (-secs, 0)
            } else {
                (-secs - 1, 1_000_000_000 - d.subsec_nanos())
            }
        }
    }
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y_in: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y_in - 1 } else { y_in };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn format_iso(secs: i64, nanos: u32, suffix: &str) -> String {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (sod / 3600, (sod % 3600) / 60, sod % 60);
    let frac = if nanos == 0 {
        String::new()
    } else if nanos % 1_000_000 == 0 {
        format!(".{:03}", nanos / 1_000_000)
    } else if nanos % 1_000 == 0 {
        format!(".{:06}", nanos / 1_000)
    } else {
        format!(".{:09}", nanos)
    };
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}{frac}{suffix}")
}

/// Formats an instant the way Java `Instant.toString()` does (UTC, `Z`).
pub fn format_instant_iso(secs: i64, nanos: u32) -> String {
    format_iso(secs, nanos, "Z")
}

/// Formats a naive date-time the way Java `LocalDateTime.toString()` writes
/// timestamps (always with seconds here, still Java-parseable).
pub fn format_local_iso(secs: i64, nanos: u32) -> String {
    format_iso(secs, nanos, "")
}

pub fn now_local_iso() -> String {
    let (s, n) = now_parts();
    format_local_iso(s, n)
}

/// Parses a Java `Instant.toString()` value back to epoch seconds.
pub fn parse_instant_iso(s: &str) -> Option<i64> {
    let s = s.trim();
    let body = s.strip_suffix('Z').unwrap_or(s);
    let (date, time) = body.split_once('T')?;
    let mut dparts = date.split('-');
    let year: i64 = dparts.next()?.parse().ok()?;
    let month: u32 = dparts.next()?.parse().ok()?;
    let day: u32 = dparts.next()?.parse().ok()?;
    if dparts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let time = time.split('.').next()?;
    let mut tparts = time.split(':');
    let hh: i64 = tparts.next()?.parse().ok()?;
    let mm: i64 = tparts.next()?.parse().ok()?;
    let ss: i64 = tparts.next().map(|v| v.parse().ok()).unwrap_or(Some(0))?;
    if !(0..24).contains(&hh) || !(0..60).contains(&mm) || !(0..61).contains(&ss) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hh * 3600 + mm * 60 + ss)
}

// ---------------------------------------------------------------------------
// Validation + key wrapping helpers
// ---------------------------------------------------------------------------

pub fn validate_password_strength(password: &str) -> Result<(), AppError> {
    if password.chars().count() < 8 {
        return Err(AppError::validation(
            "Password must be at least 8 characters long",
        ));
    }
    let has_letter = password.chars().any(|c| c.is_alphabetic());
    let has_digit = password
        .chars()
        .any(|c| c.is_ascii_digit() || c.is_numeric());
    if !has_letter || !has_digit {
        return Err(AppError::validation(
            "Password must contain at least one letter and one digit",
        ));
    }
    Ok(())
}

fn validate_username(username: &str) -> Result<(), AppError> {
    if username.trim().is_empty() {
        return Err(AppError::validation("Username cannot be empty"));
    }
    Ok(())
}

fn iterations_or_default(stored: i64) -> Result<u32, AppError> {
    if stored <= 0 {
        return Ok(DEFAULT_ITERATIONS);
    }
    u32::try_from(stored).map_err(|_| AppError::internal("stored iteration count out of range"))
}

/// Raw (unwrapped) key material.
struct RawKeyMaterial {
    aes_key: Zeroizing<Vec<u8>>,
    rsa_public_der: Vec<u8>,
    rsa_private_der: Zeroizing<Vec<u8>>,
    blowfish_key: Zeroizing<Vec<u8>>,
    file_key: Zeroizing<Vec<u8>>,
}

struct WrappedKeyMaterial {
    aes_key: String,
    rsa_public_key: String,
    rsa_private_key: String,
    blowfish_key: String,
    file_key: String,
}

fn wrap_all(
    master_key: &[u8],
    username: &str,
    raw: &RawKeyMaterial,
) -> Result<WrappedKeyMaterial, AppError> {
    let wrap = |data: &[u8], purpose: &str| -> Result<String, AppError> {
        encrypt_with_master_key(data, master_key, Some(&key_wrap_aad(username, purpose)))
            .map_err(AppError::from)
    };
    Ok(WrappedKeyMaterial {
        aes_key: wrap(&raw.aes_key, purposes::AES_KEY)?,
        rsa_public_key: wrap(&raw.rsa_public_der, purposes::RSA_PUBLIC_KEY)?,
        rsa_private_key: wrap(&raw.rsa_private_der, purposes::RSA_PRIVATE_KEY)?,
        blowfish_key: wrap(&raw.blowfish_key, purposes::BLOWFISH_KEY)?,
        file_key: wrap(&raw.file_key, purposes::FILE_KEY)?,
    })
}

/// Unwraps one key with its AAD binding, falling back to the legacy
/// no-AAD form for rows created before AAD contexts existed (Java parity).
fn unwrap_key(
    wrapped: Option<&str>,
    master_key: &[u8],
    username: &str,
    purpose: &str,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let wrapped = wrapped
        .filter(|w| !w.is_empty())
        .ok_or_else(|| AppError::internal(format!("{label} is missing for this account")))?;
    let aad = key_wrap_aad(username, purpose);
    match decrypt_with_master_key(wrapped, master_key, Some(&aad)) {
        Ok(pt) => Ok(pt),
        Err(_) => decrypt_with_master_key(wrapped, master_key, None)
            .map_err(|_| AppError::invalid_credentials()),
    }
}

fn unwrap_all(user: &crate::db::UserRecord, master_key: &[u8]) -> Result<RawKeyMaterial, AppError> {
    Ok(RawKeyMaterial {
        aes_key: unwrap_key(
            user.aes_key.as_deref(),
            master_key,
            &user.username,
            purposes::AES_KEY,
            "AES key",
        )?,
        rsa_public_der: unwrap_key(
            user.rsa_public_key.as_deref(),
            master_key,
            &user.username,
            purposes::RSA_PUBLIC_KEY,
            "RSA public key",
        )?
        .to_vec(),
        rsa_private_der: unwrap_key(
            user.rsa_private_key.as_deref(),
            master_key,
            &user.username,
            purposes::RSA_PRIVATE_KEY,
            "RSA private key",
        )?,
        blowfish_key: unwrap_key(
            user.blowfish_key.as_deref(),
            master_key,
            &user.username,
            purposes::BLOWFISH_KEY,
            "Blowfish key",
        )?,
        file_key: unwrap_key(
            user.file_key.as_deref(),
            master_key,
            &user.username,
            purposes::FILE_KEY,
            "file key",
        )?,
    })
}

fn session_from_raw(
    user_id: i64,
    username: String,
    master_key: Zeroizing<Vec<u8>>,
    raw: RawKeyMaterial,
) -> ActiveSession {
    ActiveSession {
        user_id,
        username,
        master_key,
        aes_key: raw.aes_key,
        blowfish_key: raw.blowfish_key,
        file_key: raw.file_key,
        rsa_private_der: raw.rsa_private_der,
        rsa_public_der: raw.rsa_public_der,
    }
}

// ---------------------------------------------------------------------------
// Auth / session service
// ---------------------------------------------------------------------------

pub struct AuthService;

impl AuthService {
    pub fn register(
        state: &AppState,
        username: &str,
        password: &str,
    ) -> Result<UserSessionInfo, AppError> {
        validate_username(username)?;
        if password.is_empty() {
            return Err(AppError::validation("Password cannot be empty"));
        }
        validate_password_strength(password)?;
        if state
            .db()
            .find_user_by_username(username)
            .map_err(AppError::from)?
            .is_some()
        {
            return Err(AppError::conflict("Username already exists"));
        }

        let salt = generate_salt();
        let password_hash = hash_password(password).map_err(AppError::from)?;
        let master_key = derive_master_key(password.as_bytes(), &salt, DEFAULT_ITERATIONS)
            .map_err(AppError::from)?;

        let (rsa_public_der, rsa_private_der) =
            crate::crypto::asymmetric::generate_rsa_keypair().map_err(AppError::from)?;
        let raw = RawKeyMaterial {
            aes_key: generate_aes_key(),
            rsa_public_der,
            rsa_private_der,
            blowfish_key: crate::crypto::symmetric::generate_blowfish_key(),
            file_key: generate_aes_key(),
        };
        let wrapped = wrap_all(&master_key, username, &raw)?;

        let created = state
            .db()
            .create_user(&NewUser {
                username: username.to_string(),
                password_hash,
                salt,
                iterations: DEFAULT_ITERATIONS as i64,
                aes_key: Some(wrapped.aes_key),
                rsa_public_key: Some(wrapped.rsa_public_key),
                rsa_private_key: Some(wrapped.rsa_private_key),
                blowfish_key: Some(wrapped.blowfish_key),
                file_key: Some(wrapped.file_key),
            })
            .map_err(AppError::from)?;

        let session = session_from_raw(created.id, username.to_string(), master_key, raw);
        let info = UserSessionInfo::from_session(&session);
        state.set_session(session)?;
        Ok(info)
    }

    pub fn login(
        state: &AppState,
        username: &str,
        password: &str,
    ) -> Result<UserSessionInfo, AppError> {
        let user = state
            .db()
            .find_user_by_username(username)
            .map_err(AppError::from)?
            .ok_or_else(AppError::invalid_credentials)?;

        let mut failed_attempts = user.failed_attempts;
        if failed_attempts >= MAX_FAILED_ATTEMPTS {
            let (now_secs, _) = now_parts();
            if let Some(locked_until_str) = user.locked_until.as_deref() {
                if let Some(until) = parse_instant_iso(locked_until_str) {
                    if now_secs < until {
                        return Err(AppError::account_locked(until - now_secs));
                    }
                }
            }
            // Lockout expired (or malformed): reset the counter.
            state
                .db()
                .update_failed_attempts(user.id, 0, None)
                .map_err(AppError::from)?;
            failed_attempts = 0;
        }

        if !verify_password(password, &user.password_hash) {
            let new_count = failed_attempts + 1;
            let locked_until = if new_count >= MAX_FAILED_ATTEMPTS {
                let (secs, nanos) = now_parts();
                Some(format_instant_iso(secs + LOCKOUT_SECONDS, nanos))
            } else {
                None
            };
            state
                .db()
                .update_failed_attempts(user.id, new_count, locked_until.as_deref())
                .map_err(AppError::from)?;
            return Err(AppError::invalid_credentials());
        }

        if failed_attempts > 0 {
            state
                .db()
                .update_failed_attempts(user.id, 0, None)
                .map_err(AppError::from)?;
        }

        let iterations = iterations_or_default(user.iterations)?;
        let master_key = derive_master_key(password.as_bytes(), &user.salt, iterations)
            .map_err(|_| AppError::invalid_credentials())?;
        let raw = unwrap_all(&user, &master_key)?;

        let session = session_from_raw(user.id, user.username.clone(), master_key, raw);
        let info = UserSessionInfo::from_session(&session);
        state.set_session(session)?;
        Ok(info)
    }

    pub fn logout(state: &AppState) -> Result<(), AppError> {
        state.clear_session()
    }

    pub fn change_password(
        state: &AppState,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), AppError> {
        let (user_id, _username) = state.require_session_user()?;
        if current_password.is_empty() {
            return Err(AppError::validation("Current password cannot be empty"));
        }
        if new_password.is_empty() {
            return Err(AppError::validation("New password cannot be empty"));
        }
        validate_password_strength(new_password)?;
        if current_password == new_password {
            return Err(AppError::validation(
                "New password must differ from the current password",
            ));
        }

        let user = state
            .db()
            .find_user_by_id(user_id)
            .map_err(AppError::from)?
            .ok_or_else(|| AppError::internal(format!("User not found: {user_id}")))?;

        if !verify_password(current_password, &user.password_hash) {
            return Err(AppError::new(
                "INVALID_CREDENTIALS",
                "Current password is incorrect",
            ));
        }

        let old_iterations = iterations_or_default(user.iterations)?;
        let old_master = derive_master_key(current_password.as_bytes(), &user.salt, old_iterations)
            .map_err(AppError::from)?;
        let raw = unwrap_all(&user, &old_master)?;

        let new_salt = generate_salt();
        let new_master = derive_master_key(new_password.as_bytes(), &new_salt, DEFAULT_ITERATIONS)
            .map_err(AppError::from)?;
        let new_hash = hash_password(new_password).map_err(AppError::from)?;
        let wrapped = wrap_all(&new_master, &user.username, &raw)?;

        state
            .db()
            .update_credentials_and_keys(
                user.id,
                &CredentialUpdate {
                    password_hash: new_hash,
                    salt: new_salt,
                    iterations: DEFAULT_ITERATIONS as i64,
                    aes_key: wrapped.aes_key,
                    rsa_public_key: wrapped.rsa_public_key,
                    rsa_private_key: wrapped.rsa_private_key,
                    blowfish_key: wrapped.blowfish_key,
                    file_key: wrapped.file_key,
                },
            )
            .map_err(AppError::from)?;

        state.replace_master_key(user.id, new_master)?;
        Ok(())
    }

    pub fn export_vault(
        state: &AppState,
        account_password: &str,
        vault_password: &str,
        destination: &Path,
    ) -> Result<(), AppError> {
        let snapshot = state.snapshot_keys()?;
        let user = state
            .db()
            .find_user_by_id(snapshot.user_id)
            .map_err(AppError::from)?
            .ok_or_else(|| AppError::internal("User not found"))?;
        if !verify_password(account_password, &user.password_hash) {
            return Err(AppError::new(
                "INVALID_CREDENTIALS",
                "Account password is incorrect",
            ));
        }
        if vault_password.is_empty() {
            return Err(AppError::validation("Vault password cannot be empty"));
        }
        validate_password_strength(vault_password)?;

        let bundle = crate::crypto::vault::VaultKeyBundle {
            aes_key: snapshot.aes_key,
            rsa_public_key: snapshot.rsa_public_der,
            rsa_private_key: snapshot.rsa_private_der,
            blowfish_key: snapshot.blowfish_key,
            file_key: snapshot.file_key,
        };
        crate::crypto::vault::export_vault(
            &snapshot.username,
            &bundle,
            vault_password.as_bytes(),
            destination,
        )
        .map_err(AppError::from)
    }

    pub fn import_vault(
        state: &AppState,
        vault_path: &Path,
        vault_password: &str,
        target_username: Option<&str>,
        new_account_password: &str,
    ) -> Result<UserSessionInfo, AppError> {
        if vault_password.is_empty() {
            return Err(AppError::validation("Vault password cannot be empty"));
        }
        if new_account_password.is_empty() {
            return Err(AppError::validation("New account password cannot be empty"));
        }
        validate_password_strength(new_account_password)?;

        let container = std::fs::read_to_string(vault_path).map_err(AppError::from)?;
        let contents =
            crate::crypto::vault::import_vault_from_str(&container, vault_password.as_bytes())
                .map_err(|e| match e {
                    crate::crypto::CryptoError::DecryptionFailed => AppError::crypto(
                        "Vault authentication failed (wrong vault password or tampered vault file)",
                    ),
                    other => AppError::from(other),
                })?;

        let effective_username = target_username
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| contents.username.clone());
        if effective_username.trim().is_empty() {
            return Err(AppError::validation("Target username cannot be empty"));
        }
        if state
            .db()
            .find_user_by_username(&effective_username)
            .map_err(AppError::from)?
            .is_some()
        {
            return Err(AppError::conflict(format!(
                "Username already exists: {effective_username}"
            )));
        }

        let raw = RawKeyMaterial {
            aes_key: contents.keys.aes_key,
            rsa_public_der: contents.keys.rsa_public_key,
            rsa_private_der: contents.keys.rsa_private_key,
            blowfish_key: contents.keys.blowfish_key,
            file_key: contents.keys.file_key,
        };

        let new_salt = generate_salt();
        let new_master = derive_master_key(
            new_account_password.as_bytes(),
            &new_salt,
            DEFAULT_ITERATIONS,
        )
        .map_err(AppError::from)?;
        let new_hash = hash_password(new_account_password).map_err(AppError::from)?;
        let wrapped = wrap_all(&new_master, &effective_username, &raw)?;

        let created = state
            .db()
            .create_user(&NewUser {
                username: effective_username.clone(),
                password_hash: new_hash,
                salt: new_salt,
                iterations: DEFAULT_ITERATIONS as i64,
                aes_key: Some(wrapped.aes_key),
                rsa_public_key: Some(wrapped.rsa_public_key),
                rsa_private_key: Some(wrapped.rsa_private_key),
                blowfish_key: Some(wrapped.blowfish_key),
                file_key: Some(wrapped.file_key),
            })
            .map_err(AppError::from)?;

        let session = session_from_raw(created.id, effective_username, new_master, raw);
        let info = UserSessionInfo::from_session(&session);
        state.set_session(session)?;
        Ok(info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_instant_round_trip() {
        assert_eq!(format_instant_iso(0, 0), "1970-01-01T00:00:00Z");
        assert_eq!(parse_instant_iso("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_instant_iso("2026-01-01T00:00:00Z"), Some(1767225600));
        assert_eq!(format_instant_iso(1767225600, 0), "2026-01-01T00:00:00Z");
        assert_eq!(
            parse_instant_iso("2026-01-01T00:00:00.123456789Z"),
            Some(1767225600)
        );
        assert_eq!(
            format_instant_iso(1767225600, 123_000_000),
            "2026-01-01T00:00:00.123Z"
        );
        assert_eq!(format_local_iso(1767225600, 0), "2026-01-01T00:00:00");
        assert_eq!(parse_instant_iso("not-a-date"), None);
        assert_eq!(parse_instant_iso("2026-13-01T00:00:00Z"), None);
    }

    #[test]
    fn session_zeroizes_on_drop() {
        let state = AppState::new(Database::open_in_memory().expect("db"));
        let mut secret = vec![0xABu8; 32];
        let ptr = secret.as_mut_ptr();
        let len = secret.len();
        let session = ActiveSession {
            user_id: 1,
            username: "alice".to_string(),
            master_key: Zeroizing::new(vec![0xCD; 32]),
            aes_key: Zeroizing::new(secret),
            blowfish_key: Zeroizing::new(vec![0xEF; 16]),
            file_key: Zeroizing::new(vec![0x11; 32]),
            rsa_private_der: Zeroizing::new(vec![0x22; 16]),
            rsa_public_der: vec![0x33; 8],
        };
        drop(session);
        // SAFETY: the buffer was 32 bytes, freed memory must not be reused
        // before this read since no allocation happens between drop and read.
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
        assert!(bytes.iter().all(|b| *b == 0), "aes_key was not zeroized");
        let _ = state;
    }

    #[test]
    fn password_strength_rules() {
        assert!(validate_password_strength("Abcdef12").is_ok());
        assert!(validate_password_strength("short1").is_err());
        assert!(validate_password_strength("onlyletters").is_err());
        assert!(validate_password_strength("12345678").is_err());
    }
}
