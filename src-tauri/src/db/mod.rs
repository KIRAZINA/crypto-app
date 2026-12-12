use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use rusqlite::{params, Connection, Row};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("write failed: {0}")]
    WriteFailed(String),

    #[error("database lock poisoned")]
    LockPoisoned,
}

pub type DbResult<T> = Result<T, DbError>;

impl From<DbError> for crate::error::AppError {
    fn from(e: DbError) -> Self {
        match e {
            DbError::Sqlite(ref inner) if inner.to_string().contains("UNIQUE") => {
                crate::error::AppError::conflict("Username already exists")
            }
            other => crate::error::AppError::database(other.to_string()),
        }
    }
}

/// One row of the `users` table (wrapped key material is still encrypted).
#[derive(Debug, Clone, PartialEq)]
pub struct UserRecord {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub salt: String,
    pub aes_key: Option<String>,
    pub rsa_public_key: Option<String>,
    pub rsa_private_key: Option<String>,
    pub blowfish_key: Option<String>,
    pub file_key: Option<String>,
    pub failed_attempts: i64,
    pub locked_until: Option<String>,
    pub iterations: i64,
}

/// Parameters for creating a user row.
#[derive(Debug, Clone)]
pub struct NewUser {
    pub username: String,
    pub password_hash: String,
    pub salt: String,
    pub iterations: i64,
    pub aes_key: Option<String>,
    pub rsa_public_key: Option<String>,
    pub rsa_private_key: Option<String>,
    pub blowfish_key: Option<String>,
    pub file_key: Option<String>,
}

/// All credential material replaced atomically by a password change.
#[derive(Debug, Clone)]
pub struct CredentialUpdate {
    pub password_hash: String,
    pub salt: String,
    pub iterations: i64,
    pub aes_key: String,
    pub rsa_public_key: String,
    pub rsa_private_key: String,
    pub blowfish_key: String,
    pub file_key: String,
}

/// One row of the `encrypted_files` table.
#[derive(Debug, Clone, PartialEq)]
pub struct EncryptedFileRecord {
    pub id: i64,
    pub user_id: i64,
    pub original_name: String,
    pub encrypted_path: String,
    pub algorithm: String,
    pub file_size: i64,
    pub created_at: String,
}

/// Parameters for inserting an `encrypted_files` row.
#[derive(Debug, Clone)]
pub struct NewEncryptedFile {
    pub user_id: i64,
    pub original_name: String,
    pub encrypted_path: String,
    pub algorithm: String,
    pub file_size: i64,
    pub created_at: String,
}

const USER_COLUMNS: &str = "id, username, password_hash, salt, aes_key, rsa_public_key, \
     rsa_private_key, blowfish_key, file_key, failed_attempts, locked_until, iterations";

const FILE_COLUMNS: &str =
    "id, user_id, original_name, encrypted_path, algorithm, file_size, created_at";

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    pub fn open(path: &Path) -> DbResult<Self> {
        let conn = Connection::open(path)?;
        Self::from_connection(conn)
    }

    pub fn open_in_memory() -> DbResult<Self> {
        let conn = Connection::open_in_memory()?;
        Self::from_connection(conn)
    }

    fn from_connection(conn: Connection) -> DbResult<Self> {
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.initialize()?;
        Ok(db)
    }

    fn lock(&self) -> DbResult<MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| DbError::LockPoisoned)
    }

    fn initialize(&self) -> DbResult<()> {
        let conn = self.lock()?;
        // 100% Java-compatible schema (see Database.java:create table DDL).
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS users (\
                 id INTEGER PRIMARY KEY AUTOINCREMENT,\
                 username TEXT UNIQUE NOT NULL,\
                 password_hash TEXT NOT NULL,\
                 salt TEXT NOT NULL,\
                 aes_key TEXT,\
                 rsa_public_key TEXT,\
                 rsa_private_key TEXT,\
                 blowfish_key TEXT,\
                 file_key TEXT,\
                 failed_attempts INTEGER DEFAULT 0,\
                 locked_until TEXT,\
                 iterations INTEGER NOT NULL DEFAULT 600000\
             );",
        )?;
        migrate_users_columns(&conn)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS encrypted_files (\
                 id INTEGER PRIMARY KEY AUTOINCREMENT,\
                 user_id INTEGER NOT NULL,\
                 original_name TEXT NOT NULL,\
                 encrypted_path TEXT NOT NULL,\
                 algorithm TEXT NOT NULL,\
                 file_size INTEGER NOT NULL,\
                 created_at TEXT NOT NULL,\
                 FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE\
             );\
             CREATE INDEX IF NOT EXISTS idx_encrypted_files_user_created \
                 ON encrypted_files(user_id, created_at DESC);",
        )?;
        Ok(())
    }

    pub fn find_user_by_username(&self, username: &str) -> DbResult<Option<UserRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {USER_COLUMNS} FROM users WHERE username = ?1"
        ))?;
        let mut rows = stmt.query(params![username])?;
        match rows.next()? {
            Some(row) => Ok(Some(map_user(row)?)),
            None => Ok(None),
        }
    }

    pub fn find_user_by_id(&self, user_id: i64) -> DbResult<Option<UserRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&format!("SELECT {USER_COLUMNS} FROM users WHERE id = ?1"))?;
        let mut rows = stmt.query(params![user_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(map_user(row)?)),
            None => Ok(None),
        }
    }

    pub fn create_user(&self, new_user: &NewUser) -> DbResult<UserRecord> {
        let conn = self.lock()?;
        let affected = conn.execute(
            "INSERT INTO users(username, password_hash, salt, aes_key, rsa_public_key, \
             rsa_private_key, blowfish_key, file_key, iterations) \
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                new_user.username,
                new_user.password_hash,
                new_user.salt,
                new_user.aes_key,
                new_user.rsa_public_key,
                new_user.rsa_private_key,
                new_user.blowfish_key,
                new_user.file_key,
                new_user.iterations,
            ],
        )?;
        if affected == 0 {
            return Err(DbError::WriteFailed(
                "Creating user failed, no rows affected.".to_string(),
            ));
        }
        let id = conn.last_insert_rowid();
        drop(conn);
        match self.find_user_by_id(id)? {
            Some(user) => Ok(user),
            None => Err(DbError::WriteFailed(
                "Creating user failed, no ID obtained.".to_string(),
            )),
        }
    }

    pub fn update_failed_attempts(
        &self,
        user_id: i64,
        failed_attempts: i64,
        locked_until: Option<&str>,
    ) -> DbResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE users SET failed_attempts = ?1, locked_until = ?2 WHERE id = ?3",
            params![failed_attempts, locked_until, user_id],
        )?;
        Ok(())
    }

    /// Atomically replaces password hash, salt, iterations and all five
    /// wrapped keys in a single explicit transaction.
    pub fn update_credentials_and_keys(
        &self,
        user_id: i64,
        update: &CredentialUpdate,
    ) -> DbResult<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let affected = tx.execute(
            "UPDATE users SET password_hash = ?1, salt = ?2, iterations = ?3, \
             aes_key = ?4, rsa_public_key = ?5, rsa_private_key = ?6, \
             blowfish_key = ?7, file_key = ?8 WHERE id = ?9",
            params![
                update.password_hash,
                update.salt,
                update.iterations,
                update.aes_key,
                update.rsa_public_key,
                update.rsa_private_key,
                update.blowfish_key,
                update.file_key,
                user_id,
            ],
        )?;
        if affected == 0 {
            // Dropping `tx` without commit rolls back.
            return Err(DbError::WriteFailed(
                "Updating credentials failed, no rows affected.".to_string(),
            ));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn save_encrypted_file(
        &self,
        new_file: &NewEncryptedFile,
    ) -> DbResult<EncryptedFileRecord> {
        let conn = self.lock()?;
        let affected = conn.execute(
            "INSERT INTO encrypted_files(user_id, original_name, encrypted_path, algorithm, \
             file_size, created_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                new_file.user_id,
                new_file.original_name,
                new_file.encrypted_path,
                new_file.algorithm,
                new_file.file_size,
                new_file.created_at,
            ],
        )?;
        if affected == 0 {
            return Err(DbError::WriteFailed(
                "Creating encrypted file record failed, no rows affected.".to_string(),
            ));
        }
        let id = conn.last_insert_rowid();
        Ok(EncryptedFileRecord {
            id,
            user_id: new_file.user_id,
            original_name: new_file.original_name.clone(),
            encrypted_path: new_file.encrypted_path.clone(),
            algorithm: new_file.algorithm.clone(),
            file_size: new_file.file_size,
            created_at: new_file.created_at.clone(),
        })
    }

    pub fn get_encrypted_files_paginated(
        &self,
        user_id: i64,
        limit: i64,
        offset: i64,
    ) -> DbResult<Vec<EncryptedFileRecord>> {
        if limit <= 0 {
            return Err(DbError::InvalidArgument(
                "limit must be positive".to_string(),
            ));
        }
        if offset < 0 {
            return Err(DbError::InvalidArgument(
                "offset must not be negative".to_string(),
            ));
        }
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {FILE_COLUMNS} FROM encrypted_files WHERE user_id = ?1 \
             ORDER BY created_at DESC, id DESC LIMIT ?2 OFFSET ?3"
        ))?;
        let mut rows = stmt.query(params![user_id, limit, offset])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(map_file(row)?);
        }
        Ok(out)
    }

    pub fn count_encrypted_files(&self, user_id: i64) -> DbResult<i64> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM encrypted_files WHERE user_id = ?1",
            params![user_id],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    /// Deletes a record only when it belongs to `user_id` (ownership is
    /// enforced in SQL, mirroring the Java implementation).
    pub fn delete_encrypted_file(&self, file_id: i64, user_id: i64) -> DbResult<bool> {
        let conn = self.lock()?;
        let affected = conn.execute(
            "DELETE FROM encrypted_files WHERE id = ?1 AND user_id = ?2",
            params![file_id, user_id],
        )?;
        Ok(affected > 0)
    }

    pub fn delete_user(&self, user_id: i64) -> DbResult<bool> {
        let conn = self.lock()?;
        let affected = conn.execute("DELETE FROM users WHERE id = ?1", params![user_id])?;
        Ok(affected > 0)
    }
}

fn migrate_users_columns(conn: &Connection) -> DbResult<()> {
    let existing: HashSet<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(users)")?;
        let mut rows = stmt.query([])?;
        let mut names = HashSet::new();
        while let Some(row) = rows.next()? {
            names.insert(row.get::<_, String>(1)?);
        }
        names
    };
    // Same ALTER definitions the Java Database applies to legacy schemas.
    const MIGRATIONS: &[(&str, &str)] = &[
        ("salt", "ALTER TABLE users ADD COLUMN salt TEXT DEFAULT ''"),
        ("aes_key", "ALTER TABLE users ADD COLUMN aes_key TEXT"),
        (
            "rsa_public_key",
            "ALTER TABLE users ADD COLUMN rsa_public_key TEXT",
        ),
        (
            "rsa_private_key",
            "ALTER TABLE users ADD COLUMN rsa_private_key TEXT",
        ),
        (
            "blowfish_key",
            "ALTER TABLE users ADD COLUMN blowfish_key TEXT",
        ),
        ("file_key", "ALTER TABLE users ADD COLUMN file_key TEXT"),
        (
            "failed_attempts",
            "ALTER TABLE users ADD COLUMN failed_attempts INTEGER DEFAULT 0",
        ),
        (
            "locked_until",
            "ALTER TABLE users ADD COLUMN locked_until TEXT",
        ),
        (
            "iterations",
            "ALTER TABLE users ADD COLUMN iterations INTEGER NOT NULL DEFAULT 600000",
        ),
    ];
    for (column, ddl) in MIGRATIONS {
        if !existing.contains(*column) {
            conn.execute_batch(ddl)?;
        }
    }
    Ok(())
}

fn map_user(row: &Row<'_>) -> DbResult<UserRecord> {
    Ok(UserRecord {
        id: row.get("id")?,
        username: row.get("username")?,
        password_hash: row.get("password_hash")?,
        salt: row.get::<_, Option<String>>("salt")?.unwrap_or_default(),
        aes_key: row.get("aes_key")?,
        rsa_public_key: row.get("rsa_public_key")?,
        rsa_private_key: row.get("rsa_private_key")?,
        blowfish_key: row.get("blowfish_key")?,
        file_key: row.get("file_key")?,
        failed_attempts: row.get::<_, Option<i64>>("failed_attempts")?.unwrap_or(0),
        locked_until: row.get("locked_until")?,
        iterations: row
            .get::<_, Option<i64>>("iterations")?
            .unwrap_or(crate::crypto::kdf::DEFAULT_ITERATIONS as i64),
    })
}

fn map_file(row: &Row<'_>) -> DbResult<EncryptedFileRecord> {
    Ok(EncryptedFileRecord {
        id: row.get("id")?,
        user_id: row.get("user_id")?,
        original_name: row.get("original_name")?,
        encrypted_path: row.get("encrypted_path")?,
        algorithm: row.get("algorithm")?,
        file_size: row.get("file_size")?,
        created_at: row.get("created_at")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_user(username: &str) -> NewUser {
        NewUser {
            username: username.to_string(),
            password_hash: "$2a$10$fakehashfakehashfakehashfakeha".to_string(),
            salt: "c2FsdHNhbHRzYWx0c2FsdA==".to_string(),
            iterations: 1000,
            aes_key: Some("wrapped-aes".to_string()),
            rsa_public_key: Some("wrapped-pub".to_string()),
            rsa_private_key: Some("wrapped-priv".to_string()),
            blowfish_key: Some("wrapped-bf".to_string()),
            file_key: Some("wrapped-file".to_string()),
        }
    }

    fn sample_file(user_id: i64, name: &str, created_at: &str) -> NewEncryptedFile {
        NewEncryptedFile {
            user_id,
            original_name: name.to_string(),
            encrypted_path: format!("/tmp/{name}.enc"),
            algorithm: "AES-256-GCM".to_string(),
            file_size: 100,
            created_at: created_at.to_string(),
        }
    }

    #[test]
    fn schema_tables_and_index_exist() {
        let db = Database::open_in_memory().expect("open");
        let conn = db.lock().expect("lock");
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' \
                 AND name IN ('users','encrypted_files')",
                [],
                |r| r.get(0),
            )
            .expect("count tables");
        assert_eq!(count, 2);
        let idx: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type='index' \
                 AND name='idx_encrypted_files_user_created'",
                [],
                |r| r.get(0),
            )
            .ok();
        assert_eq!(idx.as_deref(), Some("idx_encrypted_files_user_created"));
    }

    #[test]
    fn legacy_schema_columns_are_migrated() {
        let conn = Connection::open_in_memory().expect("conn");
        conn.execute_batch(
            "CREATE TABLE users (\
                 id INTEGER PRIMARY KEY AUTOINCREMENT,\
                 username TEXT UNIQUE NOT NULL,\
                 password_hash TEXT NOT NULL,\
                 aes_key TEXT, rsa_public_key TEXT, rsa_private_key TEXT, blowfish_key TEXT\
             );",
        )
        .expect("legacy ddl");
        migrate_users_columns(&conn).expect("migrate");
        let mut stmt = conn.prepare("PRAGMA table_info(users)").expect("pragma");
        let mut rows = stmt.query([]).expect("query");
        let mut names = HashSet::new();
        while let Some(row) = rows.next().expect("row") {
            names.insert(row.get::<_, String>(1).expect("col"));
        }
        for col in [
            "salt",
            "file_key",
            "failed_attempts",
            "locked_until",
            "iterations",
        ] {
            assert!(names.contains(col), "missing migrated column {col}");
        }
    }

    #[test]
    fn create_and_find_user_round_trip() {
        let db = Database::open_in_memory().expect("open");
        let created = db.create_user(&sample_user("alice")).expect("create");
        assert!(created.id > 0);
        assert_eq!(created.username, "alice");
        assert_eq!(created.iterations, 1000);
        let by_name = db
            .find_user_by_username("alice")
            .expect("find")
            .expect("some");
        assert_eq!(by_name, created);
        let by_id = db
            .find_user_by_id(created.id)
            .expect("find id")
            .expect("some");
        assert_eq!(by_id, created);
        assert!(db
            .find_user_by_username("nobody")
            .expect("find none")
            .is_none());
        assert!(db.create_user(&sample_user("alice")).is_err());
    }

    #[test]
    fn pagination_and_count() {
        let db = Database::open_in_memory().expect("open");
        let user = db.create_user(&sample_user("alice")).expect("create");
        for i in 0..7 {
            db.save_encrypted_file(&sample_file(
                user.id,
                &format!("f{i}.txt"),
                &format!("2026-01-{:02}T00:00:00", i + 1),
            ))
            .expect("save file");
        }
        assert_eq!(db.count_encrypted_files(user.id).expect("count"), 7);
        let page1 = db
            .get_encrypted_files_paginated(user.id, 3, 0)
            .expect("page1");
        assert_eq!(page1.len(), 3);
        assert_eq!(page1[0].original_name, "f6.txt");
        let page3 = db
            .get_encrypted_files_paginated(user.id, 3, 6)
            .expect("page3");
        assert_eq!(page3.len(), 1);
        assert_eq!(page3[0].original_name, "f0.txt");
        assert!(db
            .get_encrypted_files_paginated(user.id, 3, 7)
            .expect("page4")
            .is_empty());
        assert!(db.get_encrypted_files_paginated(user.id, 0, 0).is_err());
    }

    #[test]
    fn delete_is_user_scoped() {
        let db = Database::open_in_memory().expect("open");
        let alice = db.create_user(&sample_user("alice")).expect("alice");
        let bob = db.create_user(&sample_user("bob")).expect("bob");
        let rec = db
            .save_encrypted_file(&sample_file(alice.id, "secret.txt", "2026-01-01T00:00:00"))
            .expect("save");
        assert!(!db
            .delete_encrypted_file(rec.id, bob.id)
            .expect("delete foreign"));
        assert_eq!(db.count_encrypted_files(alice.id).expect("count"), 1);
        assert!(db
            .delete_encrypted_file(rec.id, alice.id)
            .expect("delete own"));
        assert_eq!(db.count_encrypted_files(alice.id).expect("count"), 0);
    }

    #[test]
    fn transaction_commit_and_rollback() {
        let db = Database::open_in_memory().expect("open");
        let user = db.create_user(&sample_user("alice")).expect("create");
        // Rollback: insert inside a transaction then drop without commit.
        {
            let mut conn = db.lock().expect("lock");
            let tx = conn.transaction().expect("tx");
            tx.execute(
                "INSERT INTO users(username, password_hash, salt) VALUES('ghost', 'h', 's')",
                [],
            )
            .expect("insert ghost");
        }
        assert!(db
            .find_user_by_username("ghost")
            .expect("find ghost")
            .is_none());

        // Commit: explicit commit persists.
        {
            let mut conn = db.lock().expect("lock2");
            let tx = conn.transaction().expect("tx2");
            tx.execute(
                "INSERT INTO users(username, password_hash, salt) VALUES('real', 'h', 's')",
                [],
            )
            .expect("insert real");
            tx.commit().expect("commit");
        }
        assert!(db
            .find_user_by_username("real")
            .expect("find real")
            .is_some());
        let _ = user;
    }

    #[test]
    fn update_credentials_unknown_user_fails() {
        let db = Database::open_in_memory().expect("open");
        let upd = CredentialUpdate {
            password_hash: "h2".to_string(),
            salt: "czI=".to_string(),
            iterations: 600_000,
            aes_key: "a".to_string(),
            rsa_public_key: "p".to_string(),
            rsa_private_key: "pr".to_string(),
            blowfish_key: "b".to_string(),
            file_key: "f".to_string(),
        };
        assert!(db.update_credentials_and_keys(9999, &upd).is_err());
    }

    #[test]
    fn user_delete_cascades_files() {
        let db = Database::open_in_memory().expect("open");
        let user = db.create_user(&sample_user("alice")).expect("create");
        db.save_encrypted_file(&sample_file(user.id, "a.txt", "2026-01-01T00:00:00"))
            .expect("save");
        assert!(db.delete_user(user.id).expect("delete user"));
        assert_eq!(db.count_encrypted_files(user.id).expect("count"), 0);
    }
}
