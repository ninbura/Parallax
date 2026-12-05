//! Local admin authentication and session storage for the built-in web GUI
//! (docs/adr/0019-web-gui.md).
//!
//! Passwords are stored as Argon2id PHC strings in `gui_users`. Session
//! cookies hold 32 random bytes (hex-encoded); only their SHA-256 digest is
//! kept in `gui_sessions`, which backup snapshots skip and restores clear.

use std::path::PathBuf;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2};
use parallax_core::secret::Secret;
use rand::Rng;
use sha2::{Digest, Sha256};

use crate::{Error, Result, Store, BUSY_TIMEOUT};

/// The single local admin username used in M3.
pub const ADMIN_USER: &str = "admin";
/// Minimum accepted password length.
pub const MIN_PASSWORD_LEN: usize = 8;
/// Default session lifetime (7 days, in seconds).
pub const SESSION_TTL_SECS: i64 = 7 * 24 * 60 * 60;

/// One signed-in admin browser, as the sessions list shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// The session's token digest: names it for revoking, but can't be used to sign in.
    pub id: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub device: Option<String>,
}

/// Handle to the `gui_users` and `gui_sessions` tables of an open database.
///
/// Cheap to clone and safe to use from the GUI's async handlers without
/// routing auth reads and writes through the daemon's apply engine.
#[derive(Clone)]
pub struct GuiAuthStore {
    path: PathBuf,
    db: turso::Database,
}

impl std::fmt::Debug for GuiAuthStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuiAuthStore")
            .field("path", &self.path)
            .finish()
    }
}

impl Store {
    /// A handle for reading and updating GUI admin credentials and sessions on
    /// this open database.
    pub fn gui_auth(&self) -> GuiAuthStore {
        GuiAuthStore {
            path: self.path.clone(),
            db: self.db.clone(),
        }
    }
}

/// Hash `password` with Argon2id and a fresh 16-byte random salt.
///
/// CPU-intensive by design; call from `spawn_blocking` inside async servers.
pub fn hash_password(password: &Secret) -> Result<String> {
    let raw = password.expose();
    if raw.chars().count() < MIN_PASSWORD_LEN {
        return Err(Error::Invalid(format!(
            "GUI admin password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    let mut salt_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| Error::Invalid(format!("encoding password salt: {e}")))?;
    Argon2::default()
        .hash_password(raw.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| Error::Invalid(format!("hashing GUI password: {e}")))
}

/// Validate that `phc` is a well-formed Argon2id PHC string.
pub fn validate_password_hash(phc: &str) -> Result<()> {
    let parsed = PasswordHash::new(phc)
        .map_err(|e| Error::Invalid(format!("malformed GUI password hash: {e}")))?;
    if parsed.algorithm != Algorithm::Argon2id.ident() {
        return Err(Error::Invalid(format!(
            "GUI password hash must use argon2id, got '{}'",
            parsed.algorithm
        )));
    }
    Ok(())
}

/// Verify `password` against an Argon2id PHC string in constant time.
pub fn verify_password(password: &Secret, phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    if parsed.algorithm != Algorithm::Argon2id.ident() {
        return false;
    }
    Argon2::default()
        .verify_password(password.expose().as_bytes(), &parsed)
        .is_ok()
}

fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn new_session_token() -> Secret {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    Secret::new(hex_encode(&bytes))
}

impl GuiAuthStore {
    async fn connect(&self) -> Result<turso::Connection> {
        let conn = self.db.connect()?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.execute("PRAGMA foreign_keys = ON", ()).await?;
        Ok(conn)
    }

    /// True once at least one admin user exists.
    pub async fn has_admin(&self) -> Result<bool> {
        let conn = self.connect().await?;
        let mut rows = conn.query("SELECT COUNT(*) FROM gui_users", ()).await?;
        let count = match rows.next().await? {
            Some(row) => row.get::<i64>(0)?,
            None => 0,
        };
        Ok(count > 0)
    }

    /// Create the initial admin account if none exists yet. Returns
    /// `Some((user_id, password_gen))` if created, or `None` if an admin
    /// already existed (nothing changed).
    pub async fn setup_admin_if_empty(
        &self,
        password_hash: &str,
        now_secs: i64,
    ) -> Result<Option<(i64, i64)>> {
        validate_password_hash(password_hash)?;
        let conn = self.connect().await?;
        conn.execute("BEGIN IMMEDIATE", ()).await?;
        let res = async {
            let mut rows = conn.query("SELECT COUNT(*) FROM gui_users", ()).await?;
            let count = match rows.next().await? {
                Some(row) => row.get::<i64>(0)?,
                None => 0,
            };
            drop(rows);
            if count > 0 {
                return Ok(None);
            }
            conn.execute(
                "INSERT INTO gui_users (username, password_hash, password_gen, created_at, updated_at)
                 VALUES (?1, ?2, 1, ?3, ?3)",
                (ADMIN_USER, password_hash, now_secs),
            )
            .await?;
            let mut rows = conn
                .query(
                    "SELECT id, password_gen FROM gui_users WHERE username = ?1",
                    (ADMIN_USER,),
                )
                .await?;
            let created = rows
                .next()
                .await?
                .map(|r| Ok::<_, Error>((r.get::<i64>(0)?, r.get::<i64>(1)?)))
                .transpose()?;
            Ok(created)
        }
        .await;
        finish_tx(&conn, res).await
    }

    /// Set or replace the local admin password and revoke every active session.
    pub async fn set_admin_password(&self, password_hash: &str, now_secs: i64) -> Result<()> {
        validate_password_hash(password_hash)?;
        let conn = self.connect().await?;
        conn.execute("BEGIN IMMEDIATE", ()).await?;
        let res = async {
            let mut rows = conn
                .query(
                    "SELECT id FROM gui_users WHERE username = ?1",
                    (ADMIN_USER,),
                )
                .await?;
            let existing = rows.next().await?.map(|r| r.get::<i64>(0)).transpose()?;
            drop(rows);
            match existing {
                Some(id) => {
                    conn.execute(
                        "UPDATE gui_users
                         SET password_hash = ?1, password_gen = password_gen + 1, updated_at = ?2
                         WHERE id = ?3",
                        (password_hash, now_secs, id),
                    )
                    .await?;
                }
                None => {
                    conn.execute(
                        "INSERT INTO gui_users (username, password_hash, password_gen, created_at, updated_at)
                         VALUES (?1, ?2, 1, ?3, ?3)",
                        (ADMIN_USER, password_hash, now_secs),
                    )
                    .await?;
                }
            }
            conn.execute("DELETE FROM gui_sessions", ()).await?;
            Ok(())
        }
        .await;
        finish_tx(&conn, res).await
    }

    /// Change the admin password from a signed-in browser. Only succeeds if the credential
    /// generation still matches `expected_gen` (no other change raced it). The browser's old
    /// session (`current_token`) is always replaced by a fresh one, which is returned; other
    /// sessions are revoked when `sign_out_others` is set and kept otherwise.
    #[allow(clippy::too_many_arguments)]
    pub async fn change_admin_password(
        &self,
        user_id: i64,
        expected_gen: i64,
        password_hash: &str,
        current_token: &str,
        sign_out_others: bool,
        now_secs: i64,
        ttl_secs: i64,
    ) -> Result<Option<Secret>> {
        validate_password_hash(password_hash)?;
        let token = new_session_token();
        let digest = sha256_hex(token.expose());
        let old_digest = sha256_hex(current_token);
        let expires = now_secs.saturating_add(ttl_secs);
        let conn = self.connect().await?;
        conn.execute("BEGIN IMMEDIATE", ()).await?;
        let res = async {
            let mut rows = conn
                .query(
                    "SELECT password_gen FROM gui_users WHERE id = ?1",
                    (user_id,),
                )
                .await?;
            let current_gen = rows.next().await?.map(|r| r.get::<i64>(0)).transpose()?;
            drop(rows);
            if current_gen != Some(expected_gen) {
                return Ok(false);
            }
            conn.execute(
                "UPDATE gui_users
                 SET password_hash = ?1, password_gen = password_gen + 1, updated_at = ?2
                 WHERE id = ?3",
                (password_hash, now_secs, user_id),
            )
            .await?;
            if sign_out_others {
                conn.execute("DELETE FROM gui_sessions", ()).await?;
            } else {
                conn.execute(
                    "DELETE FROM gui_sessions WHERE token_hash = ?1 OR expires_at <= ?2",
                    (old_digest.as_str(), now_secs),
                )
                .await?;
            }
            conn.execute(
                "INSERT INTO gui_sessions (token_hash, user_id, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4)",
                (digest.as_str(), user_id, now_secs, expires),
            )
            .await?;
            Ok(true)
        }
        .await;
        let changed = finish_tx(&conn, res).await?;
        Ok(changed.then_some(token))
    }

    /// Look up `(user_id, password_hash, password_gen)` for `username`.
    pub async fn user_credentials(&self, username: &str) -> Result<Option<(i64, String, i64)>> {
        let conn = self.connect().await?;
        let mut rows = conn
            .query(
                "SELECT id, password_hash, password_gen FROM gui_users WHERE username = ?1",
                (username,),
            )
            .await?;
        match rows.next().await? {
            Some(row) => Ok(Some((
                row.get::<i64>(0)?,
                row.get::<String>(1)?,
                row.get::<i64>(2)?,
            ))),
            None => Ok(None),
        }
    }

    /// Mint a new session token for `user_id` only if its credential generation
    /// still matches `expected_gen`, pruning expired sessions in the same
    /// transaction. Returns `Ok(None)` if a password change or restore happened
    /// while verification was in flight.
    pub async fn create_session_for_gen(
        &self,
        user_id: i64,
        expected_gen: i64,
        now_secs: i64,
        ttl_secs: i64,
    ) -> Result<Option<Secret>> {
        let token = new_session_token();
        let digest = sha256_hex(token.expose());
        let expires = now_secs.saturating_add(ttl_secs);
        let conn = self.connect().await?;
        conn.execute("BEGIN IMMEDIATE", ()).await?;
        let res = async {
            let mut rows = conn
                .query(
                    "SELECT password_gen FROM gui_users WHERE id = ?1",
                    (user_id,),
                )
                .await?;
            let current_gen = rows.next().await?.map(|r| r.get::<i64>(0)).transpose()?;
            drop(rows);
            if current_gen != Some(expected_gen) {
                return Ok(false);
            }
            conn.execute(
                "DELETE FROM gui_sessions WHERE expires_at <= ?1",
                (now_secs,),
            )
            .await?;
            conn.execute(
                "INSERT INTO gui_sessions (token_hash, user_id, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4)",
                (digest.as_str(), user_id, now_secs, expires),
            )
            .await?;
            Ok(true)
        }
        .await;
        let minted = finish_tx(&conn, res).await?;
        Ok(minted.then_some(token))
    }

    /// Return the username if `token` matches an unexpired session.
    pub async fn validate_session(&self, token: &str, now_secs: i64) -> Result<Option<String>> {
        if token.is_empty() {
            return Ok(None);
        }
        let digest = sha256_hex(token);
        let conn = self.connect().await?;
        let mut rows = conn
            .query(
                "SELECT u.username
                 FROM gui_sessions s
                 JOIN gui_users u ON u.id = s.user_id
                 WHERE s.token_hash = ?1 AND s.expires_at > ?2",
                (digest.as_str(), now_secs),
            )
            .await?;
        match rows.next().await? {
            Some(row) => Ok(Some(row.get::<String>(0)?)),
            None => Ok(None),
        }
    }

    /// Note which browser a session belongs to ("Chrome on Windows").
    pub async fn label_session(&self, token: &str, device: &str) -> Result<()> {
        let digest = sha256_hex(token);
        let conn = self.connect().await?;
        conn.execute(
            "UPDATE gui_sessions SET device = ?1 WHERE token_hash = ?2",
            (device, digest.as_str()),
        )
        .await?;
        Ok(())
    }

    /// Every unexpired session, newest first.
    pub async fn list_sessions(&self, now_secs: i64) -> Result<Vec<SessionInfo>> {
        let conn = self.connect().await?;
        let mut rows = conn
            .query(
                "SELECT token_hash, created_at, expires_at, device FROM gui_sessions
                 WHERE expires_at > ?1 ORDER BY created_at DESC",
                (now_secs,),
            )
            .await?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await? {
            out.push(SessionInfo {
                id: row.get::<String>(0)?,
                created_at: row.get::<i64>(1)?,
                expires_at: row.get::<i64>(2)?,
                device: row.get::<Option<String>>(3)?,
            });
        }
        Ok(out)
    }

    /// The device icon chosen for each peer in the GUI, as (peer, icon) pairs in name order.
    pub async fn peer_icons(&self) -> Result<Vec<(String, String)>> {
        let conn = self.connect().await?;
        let mut rows = conn
            .query("SELECT peer, icon FROM gui_peer_icons ORDER BY peer", ())
            .await?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await? {
            out.push((row.get::<String>(0)?, row.get::<String>(1)?));
        }
        Ok(out)
    }

    /// Set the icon shown for `peer`, or clear it with `None`.
    pub async fn set_peer_icon(&self, peer: &str, icon: Option<&str>) -> Result<()> {
        let conn = self.connect().await?;
        conn.execute("DELETE FROM gui_peer_icons WHERE peer = ?1", (peer,))
            .await?;
        if let Some(icon) = icon {
            conn.execute(
                "INSERT INTO gui_peer_icons (peer, icon) VALUES (?1, ?2)",
                (peer, icon),
            )
            .await?;
        }
        Ok(())
    }

    /// The id (digest) of the session `token` would use.
    pub fn session_id(token: &str) -> String {
        sha256_hex(token)
    }

    /// Revoke one session by its id. Returns whether one was removed.
    pub async fn delete_session_by_id(&self, id: &str) -> Result<bool> {
        let conn = self.connect().await?;
        let n = conn
            .execute("DELETE FROM gui_sessions WHERE token_hash = ?1", (id,))
            .await?;
        Ok(n > 0)
    }

    /// Revoke every session except `current_token`'s. Returns how many were removed.
    pub async fn delete_other_sessions(&self, current_token: &str) -> Result<u64> {
        let digest = sha256_hex(current_token);
        let conn = self.connect().await?;
        let n = conn
            .execute(
                "DELETE FROM gui_sessions WHERE token_hash != ?1",
                (digest.as_str(),),
            )
            .await?;
        Ok(n)
    }

    /// Revoke one session token (logout).
    pub async fn delete_session(&self, token: &str) -> Result<()> {
        if token.is_empty() {
            return Ok(());
        }
        let digest = sha256_hex(token);
        let conn = self.connect().await?;
        conn.execute(
            "DELETE FROM gui_sessions WHERE token_hash = ?1",
            (digest.as_str(),),
        )
        .await?;
        Ok(())
    }
}

async fn finish_tx<T>(conn: &turso::Connection, result: Result<T>) -> Result<T> {
    match result {
        Ok(val) => {
            conn.execute("COMMIT", ()).await?;
            Ok(val)
        }
        Err(e) => {
            let _ = conn.execute("ROLLBACK", ()).await;
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;
    use parallax_core::testing::canonical_config;

    #[tokio::test]
    async fn admin_setup_login_sessions_and_backup_restore_clear_sessions() {
        let dir = TempDir::new_in(&std::env::temp_dir(), "parallax-gui-auth").unwrap();
        let db_path = dir.path().join("parallax.db");
        let key_path = dir.path().join("wg.key");
        std::fs::write(
            &key_path,
            format!(
                "{}\n",
                parallax_core::testing::keypair(200).private.expose_base64()
            ),
        )
        .unwrap();

        let mut store = Store::create(&db_path).await.unwrap();
        let cfg = canonical_config();
        store.save(&cfg).await.unwrap();

        let auth = store.gui_auth();
        assert!(!auth.has_admin().await.unwrap());

        // Peer icons: none to start with; set, replace and clear.
        assert!(auth.peer_icons().await.unwrap().is_empty());
        auth.set_peer_icon("laptop", Some("laptop")).await.unwrap();
        auth.set_peer_icon("phone", Some("phone")).await.unwrap();
        auth.set_peer_icon("laptop", Some("desktop")).await.unwrap();
        assert_eq!(
            auth.peer_icons().await.unwrap(),
            vec![
                ("laptop".to_string(), "desktop".to_string()),
                ("phone".to_string(), "phone".to_string()),
            ]
        );
        auth.set_peer_icon("laptop", None).await.unwrap();
        assert_eq!(auth.peer_icons().await.unwrap().len(), 1);

        // Short password and non-Argon2id hashes refused.
        assert!(hash_password(&Secret::new("short")).is_err());
        assert!(validate_password_hash("not-a-hash").is_err());
        assert!(validate_password_hash("$argon2i$v=19$m=4096,t=3,p=1$c2FsdHNhbHQ$abcd").is_err());

        let pw = Secret::new("correct-horse-battery");
        let hash = hash_password(&pw).unwrap();
        assert!(verify_password(&pw, &hash));
        assert!(!verify_password(&Secret::new("wrong-password"), &hash));

        // First-run setup succeeds once, second is a no-op.
        let (uid, gen1) = auth
            .setup_admin_if_empty(&hash, 1_000)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(gen1, 1);
        assert!(auth
            .setup_admin_if_empty(&hash, 1_001)
            .await
            .unwrap()
            .is_none());
        assert!(auth.has_admin().await.unwrap());

        let (cred_uid, stored_hash, cred_gen) =
            auth.user_credentials(ADMIN_USER).await.unwrap().unwrap();
        assert_eq!((cred_uid, cred_gen), (uid, 1));
        assert!(verify_password(&pw, &stored_hash));

        // Create and validate session, check expiry and logout.
        let tok = auth
            .create_session_for_gen(uid, gen1, 1_000, 3_600)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            auth.validate_session(tok.expose(), 2_000)
                .await
                .unwrap()
                .as_deref(),
            Some(ADMIN_USER)
        );
        assert_eq!(
            auth.validate_session(tok.expose(), 5_000).await.unwrap(),
            None
        );

        // Snapshot taken while a session is active must NOT change checksum when
        // another session is created, and restoring it must clear live sessions
        // while preserving the admin account and bumping password_gen.
        let snap1 = store.snapshot(&key_path).await.unwrap();
        let tok2 = auth
            .create_session_for_gen(uid, gen1, 2_000, 3_600)
            .await
            .unwrap()
            .unwrap();
        let snap2 = store.snapshot(&key_path).await.unwrap();
        assert_eq!(snap1.contents_sha256(), snap2.contents_sha256());

        let (backup_file, _) =
            crate::backup::write(&snap1, dir.path(), None, std::time::UNIX_EPOCH).unwrap();
        let opened = crate::backup::open(&backup_file, None).unwrap();
        let stage_dir = TempDir::new_in(dir.path(), "stage").unwrap();
        let staged = opened.stage(stage_dir.path()).await.unwrap();
        store.replace_with(&staged, Some(&cfg)).await.unwrap();

        // Active session cleared by restore, admin user preserved, stale gen rejected.
        assert!(auth.has_admin().await.unwrap());
        assert_eq!(
            auth.validate_session(tok2.expose(), 2_500).await.unwrap(),
            None
        );
        assert!(auth
            .create_session_for_gen(uid, gen1, 2_600, 3_600)
            .await
            .unwrap()
            .is_none());

        let (_, _, gen2) = auth.user_credentials(ADMIN_USER).await.unwrap().unwrap();
        assert_eq!(gen2, 2);

        // Password reset clears sessions and rejects stale in-flight logins.
        let tok3 = auth
            .create_session_for_gen(uid, gen2, 3_000, 3_600)
            .await
            .unwrap()
            .unwrap();
        let new_hash = hash_password(&Secret::new("another-strong-pass")).unwrap();
        auth.set_admin_password(&new_hash, 3_100).await.unwrap();
        assert_eq!(
            auth.validate_session(tok3.expose(), 3_200).await.unwrap(),
            None
        );
        assert!(auth
            .create_session_for_gen(uid, gen2, 3_200, 3_600)
            .await
            .unwrap()
            .is_none());
    }
}
