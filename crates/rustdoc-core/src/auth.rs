//! Pure-CGI RBAC Authentication, Bootstrap Lifecycle, Session Management, and Lock Discipline.
//!
//! Formally specified in `formal/RustDocAuth.tla` and structurally checked
//! against drift by `formal/conformance/check_structural_drift.py`.

use std::fs::{self, File};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{csprng_hex, pbkdf2_hmac_sha256_hex, sha256_hex, DEFAULT_PBKDF2_ITERATIONS};
use crate::json::{parse_json, Value};
use crate::DbError;

pub const STUDIO_SESSION_TTL_SECS: u64 = 43_200; // 12 hours

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    PublicMeta,
    Admin,
    ReadOnly,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::PublicMeta => "public_meta",
            Role::Admin => "admin",
            Role::ReadOnly => "readonly",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionClass {
    PublicMeta,
    Bootstrap,
    StudioAuth,
    StudioAdmin,
    Read,
    Write,
    Ddl,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockRequirement {
    None,
    Shared,
    Exclusive,
}

impl LockRequirement {
    pub fn as_str(&self) -> &'static str {
        match self {
            LockRequirement::None => "NONE",
            LockRequirement::Shared => "LOCK_SH",
            LockRequirement::Exclusive => "LOCK_EX",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionKind {
    StudioStatus,
    StudioSetup,
    StudioLogin,
    StudioLogout,
    StudioUpdateSecurity,
    Ping,
    ListCollections,
    Find,
    FindOne,
    Count,
    CountDocuments,
    Aggregate,
    InsertOne,
    InsertMany,
    UpdateOne,
    UpdateMany,
    DeleteOne,
    DeleteMany,
    CreateIndex,
    DropIndex,
    DropCollection,
}

impl ActionKind {
    pub const ALL: [ActionKind; 21] = [
        ActionKind::StudioStatus,
        ActionKind::StudioSetup,
        ActionKind::StudioLogin,
        ActionKind::StudioLogout,
        ActionKind::StudioUpdateSecurity,
        ActionKind::Ping,
        ActionKind::ListCollections,
        ActionKind::Find,
        ActionKind::FindOne,
        ActionKind::Count,
        ActionKind::CountDocuments,
        ActionKind::Aggregate,
        ActionKind::InsertOne,
        ActionKind::InsertMany,
        ActionKind::UpdateOne,
        ActionKind::UpdateMany,
        ActionKind::DeleteOne,
        ActionKind::DeleteMany,
        ActionKind::CreateIndex,
        ActionKind::DropIndex,
        ActionKind::DropCollection,
    ];

    pub fn parse(raw: &str) -> Result<Self, DbError> {
        match raw {
            "studioStatus" => Ok(ActionKind::StudioStatus),
            "studioSetup" => Ok(ActionKind::StudioSetup),
            "studioLogin" => Ok(ActionKind::StudioLogin),
            "studioLogout" => Ok(ActionKind::StudioLogout),
            "studioUpdateSecurity" => Ok(ActionKind::StudioUpdateSecurity),
            "ping" => Ok(ActionKind::Ping),
            "listCollections" => Ok(ActionKind::ListCollections),
            "find" => Ok(ActionKind::Find),
            "findOne" => Ok(ActionKind::FindOne),
            "count" => Ok(ActionKind::Count),
            "countDocuments" => Ok(ActionKind::CountDocuments),
            "aggregate" => Ok(ActionKind::Aggregate),
            "insertOne" => Ok(ActionKind::InsertOne),
            "insertMany" => Ok(ActionKind::InsertMany),
            "updateOne" => Ok(ActionKind::UpdateOne),
            "updateMany" => Ok(ActionKind::UpdateMany),
            "deleteOne" => Ok(ActionKind::DeleteOne),
            "deleteMany" => Ok(ActionKind::DeleteMany),
            "createIndex" => Ok(ActionKind::CreateIndex),
            "dropIndex" => Ok(ActionKind::DropIndex),
            "dropCollection" => Ok(ActionKind::DropCollection),
            other => Err(DbError::BadRequest(format!("Unknown action '{}'", other))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ActionKind::StudioStatus => "studioStatus",
            ActionKind::StudioSetup => "studioSetup",
            ActionKind::StudioLogin => "studioLogin",
            ActionKind::StudioLogout => "studioLogout",
            ActionKind::StudioUpdateSecurity => "studioUpdateSecurity",
            ActionKind::Ping => "ping",
            ActionKind::ListCollections => "listCollections",
            ActionKind::Find => "find",
            ActionKind::FindOne => "findOne",
            ActionKind::Count => "count",
            ActionKind::CountDocuments => "countDocuments",
            ActionKind::Aggregate => "aggregate",
            ActionKind::InsertOne => "insertOne",
            ActionKind::InsertMany => "insertMany",
            ActionKind::UpdateOne => "updateOne",
            ActionKind::UpdateMany => "updateMany",
            ActionKind::DeleteOne => "deleteOne",
            ActionKind::DeleteMany => "deleteMany",
            ActionKind::CreateIndex => "createIndex",
            ActionKind::DropIndex => "dropIndex",
            ActionKind::DropCollection => "dropCollection",
        }
    }

    pub fn action_class(&self) -> ActionClass {
        match self {
            ActionKind::StudioStatus => ActionClass::PublicMeta,
            ActionKind::StudioSetup => ActionClass::Bootstrap,
            ActionKind::StudioLogin => ActionClass::StudioAuth,
            ActionKind::StudioLogout | ActionKind::StudioUpdateSecurity => ActionClass::StudioAdmin,
            ActionKind::Ping
            | ActionKind::ListCollections
            | ActionKind::Find
            | ActionKind::FindOne
            | ActionKind::Count
            | ActionKind::CountDocuments
            | ActionKind::Aggregate => ActionClass::Read,
            ActionKind::InsertOne
            | ActionKind::InsertMany
            | ActionKind::UpdateOne
            | ActionKind::UpdateMany
            | ActionKind::DeleteOne
            | ActionKind::DeleteMany => ActionClass::Write,
            ActionKind::CreateIndex | ActionKind::DropIndex | ActionKind::DropCollection => {
                ActionClass::Ddl
            }
        }
    }

    pub fn lock_requirement(&self) -> LockRequirement {
        match self {
            ActionKind::Ping => LockRequirement::None,
            ActionKind::StudioStatus
            | ActionKind::ListCollections
            | ActionKind::Find
            | ActionKind::FindOne
            | ActionKind::Count
            | ActionKind::CountDocuments
            | ActionKind::Aggregate => LockRequirement::Shared,
            ActionKind::StudioSetup
            | ActionKind::StudioLogin
            | ActionKind::StudioLogout
            | ActionKind::StudioUpdateSecurity
            | ActionKind::InsertOne
            | ActionKind::InsertMany
            | ActionKind::UpdateOne
            | ActionKind::UpdateMany
            | ActionKind::DeleteOne
            | ActionKind::DeleteMany
            | ActionKind::CreateIndex
            | ActionKind::DropIndex
            | ActionKind::DropCollection => LockRequirement::Exclusive,
        }
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub admin_key: String,
    pub readonly_key: String,
    pub allow_public_read: bool,
    pub cors_origin: String,
    pub password_salt: String,
    pub password_pbkdf2: String,
    pub pbkdf2_iters: u32,
    pub session_sha256: String,
    pub session_expires_at: u64,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            admin_key: String::new(),
            readonly_key: String::new(),
            allow_public_read: false,
            cors_origin: "*".to_string(),
            password_salt: String::new(),
            password_pbkdf2: String::new(),
            pbkdf2_iters: DEFAULT_PBKDF2_ITERATIONS,
            session_sha256: String::new(),
            session_expires_at: 0,
        }
    }
}

impl AuthConfig {
    pub fn load_optional(data_dir: &Path) -> Result<Option<Self>, DbError> {
        let auth_path = data_dir.join("auth.json");
        if !auth_path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&auth_path)
            .map_err(|e| DbError::Io(format!("Failed to read auth.json: {}", e)))?;
        Self::from_json_str(&raw).map(Some)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, DbError> {
        let val =
            parse_json(raw).map_err(|e| DbError::Io(format!("Invalid auth.json format: {}", e)))?;
        let admin_key = val
            .get("admin_key")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let readonly_key = val
            .get("readonly_key")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let allow_public_read = val
            .get("allow_public_read")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let cors_origin = val
            .get("cors_origin")
            .and_then(|v| v.as_str())
            .unwrap_or("*")
            .to_string();
        let password_salt = val
            .get("password_salt")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let password_pbkdf2 = val
            .get("password_pbkdf2")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let pbkdf2_iters = val
            .get("pbkdf2_iters")
            .and_then(|v| v.as_i64())
            .unwrap_or(DEFAULT_PBKDF2_ITERATIONS as i64)
            .max(1) as u32;
        let session_sha256 = val
            .get("session_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let session_expires_at = val
            .get("session_expires_at")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            .max(0) as u64;

        if admin_key.len() < 16 {
            return Err(DbError::Io(
                "Invalid admin_key in auth.json (minimum 16 chars)".to_string(),
            ));
        }
        if !readonly_key.is_empty() && constant_time_eq(&admin_key, &readonly_key) {
            return Err(DbError::Io(
                "admin_key and readonly_key must be distinct".to_string(),
            ));
        }
        Ok(Self {
            admin_key,
            readonly_key,
            allow_public_read,
            cors_origin,
            password_salt,
            password_pbkdf2,
            pbkdf2_iters,
            session_sha256,
            session_expires_at,
        })
    }

    pub fn to_json_value(&self) -> Value {
        Value::Object(vec![
            ("admin_key".to_string(), Value::Str(self.admin_key.clone())),
            (
                "readonly_key".to_string(),
                Value::Str(self.readonly_key.clone()),
            ),
            (
                "allow_public_read".to_string(),
                Value::Bool(self.allow_public_read),
            ),
            (
                "cors_origin".to_string(),
                Value::Str(self.cors_origin.clone()),
            ),
            (
                "password_salt".to_string(),
                Value::Str(self.password_salt.clone()),
            ),
            (
                "password_pbkdf2".to_string(),
                Value::Str(self.password_pbkdf2.clone()),
            ),
            (
                "pbkdf2_iters".to_string(),
                Value::Int(self.pbkdf2_iters as i64),
            ),
            (
                "session_sha256".to_string(),
                Value::Str(self.session_sha256.clone()),
            ),
            (
                "session_expires_at".to_string(),
                Value::Int(self.session_expires_at as i64),
            ),
        ])
    }

    /// Atomically writes `auth.json` with `0600` permissions + `fsync` + `rename`.
    /// Caller MUST hold `DbEngine::acquire_exclusive()`.
    pub fn save_atomic(&self, data_dir: &Path) -> Result<(), DbError> {
        let tmp_path = data_dir.join(".auth.json.tmp");
        let final_path = data_dir.join("auth.json");
        {
            let mut f = File::create(&tmp_path)
                .map_err(|e| DbError::Io(format!("Failed to create .auth.json.tmp: {}", e)))?;
            #[cfg(unix)]
            {
                let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
            }
            f.write_all(self.to_json_value().to_json().as_bytes())
                .map_err(|e| DbError::Io(format!("Failed writing .auth.json.tmp: {}", e)))?;
            f.sync_all()
                .map_err(|e| DbError::Io(format!("fsync failed on .auth.json.tmp: {}", e)))?;
        }
        fs::rename(&tmp_path, &final_path)
            .map_err(|e| DbError::Io(format!("Atomic rename of auth.json failed: {}", e)))?;
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&final_path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn verify_password(&self, candidate_pw: &str) -> bool {
        if self.password_pbkdf2.is_empty() || self.password_salt.is_empty() {
            return false;
        }
        let derived = pbkdf2_hmac_sha256_hex(
            candidate_pw.as_bytes(),
            self.password_salt.as_bytes(),
            self.pbkdf2_iters,
        );
        constant_time_eq(&derived, &self.password_pbkdf2)
    }

    pub fn set_password(&mut self, new_pw: &str, iters: u32) -> Result<(), DbError> {
        if new_pw.len() < 8 || new_pw.len() > 256 {
            return Err(DbError::BadRequest(
                "Password must be between 8 and 256 bytes".to_string(),
            ));
        }
        let salt = csprng_hex(16)?;
        let hash = pbkdf2_hmac_sha256_hex(new_pw.as_bytes(), salt.as_bytes(), iters);
        self.password_salt = salt;
        self.password_pbkdf2 = hash;
        self.pbkdf2_iters = iters;
        Ok(())
    }

    pub fn mint_session(&mut self, now_secs: u64) -> Result<String, DbError> {
        let raw_token = format!("rk_sess_{}", csprng_hex(24)?);
        self.session_sha256 = sha256_hex(raw_token.as_bytes());
        self.session_expires_at = now_secs.saturating_add(STUDIO_SESSION_TTL_SECS);
        Ok(raw_token)
    }

    pub fn clear_session(&mut self) {
        self.session_sha256.clear();
        self.session_expires_at = 0;
    }

    pub fn is_valid_session(&self, supplied_token: &str, now_secs: u64) -> bool {
        if supplied_token.is_empty()
            || self.session_sha256.is_empty()
            || now_secs >= self.session_expires_at
        {
            return false;
        }
        let digest = sha256_hex(supplied_token.as_bytes());
        constant_time_eq(&digest, &self.session_sha256)
    }
}

pub fn generate_api_key(prefix: &str) -> Result<String, DbError> {
    Ok(format!("{}_{}", prefix, csprng_hex(20)?))
}

/// Constant-time byte slice comparison preventing timing side-channels.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() || a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&ba, &bb) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        diff |= ba ^ bb;
    }
    diff == 0
}

/// Pure RBAC & Bootstrap evaluator matching `DecideAuth` in `formal/RustDocAuth.tla`.
pub fn authenticate_request_state(
    auth_opt: Option<&AuthConfig>,
    supplied_credential: &str,
    action: ActionKind,
    now_secs: u64,
) -> Result<Role, DbError> {
    match action.action_class() {
        ActionClass::PublicMeta => return Ok(Role::PublicMeta),
        ActionClass::Bootstrap => {
            return if auth_opt.is_none() {
                Ok(Role::Admin)
            } else {
                Err(DbError::AlreadyInitialized(
                    "Database is already initialized; studioSetup cannot overwrite existing credentials"
                        .to_string(),
                ))
            };
        }
        ActionClass::StudioAuth => {
            return if auth_opt.is_some() {
                Ok(Role::PublicMeta)
            } else {
                Err(DbError::Unauthorized(
                    "Database is not initialized yet. Run studioSetup first.".to_string(),
                ))
            };
        }
        _ => {}
    }

    let Some(auth) = auth_opt else {
        return Err(DbError::Unauthorized(
            "Database is not initialized yet. Run studioSetup first.".to_string(),
        ));
    };

    let is_admin_cred = constant_time_eq(supplied_credential, &auth.admin_key)
        || auth.is_valid_session(supplied_credential, now_secs);

    if is_admin_cred {
        return Ok(Role::Admin);
    }

    if !auth.readonly_key.is_empty() && constant_time_eq(supplied_credential, &auth.readonly_key) {
        if action.action_class() == ActionClass::Read {
            return Ok(Role::ReadOnly);
        }
        return Err(DbError::Forbidden(format!(
            "Action '{}' requires Admin privileges (Read-Only key supplied)",
            action.as_str()
        )));
    }

    if supplied_credential.is_empty()
        && auth.allow_public_read
        && action.action_class() == ActionClass::Read
    {
        return Ok(Role::ReadOnly);
    }

    Err(DbError::Unauthorized(
        "Unauthorized: valid X-API-Key, X-Studio-Session, or Authorization Bearer token is required"
            .to_string(),
    ))
}

/// Convenience wrapper for initialized `AuthConfig` tests.
pub fn authenticate_action(
    auth: &AuthConfig,
    supplied_key: &str,
    action: ActionKind,
) -> Result<Role, DbError> {
    authenticate_request_state(Some(auth), supplied_key, action, now_unix_secs())
}
