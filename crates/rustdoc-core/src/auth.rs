//! RBAC Authentication, Action Classification, and Lock Discipline.
//!
//! Formally specified in `formal/RustDocAuth.tla` and structurally checked
//! against drift by `formal/conformance/check_structural_drift.py`.

use std::fs;
use std::path::Path;

use crate::json::parse_json;
use crate::DbError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Admin,
    ReadOnly,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::ReadOnly => "readonly",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionClass {
    Read,
    Write,
    Ddl,
}

impl ActionClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            ActionClass::Read => "READ",
            ActionClass::Write => "WRITE",
            ActionClass::Ddl => "DDL",
        }
    }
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
    pub const ALL: [ActionKind; 16] = [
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
            ActionKind::ListCollections
            | ActionKind::Find
            | ActionKind::FindOne
            | ActionKind::Count
            | ActionKind::CountDocuments
            | ActionKind::Aggregate => LockRequirement::Shared,
            ActionKind::InsertOne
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

#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub admin_key: String,
    pub readonly_key: String,
    pub allow_public_read: bool,
    pub cors_origin: String,
}

impl AuthConfig {
    pub fn load_from_dir(data_dir: &Path) -> Result<Self, DbError> {
        let auth_path = data_dir.join("auth.json");
        if !auth_path.exists() {
            return Err(DbError::Io(
                "Database is not initialized yet. Open index.php (RustDoc Studio) first to generate db_data/auth.json.".to_string(),
            ));
        }
        let raw = fs::read_to_string(&auth_path)
            .map_err(|e| DbError::Io(format!("Failed to read auth.json: {}", e)))?;
        Self::from_json_str(&raw)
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
        })
    }
}

/// Constant-time byte slice comparison preventing timing side-channels on API keys.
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

/// Evaluates RBAC authorization matching `AuthorizeRequest` in `formal/RustDocAuth.tla`.
pub fn authenticate_action(
    auth: &AuthConfig,
    supplied_key: &str,
    action: ActionKind,
) -> Result<Role, DbError> {
    if constant_time_eq(supplied_key, &auth.admin_key) {
        return Ok(Role::Admin);
    }
    if !auth.readonly_key.is_empty() && constant_time_eq(supplied_key, &auth.readonly_key) {
        if action.action_class() == ActionClass::Read {
            return Ok(Role::ReadOnly);
        }
        return Err(DbError::Forbidden(format!(
            "Action '{}' requires Admin API Key (Read-Only key supplied)",
            action.as_str()
        )));
    }
    // Note: if an invalid non-empty key was explicitly supplied, reject with 401
    // even when allow_public_read is true, preventing silent downgrade masking typos;
    // anonymous (empty key) is allowed on Read actions iff allow_public_read == true.
    if supplied_key.is_empty()
        && auth.allow_public_read
        && action.action_class() == ActionClass::Read
    {
        return Ok(Role::ReadOnly);
    }
    Err(DbError::Unauthorized(
        "Unauthorized: valid X-API-Key header or api_key field is required".to_string(),
    ))
}
