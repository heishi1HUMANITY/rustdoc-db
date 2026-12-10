//! Command Dispatcher handling Pure-CGI Studio Bootstrap/Session actions
//! and Mongo-like database operations.

use crate::auth::{
    authenticate_request_state, generate_api_key, now_unix_secs, ActionKind, AuthConfig, Role,
};
use crate::crypto::DEFAULT_PBKDF2_ITERATIONS;
use crate::json::Value;
use crate::storage::DbEngine;
use crate::DbError;

pub struct CommandOutput {
    pub action: ActionKind,
    pub role: Role,
    pub plan: String,
    pub docs_examined: usize,
    pub cors_origin: String,
    pub result: Value,
}

fn validate_cors_origin(raw: &str) -> Result<(), DbError> {
    if raw.contains(['\r', '\n', '\0']) {
        return Err(DbError::BadRequest(
            "Invalid characters in cors_origin".to_string(),
        ));
    }
    Ok(())
}

/// Primary entrypoint for CGI/CLI requests: automatically manages `auth.json` lifecycle
/// (`studioStatus`, `studioSetup`, `studioLogin`, `studioLogout`, `studioUpdateSecurity`)
/// alongside all 16 database actions under POSIX `flock`.
pub fn process_request(
    engine: &DbEngine,
    supplied_credential: &str,
    req: &Value,
) -> Result<CommandOutput, DbError> {
    let action_raw = req.get("action").and_then(|v| v.as_str()).unwrap_or("ping");
    let action = ActionKind::parse(action_raw)?;
    let now = now_unix_secs();

    match action {
        ActionKind::StudioStatus => {
            let _guard = engine.acquire_shared()?;
            let auth_opt = AuthConfig::load_optional(engine.data_dir())?;
            let cors = auth_opt
                .as_ref()
                .map(|a| a.cors_origin.clone())
                .unwrap_or_default();
            Ok(CommandOutput {
                action,
                role: Role::PublicMeta,
                plan: "META".to_string(),
                docs_examined: 0,
                cors_origin: cors,
                result: Value::Object(vec![
                    ("initialized".to_string(), Value::Bool(auth_opt.is_some())),
                    (
                        "engine".to_string(),
                        Value::Str("RustDocDB/0.2 (pure-cgi)".to_string()),
                    ),
                ]),
            })
        }
        ActionKind::StudioSetup => {
            let _guard = engine.acquire_exclusive()?;
            let existing = AuthConfig::load_optional(engine.data_dir())?;
            let _ =
                authenticate_request_state(existing.as_ref(), supplied_credential, action, now)?;

            let pw = req
                .get("password")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    DbError::BadRequest(
                        "studioSetup requires 'password' string (min 8 chars)".to_string(),
                    )
                })?;
            let cors_origin = if let Some(co) = req.get("cors_origin").and_then(|v| v.as_str()) {
                validate_cors_origin(co)?;
                let trimmed = co.trim();
                if trimmed.is_empty() {
                    "*".to_string()
                } else {
                    trimmed.to_string()
                }
            } else {
                "*".to_string()
            };

            let mut cfg = AuthConfig {
                admin_key: generate_api_key("rk_admin")?,
                readonly_key: generate_api_key("rk_ro")?,
                allow_public_read: false,
                cors_origin,
                ..AuthConfig::default()
            };
            cfg.set_password(pw, DEFAULT_PBKDF2_ITERATIONS)?;
            let session_token = cfg.mint_session(now)?;
            cfg.save_atomic(engine.data_dir())?;

            Ok(CommandOutput {
                action,
                role: Role::Admin,
                plan: "BOOTSTRAP".to_string(),
                docs_examined: 0,
                cors_origin: String::new(),
                result: Value::Object(vec![
                    ("initialized".to_string(), Value::Bool(true)),
                    ("session_token".to_string(), Value::Str(session_token)),
                    (
                        "session_expires_at".to_string(),
                        Value::Int(cfg.session_expires_at as i64),
                    ),
                    ("admin_key".to_string(), Value::Str(cfg.admin_key)),
                    ("readonly_key".to_string(), Value::Str(cfg.readonly_key)),
                    (
                        "allow_public_read".to_string(),
                        Value::Bool(cfg.allow_public_read),
                    ),
                    ("cors_origin".to_string(), Value::Str(cfg.cors_origin)),
                ]),
            })
        }
        ActionKind::StudioLogin => {
            let _guard = engine.acquire_exclusive()?;
            let mut cfg = AuthConfig::load_optional(engine.data_dir())?.ok_or_else(|| {
                DbError::Unauthorized(
                    "Database is not initialized yet. Run studioSetup first.".to_string(),
                )
            })?;
            if let Some(co) = req.get("cors_origin").and_then(|v| v.as_str()) {
                validate_cors_origin(co)?;
            }
            let pw = req.get("password").and_then(|v| v.as_str()).unwrap_or("");
            if !cfg.verify_password(pw) {
                return Err(DbError::Unauthorized("Invalid studio password".to_string()));
            }
            let session_token = cfg.mint_session(now)?;
            cfg.save_atomic(engine.data_dir())?;

            Ok(CommandOutput {
                action,
                role: Role::Admin,
                plan: "AUTH".to_string(),
                docs_examined: 0,
                cors_origin: String::new(),
                result: Value::Object(vec![
                    ("session_token".to_string(), Value::Str(session_token)),
                    (
                        "session_expires_at".to_string(),
                        Value::Int(cfg.session_expires_at as i64),
                    ),
                    ("admin_key".to_string(), Value::Str(cfg.admin_key)),
                    ("readonly_key".to_string(), Value::Str(cfg.readonly_key)),
                    (
                        "allow_public_read".to_string(),
                        Value::Bool(cfg.allow_public_read),
                    ),
                    ("cors_origin".to_string(), Value::Str(cfg.cors_origin)),
                ]),
            })
        }
        ActionKind::StudioLogout => {
            let _guard = engine.acquire_exclusive()?;
            let auth_opt = AuthConfig::load_optional(engine.data_dir())?;
            let _ =
                authenticate_request_state(auth_opt.as_ref(), supplied_credential, action, now)?;
            if let Some(co) = req.get("cors_origin").and_then(|v| v.as_str()) {
                validate_cors_origin(co)?;
            }
            let mut cfg = auth_opt.unwrap();
            cfg.clear_session();
            cfg.save_atomic(engine.data_dir())?;
            Ok(CommandOutput {
                action,
                role: Role::Admin,
                plan: "AUTH".to_string(),
                docs_examined: 0,
                cors_origin: String::new(),
                result: Value::Object(vec![("logged_out".to_string(), Value::Bool(true))]),
            })
        }
        ActionKind::StudioUpdateSecurity => {
            let _guard = engine.acquire_exclusive()?;
            let auth_opt = AuthConfig::load_optional(engine.data_dir())?;
            let _ =
                authenticate_request_state(auth_opt.as_ref(), supplied_credential, action, now)?;
            let mut cfg = auth_opt.unwrap();

            if let Some(co) = req.get("cors_origin").and_then(|v| v.as_str()) {
                validate_cors_origin(co)?;
                let trimmed = co.trim();
                cfg.cors_origin = if trimmed.is_empty() {
                    "*".to_string()
                } else {
                    trimmed.to_string()
                };
            }
            if req
                .get("rotate_admin")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                cfg.admin_key = generate_api_key("rk_admin")?;
            }
            if req
                .get("rotate_readonly")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                cfg.readonly_key = generate_api_key("rk_ro")?;
            }
            if let Some(pub_read) = req.get("allow_public_read").and_then(|v| v.as_bool()) {
                cfg.allow_public_read = pub_read;
            }
            if let Some(new_pw) = req.get("new_password").and_then(|v| v.as_str()) {
                if !new_pw.is_empty() {
                    cfg.set_password(new_pw, DEFAULT_PBKDF2_ITERATIONS)?;
                }
            }
            cfg.save_atomic(engine.data_dir())?;

            Ok(CommandOutput {
                action,
                role: Role::Admin,
                plan: "AUTH".to_string(),
                docs_examined: 0,
                cors_origin: String::new(),
                result: Value::Object(vec![
                    ("admin_key".to_string(), Value::Str(cfg.admin_key)),
                    ("readonly_key".to_string(), Value::Str(cfg.readonly_key)),
                    (
                        "allow_public_read".to_string(),
                        Value::Bool(cfg.allow_public_read),
                    ),
                    ("cors_origin".to_string(), Value::Str(cfg.cors_origin)),
                ]),
            })
        }
        _ => {
            let _auth_guard = engine.acquire_shared()?;
            let auth_opt = AuthConfig::load_optional(engine.data_dir())?;
            let cors = auth_opt
                .as_ref()
                .map(|a| a.cors_origin.clone())
                .unwrap_or_default();
            let role =
                authenticate_request_state(auth_opt.as_ref(), supplied_credential, action, now)?;
            let (plan, docs_examined, result) = dispatch_command(engine, action, role, req)?;
            Ok(CommandOutput {
                action,
                role,
                plan,
                docs_examined,
                cors_origin: cors,
                result,
            })
        }
    }
}

pub fn execute_authenticated_request(
    engine: &DbEngine,
    auth: &AuthConfig,
    supplied_key: &str,
    req: &Value,
) -> Result<CommandOutput, DbError> {
    let action_raw = req.get("action").and_then(|v| v.as_str()).unwrap_or("ping");
    let action = ActionKind::parse(action_raw)?;
    let role = authenticate_request_state(Some(auth), supplied_key, action, now_unix_secs())?;
    let (plan, docs_examined, result) = dispatch_command(engine, action, role, req)?;
    Ok(CommandOutput {
        action,
        role,
        plan,
        docs_examined,
        cors_origin: auth.cors_origin.clone(),
        result,
    })
}

pub fn dispatch_command(
    engine: &DbEngine,
    action: ActionKind,
    role: Role,
    req: &Value,
) -> Result<(String, usize, Value), DbError> {
    let col = req.get("collection").and_then(|v| v.as_str()).unwrap_or("");
    let empty_obj = Value::Object(Vec::new());

    match action {
        ActionKind::StudioStatus
        | ActionKind::StudioSetup
        | ActionKind::StudioLogin
        | ActionKind::StudioLogout
        | ActionKind::StudioUpdateSecurity => Err(DbError::BadRequest(
            "Studio lifecycle actions must be routed via process_request".to_string(),
        )),
        ActionKind::Ping => Ok((
            "META".to_string(),
            0,
            Value::Object(vec![
                ("pong".to_string(), Value::Bool(true)),
                ("role".to_string(), Value::Str(role.as_str().to_string())),
                (
                    "engine".to_string(),
                    Value::Str("RustDocDB/0.2 (pure-cgi)".to_string()),
                ),
            ]),
        )),
        ActionKind::ListCollections => {
            let res = engine.list_collections()?;
            Ok(("META".to_string(), 0, res))
        }
        ActionKind::InsertOne => {
            let doc = req.get("document").cloned().ok_or_else(|| {
                DbError::BadRequest("insertOne requires 'document' object".to_string())
            })?;
            let res = engine.insert_docs(col, vec![doc])?;
            let id = res
                .get("inserted_ids")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .cloned()
                .unwrap_or(Value::Null);
            Ok((
                "WRITE".to_string(),
                1,
                Value::Object(vec![
                    ("inserted_count".to_string(), Value::Int(1)),
                    ("inserted_id".to_string(), id),
                ]),
            ))
        }
        ActionKind::InsertMany => {
            let docs = req
                .get("documents")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    DbError::BadRequest("insertMany requires 'documents' array".to_string())
                })?
                .to_vec();
            let count = docs.len();
            let res = engine.insert_docs(col, docs)?;
            Ok(("WRITE".to_string(), count, res))
        }
        ActionKind::Find => {
            let filter = req.get("filter").unwrap_or(&empty_obj);
            let sort = req.get("sort");
            let proj = req.get("projection");
            let skip = req.get("skip").and_then(|v| v.as_i64()).unwrap_or(0).max(0) as usize;
            let limit = req
                .get("limit")
                .and_then(|v| v.as_i64())
                .unwrap_or(100)
                .clamp(1, 5000) as usize;
            engine.find_docs(col, filter, sort, proj, skip, limit, false)
        }
        ActionKind::FindOne => {
            let filter = req.get("filter").unwrap_or(&empty_obj);
            let sort = req.get("sort");
            let proj = req.get("projection");
            engine.find_docs(col, filter, sort, proj, 0, 1, true)
        }
        ActionKind::Count | ActionKind::CountDocuments => {
            let filter = req.get("filter").unwrap_or(&empty_obj);
            engine.count_docs(col, filter)
        }
        ActionKind::UpdateOne => {
            let filter = req.get("filter").unwrap_or(&empty_obj);
            let update = req.get("update").ok_or_else(|| {
                DbError::BadRequest("updateOne requires 'update' object".to_string())
            })?;
            let upsert = req.get("upsert").and_then(|v| v.as_bool()).unwrap_or(false);
            engine.update_docs(col, filter, update, false, upsert)
        }
        ActionKind::UpdateMany => {
            let filter = req.get("filter").unwrap_or(&empty_obj);
            let update = req.get("update").ok_or_else(|| {
                DbError::BadRequest("updateMany requires 'update' object".to_string())
            })?;
            let upsert = req.get("upsert").and_then(|v| v.as_bool()).unwrap_or(false);
            engine.update_docs(col, filter, update, true, upsert)
        }
        ActionKind::DeleteOne => {
            let filter = req.get("filter").unwrap_or(&empty_obj);
            engine.delete_docs(col, filter, false)
        }
        ActionKind::DeleteMany => {
            let filter = req.get("filter").unwrap_or(&empty_obj);
            engine.delete_docs(col, filter, true)
        }
        ActionKind::Aggregate => {
            let pipeline = req
                .get("pipeline")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    DbError::BadRequest("aggregate requires 'pipeline' array".to_string())
                })?;
            engine.aggregate_docs(col, pipeline)
        }
        ActionKind::CreateIndex => {
            let field = req.get("field").and_then(|v| v.as_str()).ok_or_else(|| {
                DbError::BadRequest("createIndex requires 'field' string".to_string())
            })?;
            let unique = req.get("unique").and_then(|v| v.as_bool()).unwrap_or(false);
            let res = engine.create_index(col, field, unique)?;
            Ok(("DDL".to_string(), 0, res))
        }
        ActionKind::DropIndex => {
            let field = req
                .get("field")
                .or_else(|| req.get("name"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    DbError::BadRequest("dropIndex requires 'field' or 'name'".to_string())
                })?;
            let res = engine.drop_index(col, field)?;
            Ok(("DDL".to_string(), 0, res))
        }
        ActionKind::DropCollection => {
            let res = engine.drop_collection(col)?;
            Ok(("DDL".to_string(), 0, res))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_json;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static CMD_TEST_SEQ: AtomicUsize = AtomicUsize::new(1);

    fn temp_cmd_dir(label: &str) -> std::path::PathBuf {
        let id = CMD_TEST_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "rustdoc_cmd_{}_{}_{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn studio_cors_defaults_and_crlf_validation() {
        let dir = temp_cmd_dir("cors_ctrl");
        let engine = DbEngine::open(&dir).unwrap();

        // Uninitialized studioStatus MUST NOT return "*"
        let st_uninit = process_request(
            &engine,
            "",
            &parse_json(r#"{"action":"studioStatus"}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(st_uninit.cors_origin, "");

        // Reject CR, LF, NUL in studioSetup cors_origin
        for bad in [
            "https://a.com\r\nX: 1",
            "https://a.com\n",
            "https://a.com\0",
        ] {
            let req = Value::Object(vec![
                ("action".to_string(), Value::Str("studioSetup".to_string())),
                (
                    "password".to_string(),
                    Value::Str("StrongPassword!2026".to_string()),
                ),
                ("cors_origin".to_string(), Value::Str(bad.to_string())),
            ]);
            assert_eq!(
                process_request(&engine, "", &req).err(),
                Some(DbError::BadRequest(
                    "Invalid characters in cors_origin".to_string()
                ))
            );
        }

        // Valid studioSetup stores cors_origin in result, but CommandOutput.cors_origin MUST be ""
        let setup_out = process_request(
            &engine,
            "",
            &parse_json(
                r#"{"action":"studioSetup","password":"StrongPassword!2026","cors_origin":"https://app.example.com"}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(setup_out.cors_origin, "");
        assert_eq!(
            setup_out.result.get("cors_origin").and_then(|v| v.as_str()),
            Some("https://app.example.com")
        );

        let admin_key = setup_out
            .result
            .get("admin_key")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();

        // studioLogin emits empty CommandOutput.cors_origin, returns stored cors_origin in result
        let login_out = process_request(
            &engine,
            "",
            &parse_json(r#"{"action":"studioLogin","password":"StrongPassword!2026"}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(login_out.cors_origin, "");
        assert_eq!(
            login_out.result.get("cors_origin").and_then(|v| v.as_str()),
            Some("https://app.example.com")
        );

        // studioUpdateSecurity rejects CR/LF/NUL and updates cleanly with empty CommandOutput.cors_origin
        let bad_upd = Value::Object(vec![
            (
                "action".to_string(),
                Value::Str("studioUpdateSecurity".to_string()),
            ),
            (
                "cors_origin".to_string(),
                Value::Str("https://b.com\r".to_string()),
            ),
        ]);
        assert_eq!(
            process_request(&engine, &admin_key, &bad_upd).err(),
            Some(DbError::BadRequest(
                "Invalid characters in cors_origin".to_string()
            ))
        );

        let upd_out = process_request(
            &engine,
            &admin_key,
            &parse_json(
                r#"{"action":"studioUpdateSecurity","cors_origin":"https://next.example.com"}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(upd_out.cors_origin, "");
        assert_eq!(
            upd_out.result.get("cors_origin").and_then(|v| v.as_str()),
            Some("https://next.example.com")
        );

        // Regular DB command returns configured cors_origin
        let ping_out = process_request(
            &engine,
            &admin_key,
            &parse_json(r#"{"action":"ping"}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(ping_out.cors_origin, "https://next.example.com");

        // studioLogout emits empty CommandOutput.cors_origin
        let logout_out = process_request(
            &engine,
            &admin_key,
            &parse_json(r#"{"action":"studioLogout"}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(logout_out.cors_origin, "");

        let _ = fs::remove_dir_all(&dir);
    }
}
