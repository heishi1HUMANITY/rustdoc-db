//! Command Dispatcher routing authenticated JSON requests to `DbEngine`.

use crate::auth::{authenticate_action, ActionKind, AuthConfig, Role};
use crate::json::Value;
use crate::storage::DbEngine;
use crate::DbError;

pub struct CommandOutput {
    pub action: ActionKind,
    pub role: Role,
    pub plan: String,
    pub docs_examined: usize,
    pub result: Value,
}

pub fn execute_authenticated_request(
    engine: &DbEngine,
    auth: &AuthConfig,
    supplied_key: &str,
    req: &Value,
) -> Result<CommandOutput, DbError> {
    let action_raw = req.get("action").and_then(|v| v.as_str()).unwrap_or("ping");
    let action = ActionKind::parse(action_raw)?;
    let role = authenticate_action(auth, supplied_key, action)?;
    let (plan, docs_examined, result) = dispatch_command(engine, action, role, req)?;
    Ok(CommandOutput {
        action,
        role,
        plan,
        docs_examined,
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
        ActionKind::Ping => Ok((
            "META".to_string(),
            0,
            Value::Object(vec![
                ("pong".to_string(), Value::Bool(true)),
                ("role".to_string(), Value::Str(role.as_str().to_string())),
                (
                    "engine".to_string(),
                    Value::Str("RustDocDB/0.1 (static-pie)".to_string()),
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
