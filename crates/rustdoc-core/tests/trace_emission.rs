//! Direction 1 Conformance (`Rust Implementation Trace -> TLA+ TLC v1.7.4 Checker`):
//! Executes real operations on `DbEngine` and `authenticate_request_state`, capturing
//! exact abstract state snapshots at every transition and writing JSON trace bundles
//! to `formal/conformance/.work/live_traces/` for `verify_traces_with_tlc.py`.

use std::fs;
use std::path::PathBuf;

use rustdoc_core::auth::{authenticate_request_state, ActionKind, AuthConfig};
use rustdoc_core::crypto::sha256_hex;
use rustdoc_core::json::{parse_json, Value};
use rustdoc_core::storage::DbEngine;

fn trace_out_dir() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let out = manifest_dir.join("../../formal/conformance/.work/live_traces");
    fs::create_dir_all(&out).unwrap();
    out
}

fn snapshot_storage_docs(engine: &DbEngine, col: &str) -> Vec<Value> {
    let (_, _, out) = engine
        .find_docs(col, &Value::Object(Vec::new()), None, None, 0, 100, false)
        .unwrap();
    let mut entries = Vec::new();
    for d in out.get("documents").unwrap().as_array().unwrap() {
        let id = d.get("_id").unwrap().as_str().unwrap().to_string();
        let ukey = d
            .get("ukey")
            .and_then(|v| v.as_str())
            .unwrap_or("null")
            .to_string();
        entries.push(Value::Object(vec![
            ("id".to_string(), Value::Str(id)),
            ("ukey".to_string(), Value::Str(ukey)),
        ]));
    }
    entries
}

#[test]
fn emit_live_implementation_traces_for_tlc() {
    let out_dir = trace_out_dir();

    // -----------------------------------------------------------------------
    // 1. Storage Engine Trace -> validated against RustDocStorage.tla
    // -----------------------------------------------------------------------
    let s_dir = std::env::temp_dir().join(format!("rustdoc_trace_storage_{}", std::process::id()));
    let _ = fs::remove_dir_all(&s_dir);
    let engine = DbEngine::open(&s_dir).unwrap();

    let mut storage_states: Vec<Value> = Vec::new();
    let push_storage = |states: &mut Vec<Value>,
                        eng: &DbEngine,
                        uniq_on: bool,
                        seq: i64,
                        acked: i64,
                        tmp_state: &str| {
        let docs = snapshot_storage_docs(eng, "users");
        states.push(Value::Object(vec![
            ("disk_committed".to_string(), Value::Array(docs)),
            ("disk_tmp".to_string(), Value::Str(tmp_state.to_string())),
            ("unique_idx_enabled".to_string(), Value::Bool(uniq_on)),
            ("disk_seq".to_string(), Value::Int(seq)),
            ("acked_ver".to_string(), Value::Int(acked)),
        ]));
    };

    push_storage(&mut storage_states, &engine, false, 0, 0, "absent");
    engine.create_index("users", "ukey", true).unwrap();
    push_storage(&mut storage_states, &engine, true, 1, 1, "absent");

    let dup_batch = parse_json(r#"[{"_id":"id1","ukey":"u1"},{"_id":"id2","ukey":"u1"}]"#).unwrap();
    assert!(engine
        .insert_docs("users", dup_batch.as_array().unwrap().to_vec())
        .is_err());
    push_storage(&mut storage_states, &engine, true, 1, 1, "absent");

    let valid_doc = parse_json(r#"{"_id":"id1","ukey":"u1"}"#).unwrap();
    engine.insert_docs("users", vec![valid_doc]).unwrap();
    push_storage(&mut storage_states, &engine, true, 2, 2, "absent");

    let storage_bundle = Value::Object(vec![
        (
            "model".to_string(),
            Value::Str("RustDocStorage".to_string()),
        ),
        ("expect_valid".to_string(), Value::Bool(true)),
        ("states".to_string(), Value::Array(storage_states)),
    ]);
    fs::write(
        out_dir.join("live_storage_trace.json"),
        storage_bundle.to_json(),
    )
    .unwrap();
    let _ = fs::remove_dir_all(&s_dir);

    // -----------------------------------------------------------------------
    // 2. Index Planner Trace -> validated against RustDocIndexEquivalence.tla
    // -----------------------------------------------------------------------
    let i_dir = std::env::temp_dir().join(format!("rustdoc_trace_index_{}", std::process::id()));
    let _ = fs::remove_dir_all(&i_dir);
    let i_eng = DbEngine::open(&i_dir).unwrap();

    let encode_doc_tag = |eng: &DbEngine, id: &str| -> (bool, Value) {
        let filter = Value::Object(vec![("_id".to_string(), Value::Str(id.to_string()))]);
        let (_, _, res) = eng
            .find_docs("items", &filter, None, None, 0, 1, true)
            .unwrap();
        let doc = res.get("document").unwrap();
        if matches!(doc, Value::Null) {
            return (
                false,
                Value::Object(vec![
                    ("kind".to_string(), Value::Str("missing".to_string())),
                    ("val".to_string(), Value::Str(String::new())),
                    ("arr".to_string(), Value::Array(vec![])),
                ]),
            );
        }
        let fv = match doc.get("tag") {
            None => Value::Object(vec![
                ("kind".to_string(), Value::Str("missing".to_string())),
                ("val".to_string(), Value::Str(String::new())),
                ("arr".to_string(), Value::Array(vec![])),
            ]),
            Some(Value::Null) => Value::Object(vec![
                ("kind".to_string(), Value::Str("null".to_string())),
                ("val".to_string(), Value::Str(String::new())),
                ("arr".to_string(), Value::Array(vec![])),
            ]),
            Some(Value::Str(s)) => Value::Object(vec![
                ("kind".to_string(), Value::Str("scalar".to_string())),
                ("val".to_string(), Value::Str(s.clone())),
                ("arr".to_string(), Value::Array(vec![])),
            ]),
            Some(Value::Array(items)) => {
                let toks: Vec<Value> = items
                    .iter()
                    .map(|it| match it {
                        Value::Null => Value::Str("NULL".to_string()),
                        Value::Str(s) => Value::Str(s.clone()),
                        _ => Value::Str("?".to_string()),
                    })
                    .collect();
                Value::Object(vec![
                    ("kind".to_string(), Value::Str("array".to_string())),
                    ("val".to_string(), Value::Str(String::new())),
                    ("arr".to_string(), Value::Array(toks)),
                ])
            }
            _ => unreachable!(),
        };
        (true, fv)
    };

    let record_index_state =
        |states: &mut Vec<Value>, eng: &DbEngine, idx_on: bool, idx_uniq: bool| {
            let (d1_act, d1_v) = encode_doc_tag(eng, "d1");
            let (d2_act, d2_v) = encode_doc_tag(eng, "d2");
            let mut active = Vec::new();
            if d1_act {
                active.push(Value::Str("d1".to_string()));
            }
            if d2_act {
                active.push(Value::Str("d2".to_string()));
            }
            for q_str in [
                r#"{"tag": null}"#,
                r#"{"tag": "a"}"#,
                r#"{"tag": {"$in": ["a", null]}}"#,
            ] {
                let q = parse_json(q_str).unwrap();
                let (_, _, ix) = eng
                    .find_docs("items", &q, None, None, 0, 10, false)
                    .unwrap();
                let coll = eng.find_docs_force_collscan("items", &q, None).unwrap();
                assert_eq!(
                    ix.get("documents").unwrap().as_array().unwrap(),
                    coll.as_slice()
                );
            }
            states.push(Value::Object(vec![
                ("active_ids".to_string(), Value::Array(active)),
                (
                    "docs".to_string(),
                    Value::Object(vec![("d1".to_string(), d1_v), ("d2".to_string(), d2_v)]),
                ),
                ("index_enabled".to_string(), Value::Bool(idx_on)),
                ("index_unique".to_string(), Value::Bool(idx_uniq)),
            ]));
        };

    let mut idx_states = Vec::new();
    record_index_state(&mut idx_states, &i_eng, false, false);
    i_eng
        .insert_docs("items", vec![parse_json(r#"{"_id":"d1"}"#).unwrap()])
        .unwrap();
    record_index_state(&mut idx_states, &i_eng, false, false);
    i_eng
        .insert_docs(
            "items",
            vec![parse_json(r#"{"_id":"d2","tag":["a","a"]}"#).unwrap()],
        )
        .unwrap();
    record_index_state(&mut idx_states, &i_eng, false, false);
    i_eng.create_index("items", "tag", true).unwrap();
    record_index_state(&mut idx_states, &i_eng, true, true);
    i_eng.drop_index("items", "tag").unwrap();
    record_index_state(&mut idx_states, &i_eng, false, false);

    let idx_bundle = Value::Object(vec![
        (
            "model".to_string(),
            Value::Str("RustDocIndexEquivalence".to_string()),
        ),
        ("expect_valid".to_string(), Value::Bool(true)),
        ("states".to_string(), Value::Array(idx_states)),
    ]);
    fs::write(out_dir.join("live_index_trace.json"), idx_bundle.to_json()).unwrap();
    let _ = fs::remove_dir_all(&i_dir);

    // -----------------------------------------------------------------------
    // 3. Pure-CGI Bootstrap, Session & RBAC Auth Trace -> RustDocAuth.tla
    // -----------------------------------------------------------------------
    let now = 1_800_000_000u64;
    let mut auth_opt: Option<AuthConfig> = None;
    let mut active_sess_raw = String::new();
    let mut revoked: Vec<String> = Vec::new();
    let mut last_key = String::new();
    let mut last_act = ActionKind::StudioStatus;

    let snapshot_auth = |auth_opt: Option<&AuthConfig>,
                         sess_raw: &str,
                         revoked: &[String],
                         key: &str,
                         act: ActionKind|
     -> Value {
        let (allowed, status, role, lock) =
            match authenticate_request_state(auth_opt, key, act, now) {
                Ok(r) => (true, 200i64, r.as_str(), act.lock_requirement().as_str()),
                Err(e) => (false, e.http_status() as i64, "none", "NONE"),
            };
        let (is_init, admin_k, ro_k, pub_r) = match auth_opt {
            Some(c) => (
                true,
                c.admin_key.as_str(),
                c.readonly_key.as_str(),
                c.allow_public_read,
            ),
            None => (false, "", "", false),
        };
        Value::Object(vec![
            ("initialized".to_string(), Value::Bool(is_init)),
            (
                "active_admin_key".to_string(),
                Value::Str(admin_k.to_string()),
            ),
            ("active_ro_key".to_string(), Value::Str(ro_k.to_string())),
            (
                "active_session".to_string(),
                Value::Str(sess_raw.to_string()),
            ),
            ("allow_public_read".to_string(), Value::Bool(pub_r)),
            (
                "revoked_creds".to_string(),
                Value::Array(revoked.iter().cloned().map(Value::Str).collect()),
            ),
            ("req_key".to_string(), Value::Str(key.to_string())),
            (
                "req_action".to_string(),
                Value::Str(act.as_str().to_string()),
            ),
            ("allowed".to_string(), Value::Bool(allowed)),
            ("status".to_string(), Value::Int(status)),
            ("role".to_string(), Value::Str(role.to_string())),
            ("lock".to_string(), Value::Str(lock.to_string())),
        ])
    };

    // State 0: Uninitialized DB, studioStatus -> 200
    let mut auth_states = vec![snapshot_auth(
        auth_opt.as_ref(),
        &active_sess_raw,
        &revoked,
        &last_key,
        last_act,
    )];

    // Step 1: Uninitialized DB rejects ping with 401
    last_act = ActionKind::Ping;
    auth_states.push(snapshot_auth(
        auth_opt.as_ref(),
        &active_sess_raw,
        &revoked,
        &last_key,
        last_act,
    ));

    // Step 2: BootstrapSetup transitions initialized=true with rk_admin_v1, rk_ro_v1, rk_sess_s1
    active_sess_raw = "rk_sess_s1".to_string();
    auth_opt = Some(AuthConfig {
        admin_key: "rk_admin_v1".to_string(),
        readonly_key: "rk_ro_v1".to_string(),
        allow_public_read: false,
        cors_origin: "*".to_string(),
        session_sha256: sha256_hex(active_sess_raw.as_bytes()),
        session_expires_at: now + 3600,
        ..AuthConfig::default()
    });
    auth_states.push(snapshot_auth(
        auth_opt.as_ref(),
        &active_sess_raw,
        &revoked,
        &last_key,
        last_act,
    ));

    // Step 3: Second studioSetup attempt is rejected with 403!
    last_act = ActionKind::StudioSetup;
    auth_states.push(snapshot_auth(
        auth_opt.as_ref(),
        &active_sess_raw,
        &revoked,
        &last_key,
        last_act,
    ));

    // Step 4: Studio session rk_sess_s1 authorizes insertOne -> 200 + LOCK_EX
    last_key = "rk_sess_s1".to_string();
    last_act = ActionKind::InsertOne;
    auth_states.push(snapshot_auth(
        auth_opt.as_ref(),
        &active_sess_raw,
        &revoked,
        &last_key,
        last_act,
    ));

    // Step 5: Logout revokes rk_sess_s1 -> last_decision immediately becomes 401!
    revoked.push(active_sess_raw.clone());
    active_sess_raw.clear();
    if let Some(c) = auth_opt.as_mut() {
        c.clear_session();
    }
    auth_states.push(snapshot_auth(
        auth_opt.as_ref(),
        &active_sess_raw,
        &revoked,
        &last_key,
        last_act,
    ));

    // Step 6: Admin key rk_admin_v1 authorizes createIndex -> 200 + LOCK_EX
    last_key = "rk_admin_v1".to_string();
    last_act = ActionKind::CreateIndex;
    auth_states.push(snapshot_auth(
        auth_opt.as_ref(),
        &active_sess_raw,
        &revoked,
        &last_key,
        last_act,
    ));

    // Step 7: Rotate admin key -> rk_admin_v1 becomes 401
    if let Some(c) = auth_opt.as_mut() {
        revoked.push(c.admin_key.clone());
        c.admin_key = "rk_admin_v2".to_string();
    }
    auth_states.push(snapshot_auth(
        auth_opt.as_ref(),
        &active_sess_raw,
        &revoked,
        &last_key,
        last_act,
    ));

    // Step 8: Toggle public read ON
    if let Some(c) = auth_opt.as_mut() {
        c.allow_public_read = true;
    }
    auth_states.push(snapshot_auth(
        auth_opt.as_ref(),
        &active_sess_raw,
        &revoked,
        &last_key,
        last_act,
    ));

    // Step 9: Anonymous ("") calls aggregate -> 200 + LOCK_SH
    last_key = String::new();
    last_act = ActionKind::Aggregate;
    auth_states.push(snapshot_auth(
        auth_opt.as_ref(),
        &active_sess_raw,
        &revoked,
        &last_key,
        last_act,
    ));

    let auth_bundle = Value::Object(vec![
        ("model".to_string(), Value::Str("RustDocAuth".to_string())),
        ("expect_valid".to_string(), Value::Bool(true)),
        ("states".to_string(), Value::Array(auth_states)),
    ]);
    fs::write(out_dir.join("live_auth_trace.json"), auth_bundle.to_json()).unwrap();
}
