use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use rustdoc_core::auth::{authenticate_action, ActionClass, ActionKind, AuthConfig, Role};
use rustdoc_core::command::{execute_authenticated_request, process_request};
use rustdoc_core::json::{parse_json, Value};
use rustdoc_core::storage::DbEngine;
use rustdoc_core::DbError;

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn temp_db_dir(label: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "rustdoc_unit_{}_{}_{}",
        label,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn json_roundtrip_unicode_surrogates_and_depth_guard() {
    let src = r#"{"crab":"\uD83E\uDD80","jp":"札幌サーバー","line":"a\nb\tc","num":-42.5,"int":9007199254740993}"#;
    let parsed = parse_json(src).expect("valid RFC 8259 JSON");
    assert_eq!(parsed.get("crab").and_then(|v| v.as_str()), Some("🦀"));
    assert_eq!(
        parsed.get("jp").and_then(|v| v.as_str()),
        Some("札幌サーバー")
    );
    assert_eq!(
        parsed.get("int").and_then(|v| v.as_i64()),
        Some(9_007_199_254_740_993)
    );

    let reserialized = parsed.to_json();
    let reparsed = parse_json(&reserialized).expect("roundtrip parse");
    assert_eq!(parsed, reparsed);

    let deep = "[".repeat(70) + &"]".repeat(70);
    assert!(parse_json(&deep).is_err());
}

#[test]
fn mql_filters_dot_notation_logical_regex_and_arrays() {
    let dir = temp_db_dir("mql");
    let engine = DbEngine::open(&dir).unwrap();

    // Verify DbEngine::open automatically placed .htaccess protection in db_data/
    assert!(dir.join(".htaccess").is_file());

    let seed_docs = parse_json(
        r#"[
            {"_id":"p1","name":"Alice","guild":"Crimson","stats":{"lv":48,"crit":0.35},"tags":["mage","fire"],"scores":[80,95]},
            {"_id":"p2","name":"Bob","guild":"Crimson","stats":{"lv":29,"crit":0.12},"tags":["warrior"],"scores":[60,72]},
            {"_id":"p3","name":"Chloe","guild":"Azure","stats":{"lv":55,"crit":0.48},"tags":["rogue","mage"],"scores":[91,99]},
            {"_id":"p4","name":"Daiki","guild":null,"stats":{"lv":35},"tags":[]}
        ]"#,
    )
    .unwrap();
    engine
        .insert_docs("players", seed_docs.as_array().unwrap().to_vec())
        .unwrap();

    let q = parse_json(
        r#"{
            "$and": [
                {"stats.lv": {"$gte": 30}},
                {"$or": [{"guild": "Azure"}, {"name": {"$regex": "(?i)^ali"}}]},
                {"scores": {"$elemMatch": {"$gte": 95}}}
            ]
        }"#,
    )
    .unwrap();
    let sort = parse_json(r#"{"stats.lv": -1}"#).unwrap();
    let (_, _, res) = engine
        .find_docs("players", &q, Some(&sort), None, 0, 10, false)
        .unwrap();
    let docs = res.get("documents").unwrap().as_array().unwrap();
    assert_eq!(docs.len(), 2);
    assert_eq!(docs[0].get("_id").unwrap().as_str(), Some("p3"));
    assert_eq!(docs[1].get("_id").unwrap().as_str(), Some("p1"));

    let q2 = parse_json(
        r#"{"tags": {"$all": ["mage", "rogue"], "$size": 2}, "stats.crit": {"$exists": true}}"#,
    )
    .unwrap();
    let (_, _, res2) = engine
        .find_docs("players", &q2, None, None, 0, 10, false)
        .unwrap();
    assert_eq!(res2.get("returned_count").unwrap().as_i64(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn update_operators_upsert_and_aggregation_pipeline() {
    let dir = temp_db_dir("upd_agg");
    let engine = DbEngine::open(&dir).unwrap();

    let filter = parse_json(r#"{"code": "HERO-1"}"#).unwrap();
    let upd = parse_json(
        r#"{
            "$set": {"guild": "Crimson", "stats.hp": 1000},
            "$inc": {"stats.lv": 10},
            "$addToSet": {"tags": {"$each": ["fire", "mage", "fire"]}}
        }"#,
    )
    .unwrap();
    let (_, _, up_res) = engine
        .update_docs("heroes", &filter, &upd, false, true)
        .unwrap();
    assert!(!matches!(up_res.get("upserted_id").unwrap(), Value::Null));

    let upd2 = parse_json(
        r#"{
            "$mul": {"stats.lv": 2},
            "$min": {"stats.hp": 850},
            "$max": {"stats.mp": 300},
            "$push": {"tags": "temp"},
            "$rename": {"guild": "faction"}
        }"#,
    )
    .unwrap();
    engine
        .update_docs("heroes", &filter, &upd2, false, false)
        .unwrap();
    let pull = parse_json(r#"{"$pull": {"tags": "temp"}}"#).unwrap();
    engine
        .update_docs("heroes", &filter, &pull, false, false)
        .unwrap();

    let (_, _, found) = engine
        .find_docs("heroes", &filter, None, None, 0, 1, true)
        .unwrap();
    let doc = found.get("document").unwrap();
    assert_eq!(doc.get_path("stats.lv").unwrap().as_i64(), Some(20));
    assert_eq!(doc.get_path("stats.hp").unwrap().as_i64(), Some(850));
    assert_eq!(doc.get_path("stats.mp").unwrap().as_i64(), Some(300));
    assert_eq!(doc.get("faction").unwrap().as_str(), Some("Crimson"));
    assert_eq!(doc.get("tags").unwrap().as_array().unwrap().len(), 2);

    let extra = parse_json(
        r#"{"code":"HERO-2","faction":"Crimson","stats":{"lv":40},"tags":["mage","ice"]}"#,
    )
    .unwrap();
    engine.insert_docs("heroes", vec![extra]).unwrap();

    let pipe = parse_json(
        r#"[
            {"$unwind": "$tags"},
            {"$group": {"_id": "$tags", "cnt": {"$count": 1}, "sum_lv": {"$sum": "$stats.lv"}}},
            {"$sort": {"cnt": -1, "_id": 1}}
        ]"#,
    )
    .unwrap();
    let (_, _, agg_res) = engine
        .aggregate_docs("heroes", pipe.as_array().unwrap())
        .unwrap();
    let agg_docs = agg_res.get("documents").unwrap().as_array().unwrap();
    assert_eq!(agg_docs[0].get("_id").unwrap().as_str(), Some("mage"));
    assert_eq!(agg_docs[0].get("cnt").unwrap().as_i64(), Some(2));
    assert_eq!(agg_docs[0].get("sum_lv").unwrap().as_i64(), Some(60));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pure_cgi_bootstrap_session_lifecycle_and_takeover_rejection() {
    let dir = temp_db_dir("pure_cgi_auth");
    let engine = DbEngine::open(&dir).unwrap();

    // 1. Before setup: studioStatus reports initialized=false; ping is 401
    let st = process_request(
        &engine,
        "",
        &parse_json(r#"{"action":"studioStatus"}"#).unwrap(),
    )
    .unwrap();
    assert_eq!(
        st.result.get("initialized").and_then(|v| v.as_bool()),
        Some(false)
    );
    assert!(matches!(
        process_request(&engine, "", &parse_json(r#"{"action":"ping"}"#).unwrap()),
        Err(DbError::Unauthorized(_))
    ));

    // 2. First-touch studioSetup succeeds and issues session_token + admin_key + readonly_key
    let setup_out = process_request(
        &engine,
        "",
        &parse_json(r#"{"action":"studioSetup","password":"StrongPassword!2026"}"#).unwrap(),
    )
    .unwrap();
    let sess1 = setup_out
        .result
        .get("session_token")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let admin_k = setup_out
        .result
        .get("admin_key")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();

    // 3. Second studioSetup MUST fail with AlreadyInitialized (403)
    assert!(matches!(
        process_request(
            &engine,
            "",
            &parse_json(r#"{"action":"studioSetup","password":"AttackerTakeoverPassword"}"#)
                .unwrap()
        ),
        Err(DbError::AlreadyInitialized(_))
    ));

    // 4. Session token authorizes Admin operations; logout immediately revokes it
    assert!(process_request(
        &engine,
        &sess1,
        &parse_json(r#"{"action":"insertOne","collection":"c","document":{"x":1}}"#).unwrap()
    )
    .is_ok());

    process_request(
        &engine,
        &sess1,
        &parse_json(r#"{"action":"studioLogout"}"#).unwrap(),
    )
    .unwrap();

    assert!(matches!(
        process_request(
            &engine,
            &sess1,
            &parse_json(r#"{"action":"ping"}"#).unwrap()
        ),
        Err(DbError::Unauthorized(_))
    ));

    // 5. Admin API key still works independently, and studioLogin mints a new valid session
    assert!(process_request(
        &engine,
        &admin_k,
        &parse_json(r#"{"action":"ping"}"#).unwrap()
    )
    .is_ok());
    assert!(matches!(
        process_request(
            &engine,
            "",
            &parse_json(r#"{"action":"studioLogin","password":"WrongPassword"}"#).unwrap()
        ),
        Err(DbError::Unauthorized(_))
    ));
    let login_out = process_request(
        &engine,
        "",
        &parse_json(r#"{"action":"studioLogin","password":"StrongPassword!2026"}"#).unwrap(),
    )
    .unwrap();
    let sess2 = login_out
        .result
        .get("session_token")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(process_request(
        &engine,
        sess2,
        &parse_json(r#"{"action":"listCollections"}"#).unwrap()
    )
    .is_ok());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rbac_exhaustiveness_and_parallel_flock_integrity() {
    let auth = AuthConfig {
        admin_key: "rk_admin_secret_key_123456".to_string(),
        readonly_key: "rk_ro_secret_key_123456".to_string(),
        allow_public_read: false,
        cors_origin: "*".to_string(),
        ..AuthConfig::default()
    };

    for act in ActionKind::ALL {
        match act.action_class() {
            ActionClass::PublicMeta | ActionClass::StudioAuth => {
                assert_eq!(authenticate_action(&auth, "", act), Ok(Role::PublicMeta));
            }
            ActionClass::Bootstrap => {
                assert!(matches!(
                    authenticate_action(&auth, &auth.admin_key, act),
                    Err(DbError::AlreadyInitialized(_))
                ));
            }
            _ => {
                assert_eq!(
                    authenticate_action(&auth, &auth.admin_key, act),
                    Ok(Role::Admin)
                );
                assert!(matches!(
                    authenticate_action(&auth, "invalid_key", act),
                    Err(DbError::Unauthorized(_))
                ));
            }
        }
    }

    let dir = Arc::new(temp_db_dir("flock_parallel"));
    let mut handles = Vec::new();
    for t in 0..12 {
        let d = Arc::clone(&dir);
        let a = auth.clone();
        handles.push(thread::spawn(move || {
            let eng = DbEngine::open(&*d).unwrap();
            for i in 0..5 {
                let req = parse_json(&format!(
                    r#"{{"action":"insertOne","collection":"events","document":{{"t":{},"i":{}}}}}"#,
                    t, i
                ))
                .unwrap();
                execute_authenticated_request(&eng, &a, &a.admin_key, &req).unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let eng = DbEngine::open(&*dir).unwrap();
    let (_, _, cnt) = eng
        .count_docs("events", &Value::Object(Vec::new()))
        .unwrap();
    assert_eq!(cnt.get("count").unwrap().as_i64(), Some(60));

    let _ = fs::remove_dir_all(&*dir);
}
