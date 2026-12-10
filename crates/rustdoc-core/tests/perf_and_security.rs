use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use rustdoc_core::command::process_request;
use rustdoc_core::index::DiskIndexReader;
use rustdoc_core::json::{parse_json, Value, MAX_JSON_DEPTH};
use rustdoc_core::query::run_aggregation;
use rustdoc_core::storage::DbEngine;
use rustdoc_core::DbError;

static TMP_SEQ: AtomicUsize = AtomicUsize::new(1);

fn temp_db_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "rustdoc_perf_sec_{}_{}_{}",
        label,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn ndjson_path(dir: &Path, col: &str) -> PathBuf {
    dir.join("collections").join(format!("{}.ndjson", col))
}

fn idx_json_path(dir: &Path, col: &str) -> PathBuf {
    dir.join("collections").join(format!("{}.idx.json", col))
}

fn idx_dat_path(dir: &Path, col: &str) -> PathBuf {
    dir.join("collections").join(format!("{}.idx.dat", col))
}

fn make_nested_object(levels: usize, leaf: Value) -> Value {
    let mut v = leaf;
    for _ in 0..levels {
        v = Value::Object(vec![("a".to_string(), v)]);
    }
    v
}

fn make_nested_array(levels: usize, leaf: Value) -> Value {
    let mut v = leaf;
    for _ in 0..levels {
        v = Value::Array(vec![v]);
    }
    v
}

fn init_auth_admin(engine: &DbEngine) -> (String, String) {
    let setup = process_request(
        engine,
        "",
        &parse_json(r#"{"action":"studioSetup","password":"StrongPassword!2026"}"#).unwrap(),
    )
    .unwrap();
    let admin = setup
        .result
        .get("admin_key")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let ro = setup
        .result
        .get("readonly_key")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    (admin, ro)
}

#[test]
fn mql_depth_64_roundtrip_depth_65_rejection_and_empty_path_segments() {
    // 1. Depth-64 JSON succeeds and round-trips (parse_json -> to_json -> parse_json)
    let depth64_obj_str = format!("{}1{}", "{\"a\":".repeat(64), "}".repeat(64));
    let parsed_obj = parse_json(&depth64_obj_str).expect("depth-64 object must parse");
    assert_eq!(parsed_obj.nesting_depth(), MAX_JSON_DEPTH);
    assert!(parsed_obj.validate_depth(MAX_JSON_DEPTH).is_ok());
    let rt_obj = parse_json(&parsed_obj.to_json()).expect("depth-64 object round-trip");
    assert_eq!(parsed_obj, rt_obj);

    let depth64_arr_str = format!("{}true{}", "[".repeat(64), "]".repeat(64));
    let parsed_arr = parse_json(&depth64_arr_str).expect("depth-64 array must parse");
    assert_eq!(parsed_arr.nesting_depth(), MAX_JSON_DEPTH);
    let rt_arr = parse_json(&parsed_arr.to_json()).expect("depth-64 array round-trip");
    assert_eq!(parsed_arr, rt_arr);

    // Depth-65 JSON string is rejected by parser
    let depth65_obj_str = format!("{}1{}", "{\"a\":".repeat(65), "}".repeat(65));
    assert!(parse_json(&depth65_obj_str).is_err());

    // 2. Live DbEngine checks
    let dir = temp_db_dir("mql_depth");
    let engine = DbEngine::open(&dir).unwrap();
    let (admin_key, _) = init_auth_admin(&engine);

    engine
        .insert_docs(
            "guarded",
            vec![
                parse_json(r#"{"_id":"d1","tag":"keep","v":1}"#).unwrap(),
                parse_json(r#"{"_id":"d2","tag":"keep","v":2}"#).unwrap(),
            ],
        )
        .unwrap();
    engine.create_index("guarded", "tag", false).unwrap();

    // Depth-64 doc succeeds via insert_docs and reads back identically
    let mut doc64 = parsed_obj.clone();
    doc64.insert_front("_id".to_string(), Value::Str("d64".to_string()));
    engine.insert_docs("guarded", vec![doc64.clone()]).unwrap();
    let (_, _, found64) = engine
        .find_docs(
            "guarded",
            &parse_json(r#"{"_id":"d64"}"#).unwrap(),
            None,
            None,
            0,
            1,
            true,
        )
        .unwrap();
    assert_eq!(found64.get("document"), Some(&doc64));

    let cols_snapshot = engine.list_collections().unwrap();
    let docs_snapshot = engine
        .find_docs_force_collscan("guarded", &Value::Object(vec![]), None)
        .unwrap();

    // Depth-65 via insertOne
    let doc65 = make_nested_object(65, Value::Int(1));
    assert!(matches!(
        engine.insert_docs("guarded", vec![doc65.clone()]),
        Err(DbError::BadRequest(_))
    ));
    let insert_req = Value::Object(vec![
        ("action".to_string(), Value::Str("insertOne".to_string())),
        ("collection".to_string(), Value::Str("guarded".to_string())),
        ("document".to_string(), doc65.clone()),
    ]);
    assert!(matches!(
        process_request(&engine, &admin_key, &insert_req),
        Err(DbError::BadRequest(_))
    ));

    // Depth-65 via updateOne ($set):
    // a) field "k" (1 level) + depth-64 Value = 65
    let set_val_64 = Value::Object(vec![(
        "$set".to_string(),
        Value::Object(vec![("k".to_string(), parsed_obj.clone())]),
    )]);
    assert!(matches!(
        engine.update_docs(
            "guarded",
            &parse_json(r#"{"_id":"d1"}"#).unwrap(),
            &set_val_64,
            false,
            false,
        ),
        Err(DbError::BadRequest(_))
    ));
    // b) 65-segment dotted path
    let path65 = (0..65).map(|_| "k").collect::<Vec<_>>().join(".");
    let set_path_65 = Value::Object(vec![(
        "$set".to_string(),
        Value::Object(vec![(path65.clone(), Value::Int(1))]),
    )]);
    assert!(matches!(
        engine.update_docs(
            "guarded",
            &parse_json(r#"{"_id":"d1"}"#).unwrap(),
            &set_path_65,
            false,
            false,
        ),
        Err(DbError::BadRequest(_))
    ));
    // c) Depth-65 array via $set on process_request updateOne
    let arr64 = make_nested_array(64, Value::Int(9));
    let set_arr_65 = Value::Object(vec![
        ("action".to_string(), Value::Str("updateOne".to_string())),
        ("collection".to_string(), Value::Str("guarded".to_string())),
        ("filter".to_string(), parse_json(r#"{"_id":"d2"}"#).unwrap()),
        (
            "update".to_string(),
            Value::Object(vec![(
                "$set".to_string(),
                Value::Object(vec![("arr".to_string(), arr64)]),
            )]),
        ),
    ]);
    assert!(matches!(
        process_request(&engine, &admin_key, &set_arr_65),
        Err(DbError::BadRequest(_))
    ));

    // Depth-65 via upsert (non-matching filter on populated and empty collection)
    assert!(matches!(
        engine.update_docs(
            "guarded",
            &parse_json(r#"{"_id":"no_such_doc"}"#).unwrap(),
            &set_val_64,
            false,
            true,
        ),
        Err(DbError::BadRequest(_))
    ));
    assert!(matches!(
        engine.update_docs(
            "empty_upsert",
            &parse_json(r#"{"_id":"u1"}"#).unwrap(),
            &set_path_65,
            false,
            true,
        ),
        Err(DbError::BadRequest(_))
    ));
    let deep_filter = Value::Object(vec![("deep".to_string(), parsed_obj.clone())]);
    assert!(matches!(
        engine.update_docs(
            "guarded",
            &deep_filter,
            &parse_json(r#"{"$set":{"x":1}}"#).unwrap(),
            false,
            true,
        ),
        Err(DbError::BadRequest(_))
    ));

    // Depth-65 via replacement document (both existing match and upsert)
    assert!(matches!(
        engine.update_docs(
            "guarded",
            &parse_json(r#"{"_id":"d1"}"#).unwrap(),
            &doc65,
            false,
            false,
        ),
        Err(DbError::BadRequest(_))
    ));
    assert!(matches!(
        engine.update_docs(
            "guarded",
            &parse_json(r#"{"_id":"missing_rep"}"#).unwrap(),
            &doc65,
            false,
            true,
        ),
        Err(DbError::BadRequest(_))
    ));

    // Empty path segments ("a..b", ".a", "a.", "") fail cleanly with BadRequest
    for bad_path in ["a..b", ".a", "a.", ""] {
        let upd_set = Value::Object(vec![(
            "$set".to_string(),
            Value::Object(vec![(bad_path.to_string(), Value::Int(42))]),
        )]);
        assert!(
            matches!(
                engine.update_docs(
                    "guarded",
                    &parse_json(r#"{"_id":"d1"}"#).unwrap(),
                    &upd_set,
                    false,
                    false,
                ),
                Err(DbError::BadRequest(_))
            ),
            "$set should reject empty path segment {:?}",
            bad_path
        );

        let upd_unset = Value::Object(vec![(
            "$unset".to_string(),
            Value::Object(vec![(bad_path.to_string(), Value::Int(1))]),
        )]);
        assert!(
            matches!(
                engine.update_docs(
                    "guarded",
                    &parse_json(r#"{"_id":"d1"}"#).unwrap(),
                    &upd_unset,
                    false,
                    false,
                ),
                Err(DbError::BadRequest(_))
            ),
            "$unset should reject empty path segment {:?}",
            bad_path
        );

        let upd_inc = Value::Object(vec![(
            "$inc".to_string(),
            Value::Object(vec![(bad_path.to_string(), Value::Int(1))]),
        )]);
        assert!(
            matches!(
                engine.update_docs(
                    "guarded",
                    &parse_json(r#"{"_id":"d1"}"#).unwrap(),
                    &upd_inc,
                    false,
                    false,
                ),
                Err(DbError::BadRequest(_))
            ),
            "$inc should reject empty path segment {:?}",
            bad_path
        );

        let upd_rename = Value::Object(vec![(
            "$rename".to_string(),
            Value::Object(vec![("v".to_string(), Value::Str(bad_path.to_string()))]),
        )]);
        assert!(
            matches!(
                engine.update_docs(
                    "guarded",
                    &parse_json(r#"{"_id":"d1"}"#).unwrap(),
                    &upd_rename,
                    false,
                    false,
                ),
                Err(DbError::BadRequest(_))
            ),
            "$rename should reject empty path segment {:?}",
            bad_path
        );

        let bad_upsert_filter = Value::Object(vec![(bad_path.to_string(), Value::Int(1))]);
        assert!(
            matches!(
                engine.update_docs(
                    "guarded",
                    &bad_upsert_filter,
                    &parse_json(r#"{"$set":{"x":1}}"#).unwrap(),
                    false,
                    true,
                ),
                Err(DbError::BadRequest(_))
            ),
            "upsert filter should reject empty path segment {:?}",
            bad_path
        );
    }

    // Collection and list_collections() remain completely intact
    assert_eq!(engine.list_collections().unwrap(), cols_snapshot);
    let docs_after = engine
        .find_docs_force_collscan("guarded", &Value::Object(vec![]), None)
        .unwrap();
    assert_eq!(docs_after, docs_snapshot);
    assert!(!ndjson_path(&dir, "empty_upsert").exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn create_index_field_validation() {
    let dir = temp_db_dir("idx_validation");
    let engine = DbEngine::open(&dir).unwrap();
    let (admin_key, _) = init_auth_admin(&engine);

    engine
        .insert_docs("c", vec![parse_json(r#"{"_id":"1","a":1}"#).unwrap()])
        .unwrap();
    let cols_before = engine.list_collections().unwrap();

    let over_256 = "a".repeat(257);
    let over_256_nested = format!("{}.{}", "a".repeat(128), "b".repeat(128)); // 257 bytes
    let over_64_segs = (0..65).map(|_| "k").collect::<Vec<_>>().join(".");
    let invalid_fields = [
        "",
        "a\nb",
        "a\rb",
        "a\0b",
        "\n",
        "\r",
        "\0",
        "a\tb",
        "a\x07b",
        "a..b",
        ".a",
        "a.",
        "$x",
        "a.$b",
        "a.b.$c",
        over_256.as_str(),
        over_256_nested.as_str(),
        over_64_segs.as_str(),
    ];

    for bad in invalid_fields {
        assert!(
            matches!(
                engine.create_index("c", bad, false),
                Err(DbError::BadRequest(_))
            ),
            "create_index(unique=false) must reject {:?}",
            bad
        );
        assert!(
            matches!(
                engine.create_index("c", bad, true),
                Err(DbError::BadRequest(_))
            ),
            "create_index(unique=true) must reject {:?}",
            bad
        );
        let req = Value::Object(vec![
            ("action".to_string(), Value::Str("createIndex".to_string())),
            ("collection".to_string(), Value::Str("c".to_string())),
            ("field".to_string(), Value::Str(bad.to_string())),
            ("unique".to_string(), Value::Bool(false)),
        ]);
        assert!(
            matches!(
                process_request(&engine, &admin_key, &req),
                Err(DbError::BadRequest(_))
            ),
            "process_request createIndex must reject {:?}",
            bad
        );
    }

    assert_eq!(engine.list_collections().unwrap(), cols_before);

    // Valid paths at boundary (256 bytes, nested valid path) succeed
    let exact_256 = "x".repeat(256);
    assert!(engine.create_index("c", &exact_256, false).is_ok());
    assert!(engine.create_index("c", "stats.level", false).is_ok());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn perf_01_live_migration_self_healing_non_rewrite_ddl_and_incremental_writes() {
    // 1. Live DB non-destructive migration from legacy <col>.ndjson + <col>.idx.json (NO .idx.dat)
    let dir = temp_db_dir("perf01");
    let engine = DbEngine::open(&dir).unwrap();

    let dpath = ndjson_path(&dir, "legacy");
    let mpath = idx_json_path(&dir, "legacy");
    let xpath = idx_dat_path(&dir, "legacy");

    let legacy_ndjson = concat!(
        "  {\"_id\":\"L1\",\"dept\":\"eng\",\"score\":50,\"code\":\"C1\",\"tags\":[\"a\",\"b\"]}  \n",
        "\n",
        "{\"_id\":\"L2\",\"dept\":\"sales\",\"score\":80,\"code\":\"C2\",\"tags\":[\"b\"]}\n",
        "{\"_id\":\"L3\",\"dept\":\"eng\",\"score\":90,\"code\":\"C3\",\"tags\":[\"a\",\"c\"]}\n",
        "{\"_id\":\"L4\",\"dept\":\"hr\",\"score\":50,\"code\":\"C4\",\"tags\":[]}"
    );
    let legacy_meta = r#"{"indexes":[{"name":"_id_","field":"_id","unique":true},{"name":"dept_1","field":"dept","unique":false},{"name":"score_1","field":"score","unique":false},{"name":"code_1","field":"code","unique":true}]}"#;
    fs::write(&dpath, legacy_ndjson).unwrap();
    fs::write(&mpath, legacy_meta).unwrap();
    assert!(!xpath.exists());

    let raw_ndjson_before = fs::read(&dpath).unwrap();
    let raw_meta_before = fs::read(&mpath).unwrap();

    let list_before = engine.list_collections().unwrap();
    let col_entry = &list_before.get("collections").unwrap().as_array().unwrap()[0];
    assert_eq!(col_entry.get("name").unwrap().as_str(), Some("legacy"));
    assert_eq!(col_entry.get("count").unwrap().as_i64(), Some(4));
    assert_eq!(
        col_entry.get("size_bytes").unwrap().as_i64(),
        Some(raw_ndjson_before.len() as i64)
    );

    let (p_find, _, r_find) = engine
        .find_docs(
            "legacy",
            &parse_json(r#"{"dept":"eng"}"#).unwrap(),
            None,
            None,
            0,
            10,
            false,
        )
        .unwrap();
    assert_eq!(p_find, "IXSCAN(dept)");
    assert_eq!(r_find.get("total_matched").unwrap().as_i64(), Some(2));

    let (p_one, _, r_one) = engine
        .find_docs(
            "legacy",
            &parse_json(r#"{"code":"C2"}"#).unwrap(),
            None,
            None,
            0,
            1,
            true,
        )
        .unwrap();
    assert_eq!(p_one, "IXSCAN(code)");
    assert_eq!(
        r_one.get("document").unwrap().get("_id").unwrap().as_str(),
        Some("L2")
    );

    let (p_cnt, _, r_cnt) = engine
        .count_docs("legacy", &parse_json(r#"{"score":50}"#).unwrap())
        .unwrap();
    assert_eq!(p_cnt, "IXSCAN(score)");
    assert_eq!(r_cnt.get("count").unwrap().as_i64(), Some(2));

    assert_eq!(engine.list_collections().unwrap(), list_before);
    assert!(xpath.is_file(), ".idx.dat must be auto-created on query");
    assert!(DiskIndexReader::open_verified(&dpath, &mpath, &xpath).is_ok());
    assert_eq!(
        fs::read(&dpath).unwrap(),
        raw_ndjson_before,
        "Legacy .ndjson bytes must remain 100% identical after migration"
    );
    assert_eq!(fs::read(&mpath).unwrap(), raw_meta_before);

    // 2. Self-healing: garbage bytes, truncated file, single-byte flip, external .ndjson edits
    let verify_legacy_matches_collscan = || {
        for q_str in [
            r#"{}"#,
            r#"{"dept":"eng"}"#,
            r#"{"score":{"$gte":50}}"#,
            r#"{"code":"C3"}"#,
        ] {
            let q = parse_json(q_str).unwrap();
            let (_, _, ix) = engine
                .find_docs("legacy", &q, None, None, 0, 100, false)
                .unwrap();
            let coll = engine.find_docs_force_collscan("legacy", &q, None).unwrap();
            assert_eq!(
                ix.get("documents").unwrap().as_array().unwrap(),
                coll.as_slice(),
                "Mismatch for {}",
                q_str
            );
        }
        assert!(DiskIndexReader::open_verified(&dpath, &mpath, &xpath).is_ok());
    };

    // a) Garbage bytes
    fs::write(&xpath, b"COMPLETELY_CORRUPT_GARBAGE_INDEX_DATA").unwrap();
    assert!(DiskIndexReader::open_verified(&dpath, &mpath, &xpath).is_err());
    verify_legacy_matches_collscan();

    // b) Truncated file (0 bytes and 40 bytes)
    fs::write(&xpath, b"").unwrap();
    verify_legacy_matches_collscan();
    let valid_dat = fs::read(&xpath).unwrap();
    fs::write(&xpath, &valid_dat[..40]).unwrap();
    assert!(DiskIndexReader::open_verified(&dpath, &mpath, &xpath).is_err());
    verify_legacy_matches_collscan();

    // c) Single-byte flip in body & footer
    let mut flipped = fs::read(&xpath).unwrap();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    fs::write(&xpath, &flipped).unwrap();
    assert!(DiskIndexReader::open_verified(&dpath, &mpath, &xpath).is_err());
    verify_legacy_matches_collscan();

    let mut flipped_footer = fs::read(&xpath).unwrap();
    let last_idx = flipped_footer.len() - 1;
    flipped_footer[last_idx] ^= 0x80;
    fs::write(&xpath, &flipped_footer).unwrap();
    assert!(DiskIndexReader::open_verified(&dpath, &mpath, &xpath).is_err());
    verify_legacy_matches_collscan();

    // d) Externally append to .ndjson
    let mut appended = fs::read_to_string(&dpath).unwrap();
    appended.push_str(
        "\n{\"_id\":\"L5\",\"dept\":\"eng\",\"score\":95,\"code\":\"C5\",\"tags\":[\"x\"]}\n",
    );
    fs::write(&dpath, &appended).unwrap();
    assert!(DiskIndexReader::open_verified(&dpath, &mpath, &xpath).is_err());
    verify_legacy_matches_collscan();
    assert_eq!(
        engine
            .count_docs("legacy", &Value::Object(vec![]))
            .unwrap()
            .2
            .get("count")
            .unwrap()
            .as_i64(),
        Some(5)
    );

    // e) Externally modify existing line in .ndjson (same byte length, replacing "sales" -> "ops__")
    let modified = appended.replace("\"sales\"", "\"ops__\"");
    assert_eq!(modified.len(), appended.len());
    fs::write(&dpath, &modified).unwrap();
    verify_legacy_matches_collscan();

    // 3. create_index / drop_index non-rewrite (inode, mtime, exact bytes preserved)
    let bytes_before_ddl = fs::read(&dpath).unwrap();
    let meta_before_ddl = fs::metadata(&dpath).unwrap();
    #[cfg(unix)]
    let (ino_before, mtime_s_before, mtime_ns_before) = (
        meta_before_ddl.ino(),
        meta_before_ddl.mtime(),
        meta_before_ddl.mtime_nsec(),
    );
    let mod_before = meta_before_ddl.modified().ok();

    engine.create_index("legacy", "tags", false).unwrap();
    assert!(matches!(
        engine.create_index("legacy", "score", true),
        Err(DbError::DuplicateKey(_))
    ));
    engine.create_index("legacy", "alt", true).unwrap();

    let meta_after_create = fs::metadata(&dpath).unwrap();
    assert_eq!(fs::read(&dpath).unwrap(), bytes_before_ddl);
    #[cfg(unix)]
    {
        assert_eq!(meta_after_create.ino(), ino_before);
        assert_eq!(meta_after_create.mtime(), mtime_s_before);
        assert_eq!(meta_after_create.mtime_nsec(), mtime_ns_before);
    }
    assert_eq!(meta_after_create.modified().ok(), mod_before);

    engine.drop_index("legacy", "tags").unwrap();
    engine.drop_index("legacy", "alt_1").unwrap();

    let meta_after_drop = fs::metadata(&dpath).unwrap();
    assert_eq!(fs::read(&dpath).unwrap(), bytes_before_ddl);
    #[cfg(unix)]
    {
        assert_eq!(meta_after_drop.ino(), ino_before);
        assert_eq!(meta_after_drop.mtime(), mtime_s_before);
        assert_eq!(meta_after_drop.mtime_nsec(), mtime_ns_before);
    }
    assert_eq!(meta_after_drop.modified().ok(), mod_before);

    // 4. Incremental writes: insertOne, insertMany, updateOne (grow/shrink/E11000), updateMany, deleteOne, deleteMany
    let inc_dpath = ndjson_path(&dir, "inc");
    let inc_mpath = idx_json_path(&dir, "inc");
    let inc_xpath = idx_dat_path(&dir, "inc");

    engine.create_index("inc", "code", true).unwrap();
    engine.create_index("inc", "dept", false).unwrap();
    engine.create_index("inc", "score", false).unwrap();
    engine.create_index("inc", "tags", false).unwrap();

    let initial_docs: Vec<Value> = (0..10)
        .map(|i| {
            parse_json(&format!(
                r#"{{"_id":"id_{}","code":"K{}","dept":"{}","score":{},"tags":["t{}","common"]}}"#,
                i,
                i,
                if i % 2 == 0 { "eng" } else { "sales" },
                i * 10,
                i % 3
            ))
            .unwrap()
        })
        .collect();
    engine.insert_docs("inc", initial_docs).unwrap();

    let assert_inc_equiv = |step_label: &str| {
        assert!(
            DiskIndexReader::open_verified(&inc_dpath, &inc_mpath, &inc_xpath).is_ok(),
            "{}: .idx.dat must stay verified",
            step_label
        );
        let probes = [
            r#"{}"#,
            r#"{"dept":"eng"}"#,
            r#"{"dept":"sales"}"#,
            r#"{"code":"K2"}"#,
            r#"{"score":{"$gte":30,"$lt":80}}"#,
            r#"{"tags":"t1"}"#,
            r#"{"tags":"common"}"#,
        ];
        for p in probes {
            let q = parse_json(p).unwrap();
            let (_, _, ix) = engine
                .find_docs("inc", &q, None, None, 0, 1000, false)
                .unwrap();
            let coll = engine.find_docs_force_collscan("inc", &q, None).unwrap();
            assert_eq!(
                ix.get("documents").unwrap().as_array().unwrap(),
                coll.as_slice(),
                "{}: find mismatch for {}",
                step_label,
                p
            );
            let (_, _, cnt_res) = engine.count_docs("inc", &q).unwrap();
            assert_eq!(
                cnt_res.get("count").unwrap().as_i64(),
                Some(coll.len() as i64),
                "{}: count mismatch for {}",
                step_label,
                p
            );
        }
    };
    assert_inc_equiv("initial_seed");

    // insertOne
    engine
        .insert_docs(
            "inc",
            vec![parse_json(
                r#"{"_id":"id_10","code":"K10","dept":"eng","score":105,"tags":["t1"]}"#,
            )
            .unwrap()],
        )
        .unwrap();
    assert_inc_equiv("after_insertOne");

    // insertMany
    engine
        .insert_docs(
            "inc",
            vec![
                parse_json(r#"{"_id":"id_11","code":"K11","dept":"ops","score":110,"tags":["t2"]}"#).unwrap(),
                parse_json(r#"{"_id":"id_12","code":"K12","dept":"eng","score":120,"tags":["t0","extra"]}"#).unwrap(),
            ],
        )
        .unwrap();
    assert_inc_equiv("after_insertMany");

    // updateOne growing doc (shifts downstream spans)
    let big_pad = "Z".repeat(500);
    engine
        .update_docs(
            "inc",
            &parse_json(r#"{"_id":"id_2"}"#).unwrap(),
            &parse_json(&format!(
                r#"{{"$set":{{"bio":"{}","score":55,"dept":"ops"}}}}"#,
                big_pad
            ))
            .unwrap(),
            false,
            false,
        )
        .unwrap();
    assert_inc_equiv("after_updateOne_grow");

    // updateOne shrinking doc
    engine
        .update_docs(
            "inc",
            &parse_json(r#"{"_id":"id_2"}"#).unwrap(),
            &parse_json(r#"{"$set":{"bio":"s","score":25},"$pull":{"tags":"common"}}"#).unwrap(),
            false,
            false,
        )
        .unwrap();
    assert_inc_equiv("after_updateOne_shrink");

    // updateOne E11000 unique rollback leaves .ndjson and .idx.dat completely untouched
    let nd_before_err = fs::read(&inc_dpath).unwrap();
    let idx_before_err = fs::read(&inc_xpath).unwrap();
    assert!(matches!(
        engine.update_docs(
            "inc",
            &parse_json(r#"{"_id":"id_3"}"#).unwrap(),
            &parse_json(r#"{"$set":{"code":"K0","score":999}}"#).unwrap(),
            false,
            false,
        ),
        Err(DbError::DuplicateKey(_))
    ));
    assert_eq!(fs::read(&inc_dpath).unwrap(), nd_before_err);
    assert_eq!(fs::read(&inc_xpath).unwrap(), idx_before_err);
    assert_inc_equiv("after_updateOne_E11000_rollback");

    // updateMany (non-unique updates across multiple matching docs)
    let (_, _, um_res) = engine
        .update_docs(
            "inc",
            &parse_json(r#"{"dept":"eng"}"#).unwrap(),
            &parse_json(r#"{"$inc":{"score":5},"$addToSet":{"tags":"updated"}}"#).unwrap(),
            true,
            false,
        )
        .unwrap();
    assert!(um_res.get("modified_count").unwrap().as_i64().unwrap() > 1);
    assert_inc_equiv("after_updateMany");

    // deleteOne (middle doc)
    let (_, _, do_res) = engine
        .delete_docs("inc", &parse_json(r#"{"_id":"id_4"}"#).unwrap(), false)
        .unwrap();
    assert_eq!(do_res.get("deleted_count").unwrap().as_i64(), Some(1));
    assert_inc_equiv("after_deleteOne");

    // deleteMany (multiple docs across range)
    let (_, _, dm_res) = engine
        .delete_docs(
            "inc",
            &parse_json(r#"{"score":{"$gte":60,"$lte":100}}"#).unwrap(),
            true,
        )
        .unwrap();
    assert!(dm_res.get("deleted_count").unwrap().as_i64().unwrap() >= 2);
    assert_inc_equiv("after_deleteMany");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn perf_02_expanded_planner_and_exact_numeric_comparisons() {
    let dir = temp_db_dir("perf02");
    let engine = DbEngine::open(&dir).unwrap();

    for (field, uniq) in [
        ("email", true),
        ("num", false),
        ("s", false),
        ("b", false),
        ("scores", false),
        ("name", false),
        ("dept", false),
        ("obj", false),
    ] {
        engine.create_index("col", field, uniq).unwrap();
    }

    let docs = vec![
        parse_json(r#"{"_id":"n0","email":"n0@ex.com","num":-9223372036854775808,"s":"","b":false,"scores":[10,20],"name":"pre_alpha","dept":"eng","obj":{"k":1}}"#).unwrap(),
        parse_json(r#"{"_id":"n1","email":"n1@ex.com","num":-9007199254740993,"s":"a","b":false,"scores":[60,95],"name":"pre_beta","dept":"eng","obj":{"k":2}}"#).unwrap(),
        parse_json(r#"{"_id":"n2","email":"n2@ex.com","num":-1.5,"s":"b","b":true,"scores":[75],"name":"exact","dept":"sales","obj":{"k":1}}"#).unwrap(),
        Value::Object(vec![
            ("_id".to_string(), Value::Str("n3".to_string())),
            ("email".to_string(), Value::Str("n3@ex.com".to_string())),
            ("num".to_string(), Value::Float(-0.0)),
            ("s".to_string(), Value::Str("c".to_string())),
            ("b".to_string(), Value::Bool(true)),
            ("scores".to_string(), Value::Array(vec![Value::Int(70), Value::Int(80)])),
            ("name".to_string(), Value::Str("exact_two".to_string())),
            ("dept".to_string(), Value::Str("eng".to_string())),
        ]),
        parse_json(r#"{"_id":"n4","email":"n4@ex.com","num":0,"s":"d","b":null,"scores":[50,60],"name":"Pre_Upper","dept":"eng"}"#).unwrap(),
        parse_json(r#"{"_id":"n5","email":"n5@ex.com","num":0.5,"s":"e","scores":[85,90],"name":"other","dept":"hr"}"#).unwrap(),
        parse_json(r#"{"_id":"n6","email":"n6@ex.com","num":42,"s":"pre_z","b":false,"scores":[],"name":"prefix","dept":"eng"}"#).unwrap(),
        parse_json(r#"{"_id":"n7","email":"n7@ex.com","num":42.0,"s":"zebra","b":true,"scores":75,"name":"zeta","dept":"sales"}"#).unwrap(),
        parse_json(r#"{"_id":"n8","email":"n8@ex.com","num":9007199254740992.0,"s":"m","b":false,"scores":[65,75],"name":"mid","dept":"eng"}"#).unwrap(),
        parse_json(r#"{"_id":"n9","email":"n9@ex.com","num":9007199254740993,"s":"n","b":true,"scores":[90,99],"name":"pre_gamma","dept":"sales"}"#).unwrap(),
        parse_json(r#"{"_id":"n10","email":"n10@ex.com","num":9223372036854775807,"s":null,"b":1,"scores":null,"name":"omega","dept":"eng"}"#).unwrap(),
        parse_json(r#"{"_id":"n11","email":"n11@ex.com","num":"not_a_number","s":123,"b":"true","name":null,"dept":"ops"}"#).unwrap(),
    ];
    engine.insert_docs("col", docs).unwrap();

    let check_find = |q: &Value,
                      sort: Option<&Value>,
                      skip: usize,
                      limit: usize,
                      single: bool,
                      expected_plan_prefix: &str| {
        let (plan, _, res) = engine
            .find_docs("col", q, sort, None, skip, limit, single)
            .unwrap();
        assert!(
            plan.starts_with(expected_plan_prefix),
            "query {} sort {:?}: expected plan prefix '{}', got '{}'",
            q.to_json(),
            sort.map(|s| s.to_json()),
            expected_plan_prefix,
            plan
        );
        let coll_all = engine.find_docs_force_collscan("col", q, sort).unwrap();
        if single {
            let expected = coll_all.into_iter().nth(skip).unwrap_or(Value::Null);
            assert_eq!(
                res.get("document").unwrap(),
                &expected,
                "findOne mismatch for {} sort {:?}",
                q.to_json(),
                sort.map(|s| s.to_json())
            );
        } else {
            assert_eq!(
                res.get("total_matched").unwrap().as_i64(),
                Some(coll_all.len() as i64),
                "total_matched mismatch for {}",
                q.to_json()
            );
            let expected_slice: Vec<Value> = coll_all.into_iter().skip(skip).take(limit).collect();
            assert_eq!(
                res.get("documents").unwrap().as_array().unwrap(),
                expected_slice.as_slice(),
                "find slice mismatch for {} sort {:?}",
                q.to_json(),
                sort.map(|s| s.to_json())
            );
        }
    };

    // Range queries on Int, Float, negative values, -0.0, > 2^53 Ints
    let num_queries = [
        Value::Object(vec![(
            "num".to_string(),
            Value::Object(vec![("$gt".to_string(), Value::Float(-0.0))]),
        )]),
        Value::Object(vec![(
            "num".to_string(),
            Value::Object(vec![
                ("$gte".to_string(), Value::Float(-0.0)),
                ("$lte".to_string(), Value::Int(42)),
            ]),
        )]),
        parse_json(r#"{"num":{"$lt":0}}"#).unwrap(),
        parse_json(r#"{"num":{"$lte":-1.5}}"#).unwrap(),
        parse_json(r#"{"num":{"$gt":9007199254740992}}"#).unwrap(),
        parse_json(r#"{"num":{"$gt":9007199254740992.0,"$lt":9223372036854775807}}"#).unwrap(),
        parse_json(r#"{"num":{"$gte":9007199254740993}}"#).unwrap(),
        parse_json(r#"{"num":{"$lt":9007199254740993,"$gte":0}}"#).unwrap(),
    ];
    for q in &num_queries {
        check_find(q, None, 0, 100, false, "IXSCAN_RANGE(num)");
    }
    // Verify -0.0 equals 0: $gt: -0.0 must NOT match n3 (-0.0) or n4 (0)
    let (_, _, gt_neg_zero) = engine
        .find_docs("col", &num_queries[0], None, None, 0, 100, false)
        .unwrap();
    let gt_nz_ids: Vec<&str> = gt_neg_zero
        .get("documents")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.get("_id").unwrap().as_str().unwrap())
        .collect();
    assert!(!gt_nz_ids.contains(&"n3") && !gt_nz_ids.contains(&"n4"));

    // Verify 9007199254740993 > 9007199254740992.0
    let (_, _, gt_2p53) = engine
        .find_docs("col", &num_queries[4], None, None, 0, 100, false)
        .unwrap();
    let gt_2p53_ids: Vec<&str> = gt_2p53
        .get("documents")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.get("_id").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(gt_2p53_ids, vec!["n9", "n10"]);

    // -0.0 <= includes 0 and negative values, and (2^53, 2^53+1) open interval is empty
    let lte_neg_zero = Value::Object(vec![(
        "num".to_string(),
        Value::Object(vec![("$lte".to_string(), Value::Float(-0.0))]),
    )]);
    check_find(&lte_neg_zero, None, 0, 100, false, "IXSCAN_RANGE(num)");
    let open_2p53 =
        parse_json(r#"{"num":{"$gt":9007199254740992.0,"$lt":9007199254740993}}"#).unwrap();
    check_find(&open_2p53, None, 0, 100, false, "IXSCAN_RANGE(num)");
    assert_eq!(
        engine
            .count_docs("col", &open_2p53)
            .unwrap()
            .2
            .get("count")
            .unwrap()
            .as_i64(),
        Some(0)
    );

    // Range queries on String & Bool
    check_find(
        &parse_json(r#"{"s":{"$gte":"b","$lt":"m"}}"#).unwrap(),
        None,
        0,
        100,
        false,
        "IXSCAN_RANGE(s)",
    );
    check_find(
        &parse_json(r#"{"s":{"$gt":"c"}}"#).unwrap(),
        None,
        0,
        100,
        false,
        "IXSCAN_RANGE(s)",
    );
    check_find(
        &parse_json(r#"{"b":{"$gt":false}}"#).unwrap(),
        None,
        0,
        100,
        false,
        "IXSCAN_RANGE(b)",
    );
    check_find(
        &parse_json(r#"{"b":{"$gte":false,"$lte":true}}"#).unwrap(),
        None,
        0,
        100,
        false,
        "IXSCAN_RANGE(b)",
    );

    // Multikey arrays range: scores [60, 95] tested with {"$gte": 70, "$lte": 80}
    let mk_q = parse_json(r#"{"scores":{"$gte":70,"$lte":80}}"#).unwrap();
    check_find(&mk_q, None, 0, 100, false, "IXSCAN_RANGE(scores)");
    let (_, _, mk_res) = engine
        .find_docs("col", &mk_q, None, None, 0, 100, false)
        .unwrap();
    let mk_ids: Vec<&str> = mk_res
        .get("documents")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.get("_id").unwrap().as_str().unwrap())
        .collect();
    assert!(mk_ids.contains(&"n1")); // [60, 95] matches >=70 (95) and <=80 (60)!

    // Prefix $regex
    check_find(
        &parse_json(r#"{"name":{"$regex":"^pre"}}"#).unwrap(),
        None,
        0,
        100,
        false,
        "IXSCAN_RANGE(name)",
    );
    check_find(
        &parse_json(r#"{"name":{"$regex":"^exact$"}}"#).unwrap(),
        None,
        0,
        100,
        false,
        "IXSCAN(name)",
    );
    check_find(
        &parse_json(r#"{"name":{"$regex":"(?i)^pre"}}"#).unwrap(),
        None,
        0,
        100,
        false,
        "COLLSCAN",
    );
    check_find(
        &parse_json(r#"{"name":{"$regex":"^pre","$options":"i"}}"#).unwrap(),
        None,
        0,
        100,
        false,
        "COLLSCAN",
    );

    // Multi-condition selectivity, unique short-circuit, $and intersection, $or union
    check_find(
        &parse_json(r#"{"dept":"eng","num":{"$gte":0,"$lte":100}}"#).unwrap(),
        None,
        0,
        100,
        false,
        "IXSCAN_AND(",
    );
    check_find(
        &parse_json(
            r#"{"$and":[{"dept":"eng"},{"scores":{"$gte":70,"$lte":80}},{"s":{"$gte":"a"}}]}"#,
        )
        .unwrap(),
        None,
        0,
        100,
        false,
        "IXSCAN_AND(",
    );
    check_find(
        &parse_json(r#"{"email":"n3@ex.com","dept":"sales"}"#).unwrap(),
        None,
        0,
        100,
        false,
        "IXSCAN(email)",
    );
    check_find(
        &parse_json(r#"{"$or":[{"email":"n2@ex.com"},{"name":{"$regex":"^pre"}},{"b":true}]}"#)
            .unwrap(),
        None,
        0,
        100,
        false,
        "IXSCAN_OR(",
    );
    check_find(
        &parse_json(r#"{"dept":"eng","$or":[{"s":"c"},{"name":{"$regex":"^pre"}}]}"#).unwrap(),
        None,
        0,
        100,
        false,
        "IXSCAN",
    );

    // Indexed sort (+ skip + limit) ASC & DESC including ties, empty & filtered, and multikey/object fallback
    for dir_val in [1, -1] {
        let sort_num = parse_json(&format!(r#"{{"num":{}}}"#, dir_val)).unwrap();
        // Empty filter -> IXSCAN_SORT(num)
        check_find(
            &parse_json(r#"{}"#).unwrap(),
            Some(&sort_num),
            0,
            100,
            false,
            "IXSCAN_SORT(num)",
        );
        check_find(
            &parse_json(r#"{}"#).unwrap(),
            Some(&sort_num),
            2,
            4,
            false,
            "IXSCAN_SORT(num)",
        );
        check_find(
            &parse_json(r#"{}"#).unwrap(),
            Some(&sort_num),
            0,
            1,
            true,
            "IXSCAN_SORT(num)",
        );
        // Same-field range + sort -> IXSCAN_RANGE(num)
        check_find(
            &parse_json(r#"{"num":{"$gte":0,"$lte":42}}"#).unwrap(),
            Some(&sort_num),
            1,
            2,
            false,
            "IXSCAN_RANGE(num)",
        );
        // Unindexed filter + indexed sort -> IXSCAN_SORT(num)
        check_find(
            &parse_json(r#"{"dept":{"$ne":"sales"}}"#).unwrap(),
            Some(&sort_num),
            0,
            5,
            false,
            "IXSCAN_SORT(num)",
        );
        check_find(
            &parse_json(r#"{"dept":{"$ne":"sales"}}"#).unwrap(),
            Some(&sort_num),
            0,
            1,
            true,
            "IXSCAN_SORT(num)",
        );
        // Multikey sort fallback -> COLLSCAN
        let sort_mk = parse_json(&format!(r#"{{"scores":{}}}"#, dir_val)).unwrap();
        check_find(
            &parse_json(r#"{}"#).unwrap(),
            Some(&sort_mk),
            0,
            100,
            false,
            "COLLSCAN",
        );
        // Object field sort fallback -> COLLSCAN
        let sort_obj = parse_json(&format!(r#"{{"obj":{}}}"#, dir_val)).unwrap();
        check_find(
            &parse_json(r#"{}"#).unwrap(),
            Some(&sort_obj),
            0,
            100,
            false,
            "COLLSCAN",
        );
    }

    // aggregate_docs leading $match pushdown vs run_aggregation baseline
    let all_docs = engine
        .find_docs_force_collscan("col", &Value::Object(vec![]), None)
        .unwrap();
    let pipelines = [
        r#"[{"$match":{"dept":"eng","num":{"$gte":0}}},{"$group":{"_id":"$dept","cnt":{"$count":1},"max_n":{"$max":"$num"}}}]"#,
        r#"[{"$match":{"scores":{"$gte":70,"$lte":80}}},{"$sort":{"_id":1}},{"$project":{"_id":1,"scores":1}}]"#,
        r#"[{"$match":{"$or":[{"name":{"$regex":"^pre"}},{"email":"n2@ex.com"}]}},{"$unwind":"$scores"},{"$group":{"_id":"$dept","sum_s":{"$sum":"$scores"}}},{"$sort":{"_id":1}}]"#,
    ];
    for p_str in pipelines {
        let pipe = parse_json(p_str).unwrap();
        let stage_arr = pipe.as_array().unwrap();
        let (plan, _, agg_res) = engine.aggregate_docs("col", stage_arr).unwrap();
        assert!(
            plan.starts_with("IXSCAN") && plan.ends_with("+PIPELINE"),
            "Expected IXSCAN*+PIPELINE for {}, got {}",
            p_str,
            plan
        );
        let expected = run_aggregation(all_docs.clone(), stage_arr).unwrap();
        assert_eq!(
            agg_res.get("documents").unwrap().as_array().unwrap(),
            expected.as_slice(),
            "aggregate mismatch for {}",
            p_str
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

struct XorShift64(u64);

impl XorShift64 {
    fn next_u32(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        (x & 0xFFFF_FFFF) as u32
    }

    fn pick<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        let idx = (self.next_u32() as usize) % slice.len();
        &slice[idx]
    }
}

#[test]
fn randomized_500_step_equivalence_fuzz() {
    let dir = temp_db_dir("fuzz500");
    let engine = DbEngine::open(&dir).unwrap();

    for (field, uniq) in [
        ("uid", true),
        ("num", false),
        ("tag", false),
        ("scores", false),
        ("flag", false),
        ("name", false),
    ] {
        engine.create_index("fuzz", field, uniq).unwrap();
    }

    let mut rng = XorShift64(0x5EED_CAFE_BEEF_1234);
    let tags = ["alpha", "beta", "gamma", "delta"];
    let names = [
        "pre_one",
        "pre_two",
        "Pre_Three",
        "exact",
        "mid_val",
        "zebra",
    ];
    let num_choices: Vec<Value> = vec![
        Value::Int(-100),
        Value::Float(-1.5),
        Value::Float(-0.0),
        Value::Int(0),
        Value::Float(0.5),
        Value::Int(42),
        Value::Float(42.0),
        Value::Float(9_007_199_254_740_992.0),
        Value::Int(9_007_199_254_740_993),
        Value::Null,
    ];

    let build_doc = |id_num: usize, r: &mut XorShift64| -> Value {
        let mut entries = vec![
            ("_id".to_string(), Value::Str(format!("f{}", id_num))),
            ("uid".to_string(), Value::Str(format!("u{}", id_num))),
            ("num".to_string(), r.pick(&num_choices).clone()),
            (
                "name".to_string(),
                Value::Str((*r.pick(&names)).to_string()),
            ),
            ("unidx".to_string(), Value::Int((r.next_u32() % 5) as i64)),
        ];
        if !r.next_u32().is_multiple_of(5) {
            entries.push(("tag".to_string(), Value::Str((*r.pick(&tags)).to_string())));
        }
        if !r.next_u32().is_multiple_of(4) {
            entries.push(("flag".to_string(), Value::Bool((r.next_u32() & 1) == 1)));
        }
        let sc = match r.next_u32() % 4 {
            0 => Value::Array(vec![
                Value::Int((r.next_u32() % 100) as i64),
                Value::Int((r.next_u32() % 100) as i64),
            ]),
            1 => Value::Array(vec![Value::Int(75)]),
            2 => Value::Int(50),
            _ => Value::Array(vec![]),
        };
        entries.push(("scores".to_string(), sc));
        Value::Object(entries)
    };

    let seed_docs: Vec<Value> = (0..40).map(|i| build_doc(i, &mut rng)).collect();
    engine.insert_docs("fuzz", seed_docs).unwrap();
    let mut next_id = 40usize;

    let gen_range_cond = |r: &mut XorShift64| -> Value {
        let lo = r
            .pick(&[
                Value::Int(-10),
                Value::Float(-0.0),
                Value::Int(0),
                Value::Int(42),
                Value::Float(9_007_199_254_740_992.0),
            ])
            .clone();
        let hi = r
            .pick(&[
                Value::Int(0),
                Value::Int(42),
                Value::Int(9_007_199_254_740_993),
                Value::Int(100),
            ])
            .clone();
        match r.next_u32() % 5 {
            0 => Value::Object(vec![("$gt".to_string(), lo)]),
            1 => Value::Object(vec![("$gte".to_string(), lo)]),
            2 => Value::Object(vec![("$lt".to_string(), hi)]),
            3 => Value::Object(vec![("$lte".to_string(), hi)]),
            _ => Value::Object(vec![("$gte".to_string(), lo), ("$lte".to_string(), hi)]),
        }
    };

    let gen_leaf_filter = |r: &mut XorShift64| -> Value {
        match r.next_u32() % 7 {
            0 => Value::Object(vec![("num".to_string(), gen_range_cond(r))]),
            1 => Value::Object(vec![(
                "tag".to_string(),
                Value::Str((*r.pick(&tags)).to_string()),
            )]),
            2 => {
                let lo = Value::Int((r.next_u32() % 80) as i64);
                let hi = Value::Int(60 + (r.next_u32() % 40) as i64);
                Value::Object(vec![(
                    "scores".to_string(),
                    Value::Object(vec![("$gte".to_string(), lo), ("$lte".to_string(), hi)]),
                )])
            }
            3 => {
                let pat = *r.pick(&["^pre", "^exact$", "(?i)^pre", "^mid"]);
                Value::Object(vec![(
                    "name".to_string(),
                    Value::Object(vec![("$regex".to_string(), Value::Str(pat.to_string()))]),
                )])
            }
            4 => Value::Object(vec![(
                "flag".to_string(),
                Value::Bool((r.next_u32() & 1) == 1),
            )]),
            5 => Value::Object(vec![(
                "unidx".to_string(),
                Value::Int((r.next_u32() % 5) as i64),
            )]),
            _ => Value::Object(vec![(
                "tag".to_string(),
                Value::Object(vec![(
                    "$in".to_string(),
                    Value::Array(vec![Value::Str((*r.pick(&tags)).to_string()), Value::Null]),
                )]),
            )]),
        }
    };

    for step in 0..500usize {
        if step > 0 && step % 50 == 0 {
            match (step / 50) % 3 {
                0 => {
                    let d = build_doc(next_id, &mut rng);
                    next_id += 1;
                    engine.insert_docs("fuzz", vec![d]).unwrap();
                }
                1 => {
                    let target = format!("f{}", rng.next_u32() as usize % 30);
                    let upd = Value::Object(vec![(
                        "$set".to_string(),
                        Value::Object(vec![
                            ("num".to_string(), rng.pick(&num_choices).clone()),
                            (
                                "tag".to_string(),
                                Value::Str((*rng.pick(&tags)).to_string()),
                            ),
                        ]),
                    )]);
                    engine
                        .update_docs(
                            "fuzz",
                            &Value::Object(vec![("_id".to_string(), Value::Str(target))]),
                            &upd,
                            false,
                            false,
                        )
                        .unwrap();
                }
                _ => {
                    let target = format!("f{}", 30 + (rng.next_u32() as usize % 10));
                    engine
                        .delete_docs(
                            "fuzz",
                            &Value::Object(vec![("_id".to_string(), Value::Str(target))]),
                            false,
                        )
                        .unwrap();
                }
            }
        }

        let filter = match step % 5 {
            0 => gen_leaf_filter(&mut rng),
            1 => {
                let a = gen_leaf_filter(&mut rng);
                let b = gen_leaf_filter(&mut rng);
                Value::Object(vec![("$and".to_string(), Value::Array(vec![a, b]))])
            }
            2 => {
                let a = gen_leaf_filter(&mut rng);
                let b = gen_leaf_filter(&mut rng);
                Value::Object(vec![("$or".to_string(), Value::Array(vec![a, b]))])
            }
            3 => Value::Object(vec![]),
            _ => {
                let mut f_entries = Vec::new();
                f_entries.push((
                    "tag".to_string(),
                    Value::Str((*rng.pick(&tags)).to_string()),
                ));
                f_entries.push(("num".to_string(), gen_range_cond(&mut rng)));
                if rng.next_u32().is_multiple_of(2) {
                    f_entries.push(("unidx".to_string(), Value::Int((rng.next_u32() % 5) as i64)));
                }
                Value::Object(f_entries)
            }
        };

        if step % 5 == 4 {
            // Aggregate equivalence check
            let pipe = vec![
                Value::Object(vec![("$match".to_string(), filter.clone())]),
                Value::Object(vec![(
                    "$group".to_string(),
                    parse_json(r#"{"_id":"$tag","cnt":{"$count":1},"max_n":{"$max":"$num"}}"#)
                        .unwrap(),
                )]),
                Value::Object(vec![(
                    "$sort".to_string(),
                    parse_json(r#"{"_id":1}"#).unwrap(),
                )]),
                Value::Object(vec![("$limit".to_string(), Value::Int(5))]),
            ];
            let (_, _, agg_res) = engine.aggregate_docs("fuzz", &pipe).unwrap();
            let all = engine
                .find_docs_force_collscan("fuzz", &Value::Object(vec![]), None)
                .unwrap();
            let baseline = run_aggregation(all, &pipe).unwrap();
            assert_eq!(
                agg_res.get("documents").unwrap().as_array().unwrap(),
                baseline.as_slice(),
                "fuzz step {} aggregate mismatch",
                step
            );
        } else {
            let sort_opt = if rng.next_u32().is_multiple_of(2) {
                let sort_field = *rng.pick(&["num", "name", "flag", "scores", "unidx"]);
                let dir_v = if (rng.next_u32() & 1) == 0 { 1 } else { -1 };
                Some(Value::Object(vec![(
                    sort_field.to_string(),
                    Value::Int(dir_v),
                )]))
            } else {
                None
            };
            let skip = (rng.next_u32() % 4) as usize;
            let limit = 1 + (rng.next_u32() % 8) as usize;
            let single = rng.next_u32().is_multiple_of(6);

            let (_, _, ix_res) = engine
                .find_docs(
                    "fuzz",
                    &filter,
                    sort_opt.as_ref(),
                    None,
                    skip,
                    limit,
                    single,
                )
                .unwrap();
            let coll_all = engine
                .find_docs_force_collscan("fuzz", &filter, sort_opt.as_ref())
                .unwrap();
            if single {
                let exp = coll_all.get(skip).cloned().unwrap_or(Value::Null);
                assert_eq!(
                    ix_res.get("document").unwrap(),
                    &exp,
                    "fuzz step {} findOne mismatch for {}",
                    step,
                    filter.to_json()
                );
            } else {
                assert_eq!(
                    ix_res.get("total_matched").unwrap().as_i64(),
                    Some(coll_all.len() as i64),
                    "fuzz step {} total_matched mismatch",
                    step
                );
                let exp_slice: Vec<Value> =
                    coll_all.iter().skip(skip).take(limit).cloned().collect();
                assert_eq!(
                    ix_res.get("documents").unwrap().as_array().unwrap(),
                    exp_slice.as_slice(),
                    "fuzz step {} find mismatch for {}",
                    step,
                    filter.to_json()
                );
            }

            let (_, _, cnt_res) = engine.count_docs("fuzz", &filter).unwrap();
            assert_eq!(
                cnt_res.get("count").unwrap().as_i64(),
                Some(coll_all.len() as i64),
                "fuzz step {} count mismatch",
                step
            );
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn perf_04_lock_granularity_and_concurrent_auth_reads_writes() {
    // Part A: Explicit proof that holding EX lock on col_a or SH lock on auth does NOT block col_b
    let dir = Arc::new(temp_db_dir("perf04_conc"));
    let engine = DbEngine::open(&*dir).unwrap();
    let (admin_key, ro_key) = init_auth_admin(&engine);

    {
        let _auth_sh = engine.acquire_shared().unwrap();
        let _lock_a = engine.acquire_collection_exclusive("col_a").unwrap();

        let dir_b = Arc::clone(&dir);
        let (tx, rx) = mpsc::channel();
        let h = thread::spawn(move || {
            let eng_b = DbEngine::open(&*dir_b).unwrap();
            eng_b.create_index("col_b", "k", true).unwrap();
            eng_b
                .insert_docs(
                    "col_b",
                    vec![parse_json(r#"{"_id":"b0","k":"v0"}"#).unwrap()],
                )
                .unwrap();
            let (_, _, f) = eng_b
                .find_docs(
                    "col_b",
                    &parse_json(r#"{"k":"v0"}"#).unwrap(),
                    None,
                    None,
                    0,
                    10,
                    false,
                )
                .unwrap();
            assert_eq!(f.get("returned_count").unwrap().as_i64(), Some(1));
            eng_b
                .delete_docs("col_b", &parse_json(r#"{"_id":"b0"}"#).unwrap(), false)
                .unwrap();
            tx.send(()).unwrap();
        });
        rx.recv_timeout(Duration::from_secs(5))
            .expect("col_b operations must not block on col_a EX or auth SH lock");
        h.join().unwrap();
    }

    // Part B: Multi-threaded concurrent reads/writes across col_a, col_b, list_collections, and process_request with auth
    engine.create_index("col_a", "seq", true).unwrap();
    engine.create_index("col_a", "grp", false).unwrap();
    engine.create_index("col_b", "seq", true).unwrap();
    engine.create_index("col_b", "grp", false).unwrap();

    let mut handles = Vec::new();

    for col in ["col_a", "col_b"] {
        for tid in 0..4usize {
            let d = Arc::clone(&dir);
            let ak = admin_key.clone();
            let col_name = col.to_string();
            handles.push(thread::spawn(move || {
                let eng = DbEngine::open(&*d).unwrap();
                for i in 0..15usize {
                    let seq = tid * 100 + i;
                    let ins = parse_json(&format!(
                        r#"{{"action":"insertOne","collection":"{}","document":{{"_id":"{}_{}","seq":{},"grp":"g{}"}}}}"#,
                        col_name, tid, i, seq, i % 3
                    ))
                    .unwrap();
                    process_request(&eng, &ak, &ins).unwrap();
                }
                for i in 0..4usize {
                    let id = format!("{}_{}", tid, i);
                    let upd = parse_json(&format!(
                        r#"{{"action":"updateOne","collection":"{}","filter":{{"_id":"{}"}},"update":{{"$set":{{"grp":"updated"}}}}}}"#,
                        col_name, id
                    ))
                    .unwrap();
                    process_request(&eng, &ak, &upd).unwrap();
                }
                for i in 13..15usize {
                    let id = format!("{}_{}", tid, i);
                    let del = parse_json(&format!(
                        r#"{{"action":"deleteOne","collection":"{}","filter":{{"_id":"{}"}}}}"#,
                        col_name, id
                    ))
                    .unwrap();
                    process_request(&eng, &ak, &del).unwrap();
                }
            }));
        }
    }

    // Concurrent read-only queries across both collections
    for _ in 0..2 {
        let d = Arc::clone(&dir);
        let rk = ro_key.clone();
        handles.push(thread::spawn(move || {
            let eng = DbEngine::open(&*d).unwrap();
            for col in ["col_a", "col_b"] {
                for _ in 0..10 {
                    let q = parse_json(&format!(
                        r#"{{"action":"find","collection":"{}","filter":{{"grp":"g0"}},"limit":20}}"#,
                        col
                    ))
                    .unwrap();
                    process_request(&eng, &rk, &q).unwrap();
                    let c = parse_json(&format!(
                        r#"{{"action":"count","collection":"{}","filter":{{}}}}"#,
                        col
                    ))
                    .unwrap();
                    process_request(&eng, &rk, &c).unwrap();
                }
            }
        }));
    }

    // Concurrent listCollections via process_request & DbEngine
    for _ in 0..2 {
        let d = Arc::clone(&dir);
        let rk = ro_key.clone();
        handles.push(thread::spawn(move || {
            let eng = DbEngine::open(&*d).unwrap();
            let req = parse_json(r#"{"action":"listCollections"}"#).unwrap();
            for _ in 0..15 {
                process_request(&eng, &rk, &req).unwrap();
                eng.list_collections().unwrap();
            }
        }));
    }

    // Concurrent auth metadata updates (LOCK_EX on .auth.lock)
    {
        let d = Arc::clone(&dir);
        let ak = admin_key.clone();
        handles.push(thread::spawn(move || {
            let eng = DbEngine::open(&*d).unwrap();
            for i in 0..6usize {
                let req = parse_json(&format!(
                    r#"{{"action":"studioUpdateSecurity","allow_public_read":{}}}"#,
                    i % 2 == 0
                ))
                .unwrap();
                process_request(&eng, &ak, &req).unwrap();
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread must complete without panic");
    }

    // Exact final counts: 4 threads * (15 inserted - 2 deleted) = 52 per collection
    for col in ["col_a", "col_b"] {
        let (_, _, cnt_res) = engine.count_docs(col, &Value::Object(vec![])).unwrap();
        assert_eq!(cnt_res.get("count").unwrap().as_i64(), Some(52));
        let all = engine
            .find_docs_force_collscan(col, &Value::Object(vec![]), None)
            .unwrap();
        assert_eq!(all.len(), 52);
    }

    let list_res = engine.list_collections().unwrap();
    let cols = list_res.get("collections").unwrap().as_array().unwrap();
    let counts: BTreeMap<&str, i64> = cols
        .iter()
        .map(|c| {
            (
                c.get("name").unwrap().as_str().unwrap(),
                c.get("count").unwrap().as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(counts.get("col_a"), Some(&52));
    assert_eq!(counts.get("col_b"), Some(&52));

    let _ = fs::remove_dir_all(&*dir);
}

fn run_bench_for_size(n: usize) {
    let dir = temp_db_dir(&format!("bench_{}", n));
    let engine = DbEngine::open(&dir).unwrap();
    let col = "players";

    engine.create_index(col, "email", true).unwrap();
    engine.create_index(col, "guild", false).unwrap();
    engine.create_index(col, "stats.level", false).unwrap();
    engine.create_index(col, "created_at", false).unwrap();

    let guilds = ["Crimson", "Azure", "Emerald", "Obsidian"];
    let bio_pad = "p".repeat(820);
    let mut docs = Vec::with_capacity(n);
    for i in 0..n {
        let doc = Value::Object(vec![
            ("_id".to_string(), Value::Str(format!("doc_{:05}", i))),
            (
                "email".to_string(),
                Value::Str(format!("user_{}@example.com", i)),
            ),
            (
                "guild".to_string(),
                Value::Str(guilds[i % guilds.len()].to_string()),
            ),
            (
                "stats".to_string(),
                Value::Object(vec![
                    ("level".to_string(), Value::Int(((i * 7) % 100) as i64)),
                    ("xp".to_string(), Value::Int((i * 123) as i64)),
                    ("hp".to_string(), Value::Int(1000 + (i % 500) as i64)),
                ]),
            ),
            (
                "created_at".to_string(),
                Value::Int(1_700_000_000 + i as i64),
            ),
            ("bio".to_string(), Value::Str(bio_pad.clone())),
        ]);
        docs.push(doc);
    }

    let t_seed = Instant::now();
    let seed_res = engine.insert_docs(col, docs).unwrap();
    let seed_ms = t_seed.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        seed_res.get("inserted_count").unwrap().as_i64(),
        Some(n as i64)
    );

    let empty = Value::Object(vec![]);

    let t0 = Instant::now();
    let (_, _, f_page) = engine
        .find_docs(col, &empty, None, None, 0, 200, false)
        .unwrap();
    let find_200_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(f_page.get("returned_count").unwrap().as_i64(), Some(200));
    assert_eq!(
        f_page.get("total_matched").unwrap().as_i64(),
        Some(n as i64)
    );

    let target_email = format!("user_{}@example.com", n / 2);
    let q_email = Value::Object(vec![(
        "email".to_string(),
        Value::Str(target_email.clone()),
    )]);
    let t1 = Instant::now();
    let (p_one, _, f_one) = engine
        .find_docs(col, &q_email, None, None, 0, 1, true)
        .unwrap();
    let find_one_ms = t1.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(p_one, "IXSCAN(email)");
    assert_eq!(
        f_one
            .get("document")
            .unwrap()
            .get("email")
            .unwrap()
            .as_str(),
        Some(target_email.as_str())
    );

    let q_range = parse_json(r#"{"stats.level":{"$gte":20,"$lt":40}}"#).unwrap();
    let s_desc = parse_json(r#"{"stats.level":-1}"#).unwrap();
    let t2 = Instant::now();
    let (p_rng, _, f_rng) = engine
        .find_docs(col, &q_range, Some(&s_desc), None, 0, 50, false)
        .unwrap();
    let find_range_sort_ms = t2.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(p_rng, "IXSCAN_RANGE(stats.level)");
    assert_eq!(f_rng.get("returned_count").unwrap().as_i64(), Some(50));

    let t3 = Instant::now();
    let (_, _, c_all) = engine.count_docs(col, &empty).unwrap();
    let count_all_ms = t3.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(c_all.get("count").unwrap().as_i64(), Some(n as i64));

    let q_guild = parse_json(r#"{"guild":"Crimson"}"#).unwrap();
    let t4 = Instant::now();
    let (p_cnt, _, c_idx) = engine.count_docs(col, &q_guild).unwrap();
    let count_idx_ms = t4.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(p_cnt, "IXSCAN(guild)");
    assert_eq!(c_idx.get("count").unwrap().as_i64(), Some((n / 4) as i64));

    let t5 = Instant::now();
    let lc = engine.list_collections().unwrap();
    let list_col_ms = t5.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        lc.get("collections").unwrap().as_array().unwrap()[0]
            .get("count")
            .unwrap()
            .as_i64(),
        Some(n as i64)
    );

    let extra_doc = Value::Object(vec![
        ("_id".to_string(), Value::Str("doc_extra".to_string())),
        (
            "email".to_string(),
            Value::Str("extra@example.com".to_string()),
        ),
        ("guild".to_string(), Value::Str("Azure".to_string())),
        (
            "stats".to_string(),
            Value::Object(vec![("level".to_string(), Value::Int(30))]),
        ),
        ("created_at".to_string(), Value::Int(1_700_999_999)),
        ("bio".to_string(), Value::Str(bio_pad)),
    ]);
    let t6 = Instant::now();
    let ins_one = engine.insert_docs(col, vec![extra_doc]).unwrap();
    let insert_one_ms = t6.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(ins_one.get("inserted_count").unwrap().as_i64(), Some(1));

    let q_extra = parse_json(r#"{"email":"extra@example.com"}"#).unwrap();
    let t7 = Instant::now();
    let (_, _, upd_one) = engine
        .update_docs(
            col,
            &q_extra,
            &parse_json(r#"{"$inc":{"stats.level":1}}"#).unwrap(),
            false,
            false,
        )
        .unwrap();
    let update_one_ms = t7.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(upd_one.get("matched_count").unwrap().as_i64(), Some(1));
    assert_eq!(upd_one.get("modified_count").unwrap().as_i64(), Some(1));

    let t8 = Instant::now();
    let (_, _, del_one) = engine.delete_docs(col, &q_extra, false).unwrap();
    let delete_one_ms = t8.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(del_one.get("deleted_count").unwrap().as_i64(), Some(1));

    let t9 = Instant::now();
    let coll_baseline = engine
        .find_docs_force_collscan(col, &q_range, Some(&s_desc))
        .unwrap();
    let collscan_ms = t9.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        f_rng.get("documents").unwrap().as_array().unwrap(),
        &coll_baseline[..50]
    );

    println!(
        "[bench n={}] seed={:.2}ms | find_200={:.3}ms | findOne_idx={:.3}ms | find_range_sort_50={:.3}ms | count_all={:.3}ms | count_idx={:.3}ms | list_col={:.3}ms | insertOne={:.3}ms | updateOne={:.3}ms | deleteOne={:.3}ms | collscan_baseline={:.3}ms",
        n,
        seed_ms,
        find_200_ms,
        find_one_ms,
        find_range_sort_ms,
        count_all_ms,
        count_idx_ms,
        list_col_ms,
        insert_one_ms,
        update_one_ms,
        delete_one_ms,
        collscan_ms
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bench_500_and_5000_docs() {
    run_bench_for_size(500);
    run_bench_for_size(5000);
}
