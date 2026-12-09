//! Direction 2 Conformance (`TLA+ Model -> Rust Implementation`):
//! 1. Executes declarative scenario bundles (`formal/conformance/scenarios/tla_derived_scenarios.json`).
//! 2. Runs a 5,000-transition deterministic State-Machine Refinement Fuzzer (20 seeds x 250 ops)
//!    checking after every single step:
//!    - On-disk state equals the abstract TLA+ reference state (`Abstraction(Disk) == Model`)
//!    - `IXSCAN` query results equal full `COLLSCAN` results across scalar, missing, null,
//!      int/float, and duplicate-element multikey arrays.
//!    - Orphan `.tmp` crash artifacts never corrupt subsequent reads or writes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustdoc_core::auth::{authenticate_action, ActionKind, AuthConfig};
use rustdoc_core::index::extract_unique_constraint_keys;
use rustdoc_core::json::{parse_json, Value};
use rustdoc_core::query::{apply_update, matches_filter};
use rustdoc_core::storage::DbEngine;
use rustdoc_core::DbError;

static CONF_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let id = CONF_COUNTER.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "rustdoc_conf_{}_{}_{}",
        tag,
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn execute_tla_derived_scenario_bundles() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let scen_path =
        manifest_dir.join("../../formal/conformance/scenarios/tla_derived_scenarios.json");
    let raw = fs::read_to_string(&scen_path).expect("scenario bundle exists");
    let bundle = parse_json(&raw).expect("valid scenario JSON");
    let scenarios = bundle.get("scenarios").unwrap().as_array().unwrap();

    for scen in scenarios {
        let scen_id = scen.get("id").unwrap().as_str().unwrap();
        let dir = temp_dir(scen_id);
        let engine = DbEngine::open(&dir).unwrap();

        for (step_idx, step) in scen
            .get("steps")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            let op = step.get("op").unwrap().as_str().unwrap();
            match op {
                "insertOne" => {
                    let col = step.get("collection").unwrap().as_str().unwrap();
                    let doc = step.get("doc").unwrap().clone();
                    let expect_ok = step.get("expect_ok").unwrap().as_bool().unwrap();
                    let res = engine.insert_docs(col, vec![doc]);
                    assert_eq!(res.is_ok(), expect_ok, "{scen_id} step {step_idx}");
                }
                "insertMany" => {
                    let col = step.get("collection").unwrap().as_str().unwrap();
                    let docs = step.get("docs").unwrap().as_array().unwrap().to_vec();
                    let expect_ok = step.get("expect_ok").unwrap().as_bool().unwrap();
                    let res = engine.insert_docs(col, docs);
                    assert_eq!(res.is_ok(), expect_ok, "{scen_id} step {step_idx}");
                    if let Some(code) = step.get("expect_code").and_then(|v| v.as_str()) {
                        assert_eq!(res.unwrap_err().code(), code, "{scen_id} step {step_idx}");
                    }
                }
                "createIndex" => {
                    let col = step.get("collection").unwrap().as_str().unwrap();
                    let field = step.get("field").unwrap().as_str().unwrap();
                    let unique = step.get("unique").unwrap().as_bool().unwrap();
                    let expect_ok = step.get("expect_ok").unwrap().as_bool().unwrap();
                    let res = engine.create_index(col, field, unique);
                    assert_eq!(res.is_ok(), expect_ok, "{scen_id} step {step_idx}");
                }
                "injectCorruptTmp" => {
                    let col = step.get("collection").unwrap().as_str().unwrap();
                    let bytes = step.get("raw_bytes").unwrap().as_str().unwrap();
                    let tmp_p = dir.join("collections").join(format!(".{}.ndjson.tmp", col));
                    fs::write(tmp_p, bytes).unwrap();
                }
                "assertNoTmpFiles" => {
                    let col = step.get("collection").unwrap().as_str().unwrap();
                    let tmp_d = dir.join("collections").join(format!(".{}.ndjson.tmp", col));
                    let tmp_m = dir
                        .join("collections")
                        .join(format!(".{}.idx.json.tmp", col));
                    assert!(
                        !tmp_d.exists() && !tmp_m.exists(),
                        "{scen_id} step {step_idx}"
                    );
                }
                "find" => {
                    let col = step.get("collection").unwrap().as_str().unwrap();
                    let filter = step.get("filter").unwrap();
                    let (_, _, out) = engine
                        .find_docs(col, filter, None, None, 0, 100, false)
                        .unwrap();
                    let got_ids: Vec<&str> = out
                        .get("documents")
                        .unwrap()
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|d| d.get("_id").unwrap().as_str().unwrap())
                        .collect();
                    let exp_ids: Vec<&str> = step
                        .get("expect_ids")
                        .unwrap()
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap())
                        .collect();
                    assert_eq!(got_ids, exp_ids, "{scen_id} step {step_idx}");
                }
                "findCheckEquivalence" => {
                    let col = step.get("collection").unwrap().as_str().unwrap();
                    let filter = step.get("filter").unwrap();
                    let expect_plan = step.get("expect_plan").unwrap().as_str().unwrap();
                    let (plan, _, out) = engine
                        .find_docs(col, filter, None, None, 0, 100, false)
                        .unwrap();
                    assert_eq!(plan, expect_plan, "{scen_id} step {step_idx}");
                    let ix_docs = out.get("documents").unwrap().as_array().unwrap().to_vec();
                    let coll_docs = engine.find_docs_force_collscan(col, filter, None).unwrap();
                    assert_eq!(
                        ix_docs, coll_docs,
                        "{scen_id} step {step_idx} IXSCAN != COLLSCAN"
                    );

                    let got_ids: Vec<&str> = ix_docs
                        .iter()
                        .map(|d| d.get("_id").unwrap().as_str().unwrap())
                        .collect();
                    let exp_ids: Vec<&str> = step
                        .get("expect_ids")
                        .unwrap()
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap())
                        .collect();
                    assert_eq!(got_ids, exp_ids, "{scen_id} step {step_idx}");
                }
                "authCheck" => {
                    let cfg = AuthConfig {
                        admin_key: step.get("admin_key").unwrap().as_str().unwrap().to_string(),
                        readonly_key: step.get("ro_key").unwrap().as_str().unwrap().to_string(),
                        allow_public_read: step.get("public_read").unwrap().as_bool().unwrap(),
                        cors_origin: "*".to_string(),
                    };
                    let supplied = step.get("supplied").unwrap().as_str().unwrap();
                    let act =
                        ActionKind::parse(step.get("action").unwrap().as_str().unwrap()).unwrap();
                    let expect_status = step.get("expect_status").unwrap().as_i64().unwrap() as u16;
                    let actual_status = match authenticate_action(&cfg, supplied, act) {
                        Ok(_) => 200,
                        Err(e) => e.http_status(),
                    };
                    assert_eq!(actual_status, expect_status, "{scen_id} step {step_idx}");
                }
                other => panic!("Unhandled scenario op: {}", other),
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

// ============================================================================
// 5,000-Transition Reference State-Machine Refinement Fuzzer
// ============================================================================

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

#[derive(Clone)]
struct RefModel {
    docs: Vec<Value>,
    indexes: BTreeMap<String, bool>, // field -> unique
}

impl RefModel {
    fn new() -> Self {
        let mut indexes = BTreeMap::new();
        indexes.insert("_id".to_string(), true);
        Self {
            docs: Vec::new(),
            indexes,
        }
    }

    fn check_unique(docs: &[Value], indexes: &BTreeMap<String, bool>) -> bool {
        for (field, &is_uniq) in indexes {
            if !is_uniq {
                continue;
            }
            let mut seen = BTreeSet::new();
            for d in docs {
                for k in extract_unique_constraint_keys(d, field) {
                    if !seen.insert(k) {
                        return false;
                    }
                }
            }
        }
        true
    }
}

fn random_field_val(rng: &mut XorShift64) -> Option<Value> {
    match rng.next_u32() % 9 {
        0 => None, // missing field
        1 => Some(Value::Null),
        2 => Some(Value::Str("alpha".to_string())),
        3 => Some(Value::Str("beta".to_string())),
        4 => Some(Value::Int(10)),
        5 => Some(Value::Float(10.0)), // tests Int(10) == Float(10.0) canonicalization!
        6 => Some(Value::Array(vec![])),
        7 => Some(Value::Array(vec![
            Value::Str("alpha".to_string()),
            Value::Str("alpha".to_string()), // duplicate array element!
        ])),
        _ => Some(Value::Array(vec![
            Value::Null,
            Value::Str("beta".to_string()),
        ])),
    }
}

#[test]
fn state_machine_refinement_5000_transitions() {
    let ids = ["d1", "d2", "d3", "d4", "d5"];
    let query_probes: Vec<Value> = [
        r#"{"tag": null}"#,
        r#"{"tag": "alpha"}"#,
        r#"{"tag": "beta"}"#,
        r#"{"tag": 10}"#,
        r#"{"tag": 10.0}"#,
        r#"{"tag": []}"#,
        r#"{"tag": ["alpha", "alpha"]}"#,
        r#"{"tag": {"$eq": null}}"#,
        r#"{"tag": {"$in": ["alpha", null]}}"#,
        r#"{"tag": {"$in": [10, "beta"]}}"#,
    ]
    .iter()
    .map(|s| parse_json(s).unwrap())
    .collect();

    for seed in 1..=20u64 {
        let mut rng = XorShift64(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let dir = temp_dir(&format!("fuzz_s{}", seed));
        let mut engine = DbEngine::open(&dir).unwrap();
        let mut model = RefModel::new();

        for step in 0..250 {
            match rng.next_u32() % 7 {
                // 0: InsertOne
                0 => {
                    let id = *rng.pick(&ids);
                    let mut doc =
                        Value::Object(vec![("_id".to_string(), Value::Str(id.to_string()))]);
                    if let Some(v) = random_field_val(&mut rng) {
                        doc.set_top("tag".to_string(), v);
                    }
                    doc.set_top("n".to_string(), Value::Int((step % 7) as i64));

                    let mut cand = model.docs.clone();
                    cand.push(doc.clone());
                    let model_ok = RefModel::check_unique(&cand, &model.indexes);
                    let real_res = engine.insert_docs("c", vec![doc]);
                    assert_eq!(
                        real_res.is_ok(),
                        model_ok,
                        "seed {seed} step {step} insertOne"
                    );
                    if model_ok {
                        model.docs = cand;
                    } else {
                        assert!(matches!(real_res, Err(DbError::DuplicateKey(_))));
                    }
                }
                // 1: UpdateOne
                1 => {
                    let id = *rng.pick(&ids);
                    let filter =
                        Value::Object(vec![("_id".to_string(), Value::Str(id.to_string()))]);
                    let upd = match random_field_val(&mut rng) {
                        Some(v) => Value::Object(vec![(
                            "$set".to_string(),
                            Value::Object(vec![("tag".to_string(), v)]),
                        )]),
                        None => Value::Object(vec![(
                            "$unset".to_string(),
                            Value::Object(vec![("tag".to_string(), Value::Int(1))]),
                        )]),
                    };

                    let mut cand = model.docs.clone();
                    for d in &mut cand {
                        if matches_filter(d, &filter) {
                            let _ = apply_update(d, &upd);
                            break;
                        }
                    }
                    let model_ok = RefModel::check_unique(&cand, &model.indexes);
                    let real_res = engine.update_docs("c", &filter, &upd, false, false);
                    assert_eq!(
                        real_res.is_ok(),
                        model_ok,
                        "seed {seed} step {step} updateOne"
                    );
                    if model_ok {
                        model.docs = cand;
                    }
                }
                // 2: DeleteOne
                2 => {
                    let id = *rng.pick(&ids);
                    let filter =
                        Value::Object(vec![("_id".to_string(), Value::Str(id.to_string()))]);
                    if let Some(pos) = model.docs.iter().position(|d| matches_filter(d, &filter)) {
                        model.docs.remove(pos);
                    }
                    engine.delete_docs("c", &filter, false).unwrap();
                }
                // 3: CreateIndex (unique or non-unique on "tag")
                3 => {
                    let uniq = (rng.next_u32() & 1) == 1;
                    let mut cand_idx = model.indexes.clone();
                    cand_idx.insert("tag".to_string(), uniq);
                    let model_ok = RefModel::check_unique(&model.docs, &cand_idx);
                    let real_res = engine.create_index("c", "tag", uniq);
                    assert_eq!(
                        real_res.is_ok(),
                        model_ok,
                        "seed {seed} step {step} createIndex"
                    );
                    if model_ok {
                        model.indexes = cand_idx;
                    }
                }
                // 4: DropIndex("tag")
                4 => {
                    model.indexes.remove("tag");
                    engine.drop_index("c", "tag").unwrap();
                }
                // 5: Fault Injection — leave corrupt partial .tmp file on disk (simulated writer crash)
                5 => {
                    let tmp_p = dir.join("collections").join(".c.ndjson.tmp");
                    let _ = fs::write(tmp_p, b"{\"_id\":\"CRASHED_HALF_WRITE");
                }
                // 6: Reopen DbEngine fresh from disk (simulated new CGI process invocation)
                _ => {
                    engine = DbEngine::open(&dir).unwrap();
                }
            }

            // Invariant Check A: On-disk committed documents equal Reference Model documents
            let (_, _, all_real) = engine
                .find_docs("c", &Value::Object(Vec::new()), None, None, 0, 1000, false)
                .unwrap();
            let real_docs = all_real.get("documents").unwrap().as_array().unwrap();
            assert_eq!(
                real_docs,
                model.docs.as_slice(),
                "seed {seed} step {step} disk state diverged from reference model"
            );

            // Invariant Check B: IXSCAN == COLLSCAN across all 10 subtle probes
            for probe in &query_probes {
                let (plan, _, ix_out) = engine
                    .find_docs("c", probe, None, None, 0, 1000, false)
                    .unwrap();
                if model.indexes.contains_key("tag") {
                    assert_eq!(plan, "IXSCAN(tag)");
                } else {
                    assert_eq!(plan, "COLLSCAN");
                }
                let ix_docs = ix_out.get("documents").unwrap().as_array().unwrap();
                let coll_docs = engine.find_docs_force_collscan("c", probe, None).unwrap();
                assert_eq!(
                    ix_docs,
                    coll_docs.as_slice(),
                    "seed {seed} step {step} IXSCAN != COLLSCAN for probe {}",
                    probe.to_json()
                );
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
