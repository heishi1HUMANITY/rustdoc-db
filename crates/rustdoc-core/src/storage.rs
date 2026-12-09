//! Crash-safe multi-process storage engine.
//!
//! Formally specified in `formal/RustDocStorage.tla`:
//! - Reader transactions acquire `flock(LOCK_SH)`.
//! - Writer & DDL transactions acquire `flock(LOCK_EX)`, validate unique constraints
//!   in memory before touching committed files, write staging `.tmp` files, invoke
//!   `sync_all()` (`fsync`), and perform atomic POSIX `rename()`.
//! - Orphan `.tmp` files left by crashed workers never affect `load_docs`/`load_meta`
//!   and are cleaned on subsequent exclusive transactions.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::index::{CollectionIndexState, IndexDef};
use crate::json::{parse_json, Value};
use crate::query::{
    apply_projection, apply_update, matches_filter, run_aggregation, sort_documents,
};
use crate::DbError;

extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_UN: i32 = 8;

pub struct FileLockGuard {
    file: File,
}

impl FileLockGuard {
    fn acquire(lock_path: &Path, exclusive: bool) -> Result<Self, DbError> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)
            .map_err(|e| DbError::Io(format!("Failed to open lock file: {}", e)))?;
        let op = if exclusive { LOCK_EX } else { LOCK_SH };
        let rc = unsafe { flock(file.as_raw_fd(), op) };
        if rc != 0 {
            let os_err = std::io::Error::last_os_error();
            let raw_no = os_err.raw_os_error().unwrap_or(0);
            if !matches!(raw_no, 37 | 38 | 95) {
                return Err(DbError::Io(format!(
                    "Failed to acquire flock on database: {}",
                    os_err
                )));
            }
        }
        Ok(Self { file })
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = flock(self.file.as_raw_fd(), LOCK_UN);
        }
    }
}

static OID_SEQ: AtomicU32 = AtomicU32::new(1);

pub fn generate_object_id() -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let mut rand_bytes = [0u8; 5];
    if let Ok(mut f) = File::open("/dev/urandom") {
        let _ = f.read_exact(&mut rand_bytes);
    } else {
        let pid = std::process::id();
        rand_bytes[0] = (pid & 0xFF) as u8;
        rand_bytes[1] = ((pid >> 8) & 0xFF) as u8;
    }
    let seq = OID_SEQ.fetch_add(1, AtomicOrdering::Relaxed) & 0x00FF_FFFF;
    format!(
        "{:08x}{:02x}{:02x}{:02x}{:02x}{:02x}{:06x}",
        ts, rand_bytes[0], rand_bytes[1], rand_bytes[2], rand_bytes[3], rand_bytes[4], seq
    )
}

const DATA_HTACCESS: &str = "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n</IfModule>\n";

pub struct DbEngine {
    data_dir: PathBuf,
    col_dir: PathBuf,
    lock_path: PathBuf,
}

impl DbEngine {
    pub fn open(data_dir: impl Into<PathBuf>) -> Result<Self, DbError> {
        let data_dir = data_dir.into();
        let data_existed = data_dir.exists();
        let col_dir = data_dir.join("collections");
        fs::create_dir_all(&col_dir)
            .map_err(|e| DbError::Io(format!("Failed to create collections directory: {}", e)))?;
        #[cfg(unix)]
        {
            if !data_existed {
                let _ = fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700));
            }
        }
        let ht_path = data_dir.join(".htaccess");
        if !ht_path.exists() {
            if let Ok(mut f) = File::create(&ht_path) {
                let _ = f.write_all(DATA_HTACCESS.as_bytes());
                #[cfg(unix)]
                {
                    let _ = f.set_permissions(fs::Permissions::from_mode(0o644));
                }
            }
        }
        let lock_path = data_dir.join(".db.lock");
        Ok(Self {
            data_dir,
            col_dir,
            lock_path,
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn validate_collection_name(name: &str) -> Result<(), DbError> {
        if name.is_empty() || name.len() > 64 {
            return Err(DbError::BadRequest(
                "Collection name must be 1..64 characters".to_string(),
            ));
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(DbError::BadRequest(
                "Collection name may only contain [a-zA-Z0-9_-]".to_string(),
            ));
        }
        Ok(())
    }

    fn data_file(&self, col: &str) -> PathBuf {
        self.col_dir.join(format!("{}.ndjson", col))
    }

    fn meta_file(&self, col: &str) -> PathBuf {
        self.col_dir.join(format!("{}.idx.json", col))
    }

    fn tmp_data_file(&self, col: &str) -> PathBuf {
        self.col_dir.join(format!(".{}.ndjson.tmp", col))
    }

    fn tmp_meta_file(&self, col: &str) -> PathBuf {
        self.col_dir.join(format!(".{}.idx.json.tmp", col))
    }

    pub fn acquire_shared(&self) -> Result<FileLockGuard, DbError> {
        FileLockGuard::acquire(&self.lock_path, false)
    }

    pub fn acquire_exclusive(&self) -> Result<FileLockGuard, DbError> {
        FileLockGuard::acquire(&self.lock_path, true)
    }

    /// Cleans any orphan `.tmp` staging files left behind by crashed processes.
    /// Must only be invoked while holding `LOCK_EX`.
    fn clean_orphan_tmp_files(&self, col: &str) {
        let td = self.tmp_data_file(col);
        if td.exists() {
            let _ = fs::remove_file(td);
        }
        let tm = self.tmp_meta_file(col);
        if tm.exists() {
            let _ = fs::remove_file(tm);
        }
    }

    fn load_docs_unlocked(&self, col: &str) -> Result<Vec<Value>, DbError> {
        let path = self.data_file(col);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let file = File::open(&path).map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
        let reader = BufReader::new(file);
        let mut docs = Vec::new();
        for (line_no, line_res) in reader.lines().enumerate() {
            let line = line_res
                .map_err(|e| DbError::Io(format!("Line {} IO error: {}", line_no + 1, e)))?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val = parse_json(trimmed).map_err(|e| {
                DbError::Io(format!("Corrupt record at line {}: {}", line_no + 1, e))
            })?;
            docs.push(val);
        }
        Ok(docs)
    }

    fn load_index_state_unlocked(&self, col: &str, docs: &[Value]) -> CollectionIndexState {
        let mut indexes = vec![IndexDef {
            name: "_id_".to_string(),
            field: "_id".to_string(),
            unique: true,
        }];

        let mpath = self.meta_file(col);
        if mpath.exists() {
            if let Ok(raw) = fs::read_to_string(&mpath) {
                if let Ok(val) = parse_json(&raw) {
                    if let Some(arr) = val.get("indexes").and_then(|v| v.as_array()) {
                        for item in arr {
                            let field = item.get("field").and_then(|v| v.as_str()).unwrap_or("");
                            if !field.is_empty() && field != "_id" {
                                let name = item
                                    .get("name")
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string())
                                    .unwrap_or_else(|| format!("{}_1", field.replace('.', "_")));
                                let unique = item
                                    .get("unique")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false);
                                indexes.push(IndexDef {
                                    name,
                                    field: field.to_string(),
                                    unique,
                                });
                            }
                        }
                    }
                }
            }
        }

        CollectionIndexState::build(indexes, docs)
    }

    fn save_collection_atomic(
        &self,
        col: &str,
        docs: &[Value],
        indexes: &[IndexDef],
    ) -> Result<(), DbError> {
        CollectionIndexState::validate_unique_constraints(indexes, docs)?;
        self.clean_orphan_tmp_files(col);

        let tmp_data = self.tmp_data_file(col);
        {
            let mut f = File::create(&tmp_data)
                .map_err(|e| DbError::Io(format!("Failed to create temp data file: {}", e)))?;
            for d in docs {
                let line = d.to_json();
                f.write_all(line.as_bytes())
                    .and_then(|_| f.write_all(b"\n"))
                    .map_err(|e| DbError::Io(format!("Failed writing data: {}", e)))?;
            }
            f.sync_all()
                .map_err(|e| DbError::Io(format!("fsync failed on data file: {}", e)))?;
        }
        fs::rename(&tmp_data, self.data_file(col))
            .map_err(|e| DbError::Io(format!("Atomic rename failed: {}", e)))?;

        let idx_arr: Vec<Value> = indexes
            .iter()
            .map(|i| {
                Value::Object(vec![
                    ("name".to_string(), Value::Str(i.name.clone())),
                    ("field".to_string(), Value::Str(i.field.clone())),
                    ("unique".to_string(), Value::Bool(i.unique)),
                ])
            })
            .collect();
        let meta_obj = Value::Object(vec![("indexes".to_string(), Value::Array(idx_arr))]);

        let tmp_meta = self.tmp_meta_file(col);
        {
            let mut mf = File::create(&tmp_meta)
                .map_err(|e| DbError::Io(format!("Failed to create temp index file: {}", e)))?;
            mf.write_all(meta_obj.to_json().as_bytes())
                .map_err(|e| DbError::Io(format!("Failed writing index metadata: {}", e)))?;
            mf.sync_all()
                .map_err(|e| DbError::Io(format!("fsync failed on index metadata: {}", e)))?;
        }
        fs::rename(&tmp_meta, self.meta_file(col))
            .map_err(|e| DbError::Io(format!("Atomic rename failed on index metadata: {}", e)))?;

        Ok(())
    }

    pub fn list_collections(&self) -> Result<Value, DbError> {
        let _guard = self.acquire_shared()?;
        let mut cols = Vec::new();
        if let Ok(rd) = fs::read_dir(&self.col_dir) {
            let mut names: Vec<String> = Vec::new();
            for entry in rd.flatten() {
                let fname = entry.file_name().to_string_lossy().into_owned();
                if let Some(stem) = fname.strip_suffix(".ndjson") {
                    if !stem.starts_with('.') {
                        names.push(stem.to_string());
                    }
                }
            }
            names.sort();
            for name in names {
                let dpath = self.data_file(&name);
                let bytes = fs::metadata(&dpath).map(|m| m.len() as i64).unwrap_or(0);
                let docs = self.load_docs_unlocked(&name)?;
                let meta = self.load_index_state_unlocked(&name, &docs);
                let idx_names: Vec<Value> = meta
                    .indexes
                    .iter()
                    .map(|i| {
                        Value::Object(vec![
                            ("name".to_string(), Value::Str(i.name.clone())),
                            ("field".to_string(), Value::Str(i.field.clone())),
                            ("unique".to_string(), Value::Bool(i.unique)),
                        ])
                    })
                    .collect();
                cols.push(Value::Object(vec![
                    ("name".to_string(), Value::Str(name)),
                    ("count".to_string(), Value::Int(docs.len() as i64)),
                    ("size_bytes".to_string(), Value::Int(bytes)),
                    ("indexes".to_string(), Value::Array(idx_names)),
                ]));
            }
        }
        Ok(Value::Object(vec![(
            "collections".to_string(),
            Value::Array(cols),
        )]))
    }

    pub fn insert_docs(&self, col: &str, mut new_docs: Vec<Value>) -> Result<Value, DbError> {
        Self::validate_collection_name(col)?;
        let _guard = self.acquire_exclusive()?;
        let mut docs = self.load_docs_unlocked(col)?;
        let meta = self.load_index_state_unlocked(col, &docs);

        let mut inserted_ids = Vec::with_capacity(new_docs.len());
        for d in &mut new_docs {
            if d.as_object().is_none() {
                return Err(DbError::BadRequest(
                    "Every document must be a JSON object".to_string(),
                ));
            }
            let id_val = match d.get("_id") {
                Some(v) if !matches!(v, Value::Null) => v.clone(),
                _ => {
                    let oid = Value::Str(generate_object_id());
                    d.insert_front("_id".to_string(), oid.clone());
                    oid
                }
            };
            inserted_ids.push(id_val);
            docs.push(d.clone());
        }

        self.save_collection_atomic(col, &docs, &meta.indexes)?;

        Ok(Value::Object(vec![
            (
                "inserted_count".to_string(),
                Value::Int(inserted_ids.len() as i64),
            ),
            ("inserted_ids".to_string(), Value::Array(inserted_ids)),
        ]))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn find_docs(
        &self,
        col: &str,
        filter: &Value,
        sort: Option<&Value>,
        projection: Option<&Value>,
        skip: usize,
        limit: usize,
        single: bool,
    ) -> Result<(String, usize, Value), DbError> {
        Self::validate_collection_name(col)?;
        let _guard = self.acquire_shared()?;
        let docs = self.load_docs_unlocked(col)?;
        let meta = self.load_index_state_unlocked(col, &docs);

        let (plan, candidates) = meta.plan_candidates(filter, docs.len());
        let examined = candidates.len();

        let mut matched: Vec<Value> = Vec::new();
        for row_idx in candidates {
            if let Some(d) = docs.get(row_idx) {
                if matches_filter(d, filter) {
                    matched.push(d.clone());
                    if single && sort.is_none() && skip == 0 {
                        break;
                    }
                }
            }
        }

        if let Some(s) = sort {
            sort_documents(&mut matched, s);
        }

        let total_matched = matched.len();
        let sliced: Vec<Value> = matched
            .into_iter()
            .skip(skip)
            .take(if single { 1 } else { limit })
            .map(|d| match projection {
                Some(p) => apply_projection(&d, p),
                None => d,
            })
            .collect();

        if single {
            let doc_or_null = sliced.into_iter().next().unwrap_or(Value::Null);
            Ok((
                plan,
                examined,
                Value::Object(vec![("document".to_string(), doc_or_null)]),
            ))
        } else {
            Ok((
                plan,
                examined,
                Value::Object(vec![
                    (
                        "total_matched".to_string(),
                        Value::Int(total_matched as i64),
                    ),
                    (
                        "returned_count".to_string(),
                        Value::Int(sliced.len() as i64),
                    ),
                    ("documents".to_string(), Value::Array(sliced)),
                ]),
            ))
        }
    }

    /// Force-executes a full collection scan (`COLLSCAN`), used by conformance tests
    /// to verify `IXSCAN == COLLSCAN` observational equivalence on arbitrary states.
    pub fn find_docs_force_collscan(
        &self,
        col: &str,
        filter: &Value,
        sort: Option<&Value>,
    ) -> Result<Vec<Value>, DbError> {
        Self::validate_collection_name(col)?;
        let _guard = self.acquire_shared()?;
        let docs = self.load_docs_unlocked(col)?;
        let mut matched: Vec<Value> = docs
            .into_iter()
            .filter(|d| matches_filter(d, filter))
            .collect();
        if let Some(s) = sort {
            sort_documents(&mut matched, s);
        }
        Ok(matched)
    }

    pub fn count_docs(&self, col: &str, filter: &Value) -> Result<(String, usize, Value), DbError> {
        Self::validate_collection_name(col)?;
        let _guard = self.acquire_shared()?;
        let docs = self.load_docs_unlocked(col)?;
        let meta = self.load_index_state_unlocked(col, &docs);

        let (plan, candidates) = meta.plan_candidates(filter, docs.len());
        let examined = candidates.len();
        let mut count = 0i64;
        for row_idx in candidates {
            if let Some(d) = docs.get(row_idx) {
                if matches_filter(d, filter) {
                    count += 1;
                }
            }
        }
        Ok((
            plan,
            examined,
            Value::Object(vec![("count".to_string(), Value::Int(count))]),
        ))
    }

    pub fn update_docs(
        &self,
        col: &str,
        filter: &Value,
        update: &Value,
        multi: bool,
        upsert: bool,
    ) -> Result<(String, usize, Value), DbError> {
        Self::validate_collection_name(col)?;
        let _guard = self.acquire_exclusive()?;
        let mut docs = self.load_docs_unlocked(col)?;
        let meta = self.load_index_state_unlocked(col, &docs);

        let (plan, candidates) = meta.plan_candidates(filter, docs.len());
        let examined = candidates.len();

        let mut matched_count = 0i64;
        let mut modified_count = 0i64;
        let mut upserted_id = Value::Null;

        for row_idx in candidates {
            if matches_filter(&docs[row_idx], filter) {
                matched_count += 1;
                if apply_update(&mut docs[row_idx], update).map_err(DbError::BadRequest)? {
                    modified_count += 1;
                }
                if !multi {
                    break;
                }
            }
        }

        if matched_count == 0 && upsert {
            let mut base_doc = Value::Object(Vec::new());
            if let Some(f_entries) = filter.as_object() {
                for (k, v) in f_entries {
                    let is_op = v
                        .as_object()
                        .is_some_and(|o| o.iter().any(|(ok, _)| ok.starts_with('$')));
                    if !k.starts_with('$') && !is_op {
                        base_doc.set_path(k, v.clone());
                    }
                }
            }
            let oid = match base_doc.get("_id") {
                Some(v) if !matches!(v, Value::Null) => v.clone(),
                _ => {
                    let id_v = Value::Str(generate_object_id());
                    base_doc.insert_front("_id".to_string(), id_v.clone());
                    id_v
                }
            };
            let _ = apply_update(&mut base_doc, update).map_err(DbError::BadRequest)?;
            base_doc.insert_front("_id".to_string(), oid.clone());
            docs.push(base_doc);
            upserted_id = oid;
        }

        if modified_count > 0 || !matches!(upserted_id, Value::Null) {
            self.save_collection_atomic(col, &docs, &meta.indexes)?;
        }

        Ok((
            plan,
            examined,
            Value::Object(vec![
                ("matched_count".to_string(), Value::Int(matched_count)),
                ("modified_count".to_string(), Value::Int(modified_count)),
                ("upserted_id".to_string(), upserted_id),
            ]),
        ))
    }

    pub fn delete_docs(
        &self,
        col: &str,
        filter: &Value,
        multi: bool,
    ) -> Result<(String, usize, Value), DbError> {
        Self::validate_collection_name(col)?;
        let _guard = self.acquire_exclusive()?;
        let mut docs = self.load_docs_unlocked(col)?;
        let meta = self.load_index_state_unlocked(col, &docs);

        let (plan, candidates) = meta.plan_candidates(filter, docs.len());
        let examined = candidates.len();

        let mut to_remove = BTreeSet::new();
        for row_idx in candidates {
            if matches_filter(&docs[row_idx], filter) {
                to_remove.insert(row_idx);
                if !multi {
                    break;
                }
            }
        }

        let deleted_count = to_remove.len() as i64;
        if deleted_count > 0 {
            let mut kept = Vec::with_capacity(docs.len() - to_remove.len());
            for (idx, d) in docs.into_iter().enumerate() {
                if !to_remove.contains(&idx) {
                    kept.push(d);
                }
            }
            docs = kept;
            self.save_collection_atomic(col, &docs, &meta.indexes)?;
        }

        Ok((
            plan,
            examined,
            Value::Object(vec![(
                "deleted_count".to_string(),
                Value::Int(deleted_count),
            )]),
        ))
    }

    pub fn aggregate_docs(
        &self,
        col: &str,
        pipeline: &[Value],
    ) -> Result<(String, usize, Value), DbError> {
        Self::validate_collection_name(col)?;
        let _guard = self.acquire_shared()?;
        let docs = self.load_docs_unlocked(col)?;
        let examined = docs.len();
        let out = run_aggregation(docs, pipeline).map_err(DbError::BadRequest)?;
        Ok((
            "PIPELINE".to_string(),
            examined,
            Value::Object(vec![
                ("returned_count".to_string(), Value::Int(out.len() as i64)),
                ("documents".to_string(), Value::Array(out)),
            ]),
        ))
    }

    pub fn create_index(&self, col: &str, field: &str, unique: bool) -> Result<Value, DbError> {
        Self::validate_collection_name(col)?;
        if field.is_empty() || field.starts_with('$') {
            return Err(DbError::BadRequest("Invalid index field path".to_string()));
        }
        let _guard = self.acquire_exclusive()?;
        let docs = self.load_docs_unlocked(col)?;
        let mut meta = self.load_index_state_unlocked(col, &docs);

        let idx_name = if field == "_id" {
            "_id_".to_string()
        } else {
            format!("{}_1", field.replace('.', "_"))
        };

        if let Some(existing) = meta.indexes.iter_mut().find(|i| i.field == field) {
            if field != "_id" {
                existing.unique = unique;
            }
        } else {
            meta.indexes.push(IndexDef {
                name: idx_name.clone(),
                field: field.to_string(),
                unique,
            });
        }

        self.save_collection_atomic(col, &docs, &meta.indexes)?;

        Ok(Value::Object(vec![
            ("index_name".to_string(), Value::Str(idx_name)),
            ("field".to_string(), Value::Str(field.to_string())),
            ("unique".to_string(), Value::Bool(unique)),
        ]))
    }

    pub fn drop_index(&self, col: &str, field_or_name: &str) -> Result<Value, DbError> {
        Self::validate_collection_name(col)?;
        if field_or_name == "_id" || field_or_name == "_id_" {
            return Err(DbError::BadRequest(
                "Cannot drop primary _id index".to_string(),
            ));
        }
        let _guard = self.acquire_exclusive()?;
        let docs = self.load_docs_unlocked(col)?;
        let mut meta = self.load_index_state_unlocked(col, &docs);
        let before = meta.indexes.len();
        meta.indexes
            .retain(|i| i.field != field_or_name && i.name != field_or_name);
        let dropped = before != meta.indexes.len();
        if dropped {
            self.save_collection_atomic(col, &docs, &meta.indexes)?;
        }
        Ok(Value::Object(vec![(
            "dropped".to_string(),
            Value::Bool(dropped),
        )]))
    }

    pub fn drop_collection(&self, col: &str) -> Result<Value, DbError> {
        Self::validate_collection_name(col)?;
        let _guard = self.acquire_exclusive()?;
        self.clean_orphan_tmp_files(col);
        let dpath = self.data_file(col);
        let mpath = self.meta_file(col);
        let mut dropped = false;
        if dpath.exists() {
            let _ = fs::remove_file(&dpath);
            dropped = true;
        }
        if mpath.exists() {
            let _ = fs::remove_file(&mpath);
        }
        Ok(Value::Object(vec![(
            "dropped".to_string(),
            Value::Bool(dropped),
        )]))
    }
}
