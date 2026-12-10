//! Crash-safe multi-process storage engine.
//!
//! Formally specified in `formal/RustDocStorage.tla`:
//! - Reader transactions acquire `flock(LOCK_SH)`.
//! - Writer & DDL transactions acquire `flock(LOCK_EX)`, validate unique constraints
//!   in memory before touching committed files, write staging `.tmp` files, invoke
//!   `sync_all()` (`fsync`), and perform atomic POSIX `rename()`.
//! - Orphan `.tmp` files left by crashed workers never affect reads
//!   and are cleaned on subsequent exclusive transactions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::index::{
    extract_unique_ordered_keys, load_index_defs_from_meta, CandidateSource, CollectionIndexState,
    DiskIndexData, DiskIndexReader, FileFingerprint, IndexDef, QueryPlan, RowSpan,
};
use crate::json::{parse_json, Value, MAX_JSON_DEPTH};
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
const FAST_PATH_MAX_CANDIDATES: usize = 64;
const READ_BATCH_SIZE: usize = 256;

pub struct FileLockGuard {
    file: File,
}

impl FileLockGuard {
    fn acquire(lock_path: &Path, exclusive: bool) -> Result<Self, DbError> {
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let file = opts
            .open(lock_path)
            .map_err(|e| DbError::Io(format!("Failed to open lock file: {}", e)))?;
        #[cfg(unix)]
        {
            if let Ok(meta) = file.metadata() {
                if (meta.permissions().mode() & 0o077) != 0 {
                    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
                }
            }
        }
        let op = if exclusive { LOCK_EX } else { LOCK_SH };
        loop {
            let rc = unsafe { flock(file.as_raw_fd(), op) };
            if rc == 0 {
                break;
            }
            let os_err = std::io::Error::last_os_error();
            if os_err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            let raw_no = os_err.raw_os_error().unwrap_or(0);
            if !matches!(raw_no, 37 | 38 | 95) {
                return Err(DbError::Io(format!(
                    "Failed to acquire flock on database: {}",
                    os_err
                )));
            }
            break;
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

enum ReadIndexHandle {
    Reader(DiskIndexReader),
    InMemory(DiskIndexData),
}

impl ReadIndexHandle {
    fn doc_count(&self) -> usize {
        match self {
            ReadIndexHandle::Reader(r) => r.doc_count(),
            ReadIndexHandle::InMemory(d) => d.rows.len(),
        }
    }

    fn rows(&self) -> &[RowSpan] {
        match self {
            ReadIndexHandle::Reader(r) => r.rows(),
            ReadIndexHandle::InMemory(d) => &d.rows,
        }
    }

    fn plan_query(&self, filter: &Value, sort: Option<&Value>) -> QueryPlan {
        match self {
            ReadIndexHandle::Reader(r) => r.plan_query(filter, sort),
            ReadIndexHandle::InMemory(d) => d.plan_query(filter, sort),
        }
    }
}

enum RowEdit<'a> {
    Replace(&'a [u8]),
    Delete,
}

pub struct DbEngine {
    data_dir: PathBuf,
    col_dir: PathBuf,
    auth_lock_path: PathBuf,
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
        let auth_lock_path = data_dir.join(".auth.lock");
        Ok(Self {
            data_dir,
            col_dir,
            auth_lock_path,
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

    fn idx_dat_file(&self, col: &str) -> PathBuf {
        self.col_dir.join(format!("{}.idx.dat", col))
    }

    fn tmp_data_file(&self, col: &str) -> PathBuf {
        self.col_dir.join(format!(".{}.ndjson.tmp", col))
    }

    fn tmp_meta_file(&self, col: &str) -> PathBuf {
        self.col_dir.join(format!(".{}.idx.json.tmp", col))
    }

    fn tmp_idx_dat_file(&self, col: &str) -> PathBuf {
        self.col_dir.join(format!(".{}.idx.dat.tmp", col))
    }

    fn collection_lock_path(&self, col: &str) -> PathBuf {
        self.col_dir.join(format!(".{}.lock", col))
    }

    pub fn acquire_shared(&self) -> Result<FileLockGuard, DbError> {
        FileLockGuard::acquire(&self.auth_lock_path, false)
    }

    pub fn acquire_exclusive(&self) -> Result<FileLockGuard, DbError> {
        FileLockGuard::acquire(&self.auth_lock_path, true)
    }

    pub fn acquire_collection_shared(&self, col: &str) -> Result<FileLockGuard, DbError> {
        Self::validate_collection_name(col)?;
        FileLockGuard::acquire(&self.collection_lock_path(col), false)
    }

    pub fn acquire_collection_exclusive(&self, col: &str) -> Result<FileLockGuard, DbError> {
        Self::validate_collection_name(col)?;
        FileLockGuard::acquire(&self.collection_lock_path(col), true)
    }

    /// Cleans any orphan `.tmp` staging files left behind by crashed processes.
    /// Must only be invoked while holding `LOCK_EX`.
    fn clean_orphan_tmp_files(&self, col: &str) {
        for p in [
            self.tmp_data_file(col),
            self.tmp_meta_file(col),
            self.tmp_idx_dat_file(col),
        ] {
            if p.exists() {
                let _ = fs::remove_file(p);
            }
        }
    }

    fn load_docs_unlocked(&self, col: &str) -> Result<Vec<Value>, DbError> {
        let path = self.data_file(col);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let file = File::open(&path).map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut docs = Vec::new();
        let mut line = String::with_capacity(512);
        let mut line_no = 0usize;
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| DbError::Io(format!("Line {} IO error: {}", line_no + 1, e)))?;
            if n == 0 {
                break;
            }
            line_no += 1;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val = parse_json(trimmed)
                .map_err(|e| DbError::Io(format!("Corrupt record at line {}: {}", line_no, e)))?;
            docs.push(val);
        }
        Ok(docs)
    }

    fn load_index_defs_unlocked(&self, col: &str) -> Vec<IndexDef> {
        load_index_defs_from_meta(&self.meta_file(col))
    }

    fn write_meta_atomic(&self, col: &str, indexes: &[IndexDef]) -> Result<(), DbError> {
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
        let mut meta_json = String::with_capacity(256);
        meta_obj.write_json_into(&mut meta_json);

        let tmp_meta = self.tmp_meta_file(col);
        {
            let mut opts = OpenOptions::new();
            opts.create(true).truncate(true).write(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let mut mf = opts
                .open(&tmp_meta)
                .map_err(|e| DbError::Io(format!("Failed to create temp index file: {}", e)))?;
            #[cfg(unix)]
            {
                let _ = mf.set_permissions(fs::Permissions::from_mode(0o600));
            }
            mf.write_all(meta_json.as_bytes())
                .map_err(|e| DbError::Io(format!("Failed writing index metadata: {}", e)))?;
            mf.sync_all()
                .map_err(|e| DbError::Io(format!("fsync failed on index metadata: {}", e)))?;
        }
        let mpath = self.meta_file(col);
        fs::rename(&tmp_meta, &mpath)
            .map_err(|e| DbError::Io(format!("Atomic rename failed on index metadata: {}", e)))?;
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&mpath, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn save_collection_atomic(
        &self,
        col: &str,
        docs: &[Value],
        indexes: &[IndexDef],
    ) -> Result<(), DbError> {
        for d in docs {
            d.validate_depth(MAX_JSON_DEPTH)
                .map_err(DbError::BadRequest)?;
        }
        CollectionIndexState::validate_unique_constraints(indexes, docs)?;
        self.clean_orphan_tmp_files(col);

        let tmp_data = self.tmp_data_file(col);
        let mut row_spans = Vec::with_capacity(docs.len());
        {
            let f = File::create(&tmp_data)
                .map_err(|e| DbError::Io(format!("Failed to create temp data file: {}", e)))?;
            #[cfg(unix)]
            {
                let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
            }
            let mut bw = BufWriter::with_capacity(64 * 1024, f);
            let mut line_buf = String::with_capacity(256);
            let mut offset: u64 = 0;
            for d in docs {
                line_buf.clear();
                d.write_json_into(&mut line_buf);
                let json_len = u32::try_from(line_buf.len())
                    .map_err(|_| DbError::BadRequest("Document too large".to_string()))?;
                bw.write_all(line_buf.as_bytes())
                    .and_then(|_| bw.write_all(b"\n"))
                    .map_err(|e| DbError::Io(format!("Failed writing data: {}", e)))?;
                let raw_len = json_len
                    .checked_add(1)
                    .ok_or_else(|| DbError::BadRequest("Document too large".to_string()))?;
                row_spans.push(RowSpan {
                    offset,
                    json_len,
                    raw_len,
                });
                offset += raw_len as u64;
            }
            bw.flush()
                .map_err(|e| DbError::Io(format!("Failed flushing data: {}", e)))?;
            let f = bw
                .into_inner()
                .map_err(|e| DbError::Io(format!("Failed finishing temp data file: {}", e)))?;
            f.sync_all()
                .map_err(|e| DbError::Io(format!("fsync failed on data file: {}", e)))?;
        }
        let dpath = self.data_file(col);
        fs::rename(&tmp_data, &dpath)
            .map_err(|e| DbError::Io(format!("Atomic rename failed: {}", e)))?;
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&dpath, fs::Permissions::from_mode(0o600));
        }

        self.write_meta_atomic(col, indexes)?;

        let mpath = self.meta_file(col);
        let xpath = self.idx_dat_file(col);
        let tmp_xpath = self.tmp_idx_dat_file(col);
        if let (Ok(data_fp), Ok(meta_fp)) = (
            FileFingerprint::for_data_file(&dpath),
            FileFingerprint::for_meta_file(&mpath),
        ) {
            let idx_data = DiskIndexData::build_from_docs_and_spans(
                row_spans,
                docs,
                indexes.to_vec(),
                data_fp,
                meta_fp,
            );
            if idx_data.write_atomic(&tmp_xpath, &xpath).is_err() {
                let _ = fs::remove_file(&tmp_xpath);
                let _ = fs::remove_file(&xpath);
            }
        }

        Ok(())
    }

    fn ensure_disk_index_for_read(
        &self,
        col: &str,
        mut col_guard: FileLockGuard,
    ) -> Result<(FileLockGuard, Option<ReadIndexHandle>), DbError> {
        let dpath = self.data_file(col);
        let mpath = self.meta_file(col);
        let xpath = self.idx_dat_file(col);
        let tmp_xpath = self.tmp_idx_dat_file(col);

        for attempt in 0..2 {
            if !dpath.exists() {
                return Ok((col_guard, None));
            }
            if let Ok(reader) = DiskIndexReader::open_verified(&dpath, &mpath, &xpath) {
                return Ok((col_guard, Some(ReadIndexHandle::Reader(reader))));
            }

            // Upgrade SH -> EX safely by dropping SH first, then re-verifying under EX
            drop(col_guard);
            let ex_guard = self.acquire_collection_exclusive(col)?;
            if !dpath.exists() {
                drop(ex_guard);
                let sh_guard = self.acquire_collection_shared(col)?;
                if !dpath.exists() {
                    return Ok((sh_guard, None));
                }
                col_guard = sh_guard;
                continue;
            }

            let saved_ok = if DiskIndexReader::open_verified(&dpath, &mpath, &xpath).is_ok() {
                true
            } else {
                let data = DiskIndexData::build_from_files(&dpath, &mpath)?;
                let res = data.write_atomic(&tmp_xpath, &xpath);
                if res.is_err() {
                    let _ = fs::remove_file(&tmp_xpath);
                }
                res.is_ok()
            };

            drop(ex_guard);
            let sh_guard = self.acquire_collection_shared(col)?;
            if !dpath.exists() {
                return Ok((sh_guard, None));
            }
            if saved_ok {
                if let Ok(reader) = DiskIndexReader::open_verified(&dpath, &mpath, &xpath) {
                    return Ok((sh_guard, Some(ReadIndexHandle::Reader(reader))));
                }
            }
            if !saved_ok || attempt == 1 {
                let data = DiskIndexData::build_from_files(&dpath, &mpath)?;
                return Ok((sh_guard, Some(ReadIndexHandle::InMemory(data))));
            }
            col_guard = sh_guard;
        }

        unreachable!()
    }

    fn read_rows_by_indices(
        data_path: &Path,
        all_rows: &[RowSpan],
        indices: &[usize],
    ) -> Result<Vec<Value>, DbError> {
        if indices.is_empty() {
            return Ok(Vec::new());
        }
        let mut ordered: Vec<(usize, u64, u32)> = Vec::with_capacity(indices.len());
        for (out_pos, &row_idx) in indices.iter().enumerate() {
            let span = all_rows
                .get(row_idx)
                .ok_or_else(|| DbError::Io(format!("Row index {} out of bounds", row_idx)))?;
            ordered.push((out_pos, span.offset, span.json_len));
        }
        if !ordered.windows(2).all(|w| w[0].1 <= w[1].1) {
            ordered.sort_unstable_by_key(|x| x.1);
        }

        let mut out: Vec<Option<Value>> = vec![None; indices.len()];
        let mut file =
            File::open(data_path).map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
        let mut buf: Vec<u8> = Vec::with_capacity(1024);

        let mut i = 0usize;
        while i < ordered.len() {
            let chunk_start = ordered[i].1;
            let mut chunk_end = chunk_start + ordered[i].2 as u64;
            let mut j = i + 1;
            while j < ordered.len() {
                let next_start = ordered[j].1;
                let next_end = next_start + ordered[j].2 as u64;
                if next_start >= chunk_end
                    && next_start - chunk_end <= 4096
                    && next_end - chunk_start <= 256 * 1024
                {
                    chunk_end = next_end;
                    j += 1;
                } else {
                    break;
                }
            }

            let chunk_len = (chunk_end - chunk_start) as usize;
            buf.resize(chunk_len, 0);
            file.seek(SeekFrom::Start(chunk_start))
                .map_err(|e| DbError::Io(format!("Seek error: {}", e)))?;
            file.read_exact(&mut buf)
                .map_err(|e| DbError::Io(format!("Seek read error: {}", e)))?;

            for &(out_pos, off, json_len) in &ordered[i..j] {
                let rel = (off - chunk_start) as usize;
                let slice = &buf[rel..rel + json_len as usize];
                let s = std::str::from_utf8(slice)
                    .map_err(|e| DbError::Io(format!("Corrupt UTF-8 record: {}", e)))?;
                let val = parse_json(s)
                    .map_err(|e| DbError::Io(format!("Corrupt JSON record: {}", e)))?;
                out[out_pos] = Some(val);
            }

            i = j;
        }

        Ok(out.into_iter().map(|v| v.unwrap()).collect())
    }

    fn read_single_row_with_file(
        file: &mut File,
        buf: &mut Vec<u8>,
        span: RowSpan,
    ) -> Result<Value, DbError> {
        let len = span.json_len as usize;
        buf.resize(len, 0);
        file.seek(SeekFrom::Start(span.offset))
            .map_err(|e| DbError::Io(format!("Seek error: {}", e)))?;
        file.read_exact(buf)
            .map_err(|e| DbError::Io(format!("Seek read error: {}", e)))?;
        let s = std::str::from_utf8(buf)
            .map_err(|e| DbError::Io(format!("Corrupt UTF-8 record: {}", e)))?;
        parse_json(s).map_err(|e| DbError::Io(format!("Corrupt JSON record: {}", e)))
    }

    fn validate_batch_unique_against_reader(
        dpath: &Path,
        reader: &DiskIndexReader,
        docs: &[Value],
        excluded_rows: Option<&BTreeSet<usize>>,
        row_ids_for_docs: Option<&[usize]>,
    ) -> Result<(), DbError> {
        for idx_def in reader.index_defs().iter().filter(|d| d.unique) {
            let mut batch_seen: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
            let sec_opt = reader.load_section(&idx_def.field)?;
            for (i, doc) in docs.iter().enumerate() {
                let doc_tag = row_ids_for_docs.map(|r| r[i]).unwrap_or(i);
                for k in extract_unique_ordered_keys(doc, &idx_def.field) {
                    if let Some(&prev_tag) = batch_seen.get(&k) {
                        if prev_tag != doc_tag {
                            return Err(DbError::DuplicateKey(format!(
                                "E11000 duplicate key error collection index: {} dup key on field '{}'",
                                idx_def.name, idx_def.field
                            )));
                        }
                    } else {
                        batch_seen.insert(k.clone(), doc_tag);
                    }

                    if let Some(sec) = sec_opt.as_ref() {
                        if let Some(plist) = sec.entries.get(&k) {
                            let remaining: Vec<usize> = plist
                                .iter()
                                .map(|&r| r as usize)
                                .filter(|r| !excluded_rows.is_some_and(|ex| ex.contains(r)))
                                .collect();
                            if !remaining.is_empty() {
                                if k.first() != Some(&0x04) {
                                    return Err(DbError::DuplicateKey(format!(
                                        "E11000 duplicate key error collection index: {} dup key on field '{}'",
                                        idx_def.name, idx_def.field
                                    )));
                                }
                                let existing_docs =
                                    Self::read_rows_by_indices(dpath, reader.rows(), &remaining)?;
                                for edoc in existing_docs {
                                    if extract_unique_ordered_keys(&edoc, &idx_def.field)
                                        .contains(&k)
                                    {
                                        return Err(DbError::DuplicateKey(format!(
                                            "E11000 duplicate key error collection index: {} dup key on field '{}'",
                                            idx_def.name, idx_def.field
                                        )));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn append_docs_atomic(
        &self,
        col: &str,
        reader: DiskIndexReader,
        new_docs: &[Value],
    ) -> Result<(), DbError> {
        let dpath = self.data_file(col);
        let tmp_data = self.tmp_data_file(col);
        let xpath = self.idx_dat_file(col);
        let tmp_xpath = self.tmp_idx_dat_file(col);

        let existing_len = fs::metadata(&dpath).map(|m| m.len()).unwrap_or(0);
        let mut added_nl = false;
        let mut new_spans = Vec::with_capacity(new_docs.len());

        {
            let mut src =
                File::open(&dpath).map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
            let mut opts = OpenOptions::new();
            opts.create(true).truncate(true).write(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let tmp_f = opts
                .open(&tmp_data)
                .map_err(|e| DbError::Io(format!("Failed to create temp data file: {}", e)))?;
            #[cfg(unix)]
            {
                let _ = tmp_f.set_permissions(fs::Permissions::from_mode(0o600));
            }
            let mut bw = BufWriter::with_capacity(64 * 1024, tmp_f);
            std::io::copy(&mut src, &mut bw)
                .map_err(|e| DbError::Io(format!("Failed copying data file: {}", e)))?;

            if existing_len > 0 {
                src.seek(SeekFrom::Start(existing_len - 1))
                    .map_err(|e| DbError::Io(format!("Seek error: {}", e)))?;
                let mut last_b = [0u8; 1];
                src.read_exact(&mut last_b)
                    .map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
                if last_b[0] != b'\n' {
                    bw.write_all(b"\n")
                        .map_err(|e| DbError::Io(format!("Write error: {}", e)))?;
                    added_nl = true;
                }
            }

            let mut cur_offset = existing_len + u64::from(added_nl);
            let mut line_buf = String::with_capacity(256);
            for d in new_docs {
                line_buf.clear();
                d.write_json_into(&mut line_buf);
                let json_len = u32::try_from(line_buf.len())
                    .map_err(|_| DbError::BadRequest("Document too large".to_string()))?;
                bw.write_all(line_buf.as_bytes())
                    .and_then(|_| bw.write_all(b"\n"))
                    .map_err(|e| DbError::Io(format!("Failed writing data: {}", e)))?;
                let raw_len = json_len
                    .checked_add(1)
                    .ok_or_else(|| DbError::BadRequest("Document too large".to_string()))?;
                new_spans.push(RowSpan {
                    offset: cur_offset,
                    json_len,
                    raw_len,
                });
                cur_offset += raw_len as u64;
            }
            bw.flush()
                .map_err(|e| DbError::Io(format!("Failed flushing data: {}", e)))?;
            let f = bw
                .into_inner()
                .map_err(|e| DbError::Io(format!("Failed finishing temp data file: {}", e)))?;
            f.sync_all()
                .map_err(|e| DbError::Io(format!("fsync failed on data file: {}", e)))?;
        }

        fs::rename(&tmp_data, &dpath)
            .map_err(|e| DbError::Io(format!("Atomic rename failed: {}", e)))?;
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&dpath, fs::Permissions::from_mode(0o600));
        }

        if let Ok(mut idx_data) = reader.into_data() {
            if added_nl {
                if let Some(last_row) = idx_data.rows.last_mut() {
                    if last_row.offset + last_row.raw_len as u64 == existing_len {
                        last_row.raw_len = last_row.raw_len.saturating_add(1);
                    }
                }
            }
            if let Ok(new_data_fp) = FileFingerprint::for_data_file(&dpath) {
                if idx_data
                    .append_rows(new_spans, new_docs, new_data_fp)
                    .is_ok()
                {
                    if idx_data.write_atomic(&tmp_xpath, &xpath).is_err() {
                        let _ = fs::remove_file(&tmp_xpath);
                        let _ = fs::remove_file(&xpath);
                    }
                    return Ok(());
                }
            }
        }
        let _ = fs::remove_file(&xpath);
        Ok(())
    }

    fn rewrite_ndjson_with_edits(
        &self,
        col: &str,
        old_rows: &[RowSpan],
        edits: &BTreeMap<usize, RowEdit<'_>>,
    ) -> Result<Vec<RowSpan>, DbError> {
        let dpath = self.data_file(col);
        let tmp_data = self.tmp_data_file(col);
        let mut new_spans = Vec::with_capacity(old_rows.len());

        {
            let mut src =
                File::open(&dpath).map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
            let mut opts = OpenOptions::new();
            opts.create(true).truncate(true).write(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let tmp_f = opts
                .open(&tmp_data)
                .map_err(|e| DbError::Io(format!("Failed to create temp data file: {}", e)))?;
            #[cfg(unix)]
            {
                let _ = tmp_f.set_permissions(fs::Permissions::from_mode(0o600));
            }
            let mut bw = BufWriter::with_capacity(64 * 1024, tmp_f);
            let mut out_offset: u64 = 0;

            let mut i = 0usize;
            while i < old_rows.len() {
                if let Some(edit) = edits.get(&i) {
                    match edit {
                        RowEdit::Replace(bytes) => {
                            let json_len = u32::try_from(bytes.len()).map_err(|_| {
                                DbError::BadRequest("Document too large".to_string())
                            })?;
                            bw.write_all(bytes)
                                .and_then(|_| bw.write_all(b"\n"))
                                .map_err(|e| {
                                    DbError::Io(format!("Failed writing updated row: {}", e))
                                })?;
                            let raw_len = json_len.checked_add(1).ok_or_else(|| {
                                DbError::BadRequest("Document too large".to_string())
                            })?;
                            new_spans.push(RowSpan {
                                offset: out_offset,
                                json_len,
                                raw_len,
                            });
                            out_offset += raw_len as u64;
                        }
                        RowEdit::Delete => {}
                    }
                    i += 1;
                    continue;
                }

                // Coalesce contiguous untouched rows
                let start = i;
                let mut end = i + 1;
                while end < old_rows.len() && !edits.contains_key(&end) {
                    end += 1;
                }

                let mut canonical = true;
                for k in start..end {
                    if old_rows[k].raw_len != old_rows[k].json_len + 1 {
                        canonical = false;
                        break;
                    }
                    if k + 1 < end
                        && old_rows[k + 1].offset != old_rows[k].offset + old_rows[k].raw_len as u64
                    {
                        canonical = false;
                        break;
                    }
                }
                if canonical && end == old_rows.len() {
                    let last = old_rows[end - 1];
                    src.seek(SeekFrom::Start(last.offset + last.json_len as u64))
                        .map_err(|e| DbError::Io(format!("Seek error: {}", e)))?;
                    let mut b = [0u8; 1];
                    if src.read_exact(&mut b).is_err() || b[0] != b'\n' {
                        canonical = false;
                    }
                }

                if canonical {
                    let copy_start = old_rows[start].offset;
                    let copy_end = old_rows[end - 1].offset + old_rows[end - 1].raw_len as u64;
                    let copy_len = copy_end - copy_start;
                    src.seek(SeekFrom::Start(copy_start))
                        .map_err(|e| DbError::Io(format!("Seek error: {}", e)))?;
                    std::io::copy(&mut (&mut src).take(copy_len), &mut bw)
                        .map_err(|e| DbError::Io(format!("Copy error: {}", e)))?;
                    for row in &old_rows[start..end] {
                        new_spans.push(RowSpan {
                            offset: out_offset,
                            json_len: row.json_len,
                            raw_len: row.raw_len,
                        });
                        out_offset += row.raw_len as u64;
                    }
                } else {
                    for row in &old_rows[start..end] {
                        src.seek(SeekFrom::Start(row.offset))
                            .map_err(|e| DbError::Io(format!("Seek error: {}", e)))?;
                        std::io::copy(&mut (&mut src).take(row.json_len as u64), &mut bw)
                            .map_err(|e| DbError::Io(format!("Copy error: {}", e)))?;
                        bw.write_all(b"\n")
                            .map_err(|e| DbError::Io(format!("Write error: {}", e)))?;
                        let raw_len = row.json_len + 1;
                        new_spans.push(RowSpan {
                            offset: out_offset,
                            json_len: row.json_len,
                            raw_len,
                        });
                        out_offset += raw_len as u64;
                    }
                }

                i = end;
            }

            bw.flush()
                .map_err(|e| DbError::Io(format!("Failed flushing data: {}", e)))?;
            let f = bw
                .into_inner()
                .map_err(|e| DbError::Io(format!("Failed finishing temp data file: {}", e)))?;
            f.sync_all()
                .map_err(|e| DbError::Io(format!("fsync failed on data file: {}", e)))?;
        }

        fs::rename(&tmp_data, &dpath)
            .map_err(|e| DbError::Io(format!("Atomic rename failed: {}", e)))?;
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&dpath, fs::Permissions::from_mode(0o600));
        }

        Ok(new_spans)
    }

    pub fn list_collections(&self) -> Result<Value, DbError> {
        let mut cols = Vec::new();
        if let Ok(rd) = fs::read_dir(&self.col_dir) {
            let mut names: Vec<String> = Vec::new();
            for entry in rd.flatten() {
                let fname = entry.file_name().to_string_lossy().into_owned();
                if let Some(stem) = fname.strip_suffix(".ndjson") {
                    if Self::validate_collection_name(stem).is_ok() {
                        names.push(stem.to_string());
                    }
                }
            }
            names.sort();
            for name in names {
                let _col_guard = self.acquire_collection_shared(&name)?;
                let dpath = self.data_file(&name);
                if !dpath.exists() {
                    continue;
                }
                let mpath = self.meta_file(&name);
                let xpath = self.idx_dat_file(&name);
                let bytes = fs::metadata(&dpath).map(|m| m.len() as i64).unwrap_or(0);

                let count =
                    if let Ok(reader) = DiskIndexReader::open_verified(&dpath, &mpath, &xpath) {
                        reader.doc_count() as i64
                    } else if dpath.exists() {
                        let f = File::open(&dpath)
                            .map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
                        let mut br = BufReader::with_capacity(64 * 1024, f);
                        let mut buf: Vec<u8> = Vec::with_capacity(512);
                        let mut cnt = 0i64;
                        loop {
                            buf.clear();
                            let n = br
                                .read_until(b'\n', &mut buf)
                                .map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
                            if n == 0 {
                                break;
                            }
                            if buf.iter().any(|b| !b.is_ascii_whitespace()) {
                                cnt += 1;
                            }
                        }
                        cnt
                    } else {
                        0
                    };

                let indexes = self.load_index_defs_unlocked(&name);
                let idx_names: Vec<Value> = indexes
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
                    ("count".to_string(), Value::Int(count)),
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
        let mut inserted_ids = Vec::with_capacity(new_docs.len());
        for d in &mut new_docs {
            if d.as_object().is_none() {
                return Err(DbError::BadRequest(
                    "Every document must be a JSON object".to_string(),
                ));
            }
            d.validate_depth(MAX_JSON_DEPTH)
                .map_err(DbError::BadRequest)?;
            let id_val = match d.get("_id") {
                Some(v) if !matches!(v, Value::Null) => v.clone(),
                _ => {
                    let oid = Value::Str(generate_object_id());
                    d.insert_front("_id".to_string(), oid.clone());
                    oid
                }
            };
            inserted_ids.push(id_val);
        }

        let _guard = self.acquire_collection_exclusive(col)?;
        let dpath = self.data_file(col);
        let mpath = self.meta_file(col);
        let xpath = self.idx_dat_file(col);
        let tmp_xpath = self.tmp_idx_dat_file(col);

        if dpath.exists() {
            if new_docs.is_empty() {
                return Ok(Value::Object(vec![
                    ("inserted_count".to_string(), Value::Int(0)),
                    ("inserted_ids".to_string(), Value::Array(Vec::new())),
                ]));
            }

            let reader_opt = match DiskIndexReader::open_verified(&dpath, &mpath, &xpath) {
                Ok(r) => Some(r),
                Err(_) => {
                    let data = DiskIndexData::build_from_files(&dpath, &mpath)?;
                    if data.write_atomic(&tmp_xpath, &xpath).is_ok() {
                        DiskIndexReader::open_verified(&dpath, &mpath, &xpath).ok()
                    } else {
                        let _ = fs::remove_file(&tmp_xpath);
                        None
                    }
                }
            };

            if let Some(reader) = reader_opt {
                Self::validate_batch_unique_against_reader(&dpath, &reader, &new_docs, None, None)?;
                self.clean_orphan_tmp_files(col);
                self.append_docs_atomic(col, reader, &new_docs)?;
                return Ok(Value::Object(vec![
                    (
                        "inserted_count".to_string(),
                        Value::Int(inserted_ids.len() as i64),
                    ),
                    ("inserted_ids".to_string(), Value::Array(inserted_ids)),
                ]));
            }

            let mut docs = self.load_docs_unlocked(col)?;
            let indexes = self.load_index_defs_unlocked(col);
            docs.extend(new_docs);
            self.save_collection_atomic(col, &docs, &indexes)?;
        } else {
            let indexes = self.load_index_defs_unlocked(col);
            self.save_collection_atomic(col, &new_docs, &indexes)?;
        }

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
        let col_guard = self.acquire_collection_shared(col)?;
        let (_col_guard, handle_opt) = self.ensure_disk_index_for_read(col, col_guard)?;
        let dpath = self.data_file(col);

        let Some(handle) = handle_opt else {
            let empty_data = DiskIndexData::empty_for_defs(self.load_index_defs_unlocked(col));
            let plan = empty_data.plan_query(filter, sort);
            if single {
                return Ok((
                    plan.plan_name,
                    0,
                    Value::Object(vec![("document".to_string(), Value::Null)]),
                ));
            }
            return Ok((
                plan.plan_name,
                0,
                Value::Object(vec![
                    ("total_matched".to_string(), Value::Int(0)),
                    ("returned_count".to_string(), Value::Int(0)),
                    ("documents".to_string(), Value::Array(Vec::new())),
                ]),
            ));
        };

        let is_empty_filter = filter.as_object().is_none_or(|e| e.is_empty());
        let has_effective_sort = sort
            .and_then(|s| s.as_object())
            .is_some_and(|e| !e.is_empty());
        let take = if single { 1 } else { limit };

        if is_empty_filter && !has_effective_sort {
            let total_matched = handle.doc_count();
            let end = skip.saturating_add(take).min(total_matched);
            let slice_indices: Vec<usize> = if skip < end {
                (skip..end).collect()
            } else {
                Vec::new()
            };
            let docs = Self::read_rows_by_indices(&dpath, handle.rows(), &slice_indices)?;
            let examined = docs.len();
            let sliced: Vec<Value> = docs
                .into_iter()
                .map(|d| match projection {
                    Some(p) => apply_projection(&d, p),
                    None => d,
                })
                .collect();
            return Self::format_find_output(
                "COLLSCAN".to_string(),
                examined,
                total_matched,
                sliced,
                single,
            );
        }

        let plan = handle.plan_query(filter, sort);
        match plan.source {
            CandidateSource::RowList {
                rows,
                exact_match,
                already_sorted,
            } => {
                if exact_match && (already_sorted || !has_effective_sort) {
                    let total_matched = rows.len();
                    let end = skip.saturating_add(take).min(total_matched);
                    let slice_rows = if skip < end { &rows[skip..end] } else { &[] };
                    let docs = Self::read_rows_by_indices(&dpath, handle.rows(), slice_rows)?;
                    let sliced: Vec<Value> = docs
                        .into_iter()
                        .map(|d| match projection {
                            Some(p) => apply_projection(&d, p),
                            None => d,
                        })
                        .collect();
                    return Self::format_find_output(
                        plan.plan_name,
                        rows.len(),
                        total_matched,
                        sliced,
                        single,
                    );
                }

                if already_sorted || !has_effective_sort {
                    if single && skip == 0 {
                        let mut file = File::open(&dpath)
                            .map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
                        let mut buf = Vec::with_capacity(512);
                        let all_rows = handle.rows();
                        let mut examined = 0usize;
                        for &row_idx in &rows {
                            let span = *all_rows.get(row_idx).ok_or_else(|| {
                                DbError::Io(format!("Row index {} out of bounds", row_idx))
                            })?;
                            examined += 1;
                            let d = Self::read_single_row_with_file(&mut file, &mut buf, span)?;
                            if exact_match || matches_filter(&d, filter) {
                                let proj = match projection {
                                    Some(p) => apply_projection(&d, p),
                                    None => d,
                                };
                                return Self::format_find_output(
                                    plan.plan_name,
                                    examined,
                                    1,
                                    vec![proj],
                                    true,
                                );
                            }
                        }
                        return Self::format_find_output(
                            plan.plan_name,
                            examined,
                            0,
                            Vec::new(),
                            true,
                        );
                    }

                    let mut total_matched = 0usize;
                    let mut sliced = Vec::with_capacity(take.min(64));
                    let all_rows = handle.rows();
                    for chunk in rows.chunks(READ_BATCH_SIZE) {
                        let docs = Self::read_rows_by_indices(&dpath, all_rows, chunk)?;
                        for d in docs {
                            if exact_match || matches_filter(&d, filter) {
                                if total_matched >= skip && sliced.len() < take {
                                    sliced.push(match projection {
                                        Some(p) => apply_projection(&d, p),
                                        None => d,
                                    });
                                }
                                total_matched += 1;
                            }
                        }
                    }
                    return Self::format_find_output(
                        plan.plan_name,
                        rows.len(),
                        total_matched,
                        sliced,
                        single,
                    );
                }

                // Candidate RowList requiring sort
                let all_rows = handle.rows();
                let mut matched = Vec::new();
                for chunk in rows.chunks(READ_BATCH_SIZE) {
                    let docs = Self::read_rows_by_indices(&dpath, all_rows, chunk)?;
                    for d in docs {
                        if exact_match || matches_filter(&d, filter) {
                            matched.push(d);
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
                    .take(take)
                    .map(|d| match projection {
                        Some(p) => apply_projection(&d, p),
                        None => d,
                    })
                    .collect();
                Self::format_find_output(plan.plan_name, rows.len(), total_matched, sliced, single)
            }
            CandidateSource::AllRows => {
                let file =
                    File::open(&dpath).map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
                let mut reader = BufReader::with_capacity(64 * 1024, file);
                let mut line = String::with_capacity(512);
                let mut line_no = 0usize;
                let mut examined = 0usize;

                if !has_effective_sort {
                    let mut total_matched = 0usize;
                    let mut sliced = Vec::with_capacity(take.min(64));
                    loop {
                        line.clear();
                        let n = reader.read_line(&mut line).map_err(|e| {
                            DbError::Io(format!("Line {} IO error: {}", line_no + 1, e))
                        })?;
                        if n == 0 {
                            break;
                        }
                        line_no += 1;
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        examined += 1;
                        let d = parse_json(trimmed).map_err(|e| {
                            DbError::Io(format!("Corrupt record at line {}: {}", line_no, e))
                        })?;
                        if matches_filter(&d, filter) {
                            if total_matched >= skip && sliced.len() < take {
                                sliced.push(match projection {
                                    Some(p) => apply_projection(&d, p),
                                    None => d,
                                });
                            }
                            total_matched += 1;
                            if single && skip == 0 {
                                break;
                            }
                        }
                    }
                    Self::format_find_output(
                        plan.plan_name,
                        examined,
                        total_matched,
                        sliced,
                        single,
                    )
                } else {
                    let mut matched = Vec::new();
                    loop {
                        line.clear();
                        let n = reader.read_line(&mut line).map_err(|e| {
                            DbError::Io(format!("Line {} IO error: {}", line_no + 1, e))
                        })?;
                        if n == 0 {
                            break;
                        }
                        line_no += 1;
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        examined += 1;
                        let d = parse_json(trimmed).map_err(|e| {
                            DbError::Io(format!("Corrupt record at line {}: {}", line_no, e))
                        })?;
                        if matches_filter(&d, filter) {
                            matched.push(d);
                        }
                    }
                    if let Some(s) = sort {
                        sort_documents(&mut matched, s);
                    }
                    let total_matched = matched.len();
                    let sliced: Vec<Value> = matched
                        .into_iter()
                        .skip(skip)
                        .take(take)
                        .map(|d| match projection {
                            Some(p) => apply_projection(&d, p),
                            None => d,
                        })
                        .collect();
                    Self::format_find_output(
                        plan.plan_name,
                        examined,
                        total_matched,
                        sliced,
                        single,
                    )
                }
            }
        }
    }

    fn format_find_output(
        plan: String,
        examined: usize,
        total_matched: usize,
        sliced: Vec<Value>,
        single: bool,
    ) -> Result<(String, usize, Value), DbError> {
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
        let _guard = self.acquire_collection_shared(col)?;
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
        let col_guard = self.acquire_collection_shared(col)?;
        let (_col_guard, handle_opt) = self.ensure_disk_index_for_read(col, col_guard)?;
        let dpath = self.data_file(col);

        let Some(handle) = handle_opt else {
            let empty_data = DiskIndexData::empty_for_defs(self.load_index_defs_unlocked(col));
            let plan = empty_data.plan_query(filter, None);
            return Ok((
                plan.plan_name,
                0,
                Value::Object(vec![("count".to_string(), Value::Int(0))]),
            ));
        };

        let is_empty_filter = filter.as_object().is_none_or(|e| e.is_empty());
        if is_empty_filter {
            let count = handle.doc_count() as i64;
            return Ok((
                "COLLSCAN".to_string(),
                0,
                Value::Object(vec![("count".to_string(), Value::Int(count))]),
            ));
        }

        let plan = handle.plan_query(filter, None);
        match plan.source {
            CandidateSource::RowList {
                rows,
                exact_match: true,
                ..
            } => Ok((
                plan.plan_name,
                0,
                Value::Object(vec![("count".to_string(), Value::Int(rows.len() as i64))]),
            )),
            CandidateSource::RowList { rows, .. } => {
                let examined = rows.len();
                let all_rows = handle.rows();
                let mut count = 0i64;
                for chunk in rows.chunks(READ_BATCH_SIZE) {
                    let docs = Self::read_rows_by_indices(&dpath, all_rows, chunk)?;
                    for d in docs {
                        if matches_filter(&d, filter) {
                            count += 1;
                        }
                    }
                }
                Ok((
                    plan.plan_name,
                    examined,
                    Value::Object(vec![("count".to_string(), Value::Int(count))]),
                ))
            }
            CandidateSource::AllRows => {
                let file =
                    File::open(&dpath).map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
                let mut reader = BufReader::with_capacity(64 * 1024, file);
                let mut line = String::with_capacity(512);
                let mut line_no = 0usize;
                let mut examined = 0usize;
                let mut count = 0i64;
                loop {
                    line.clear();
                    let n = reader.read_line(&mut line).map_err(|e| {
                        DbError::Io(format!("Line {} IO error: {}", line_no + 1, e))
                    })?;
                    if n == 0 {
                        break;
                    }
                    line_no += 1;
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    examined += 1;
                    let d = parse_json(trimmed).map_err(|e| {
                        DbError::Io(format!("Corrupt record at line {}: {}", line_no, e))
                    })?;
                    if matches_filter(&d, filter) {
                        count += 1;
                    }
                }
                Ok((
                    "COLLSCAN".to_string(),
                    examined,
                    Value::Object(vec![("count".to_string(), Value::Int(count))]),
                ))
            }
        }
    }

    fn build_upsert_doc(filter: &Value, update: &Value) -> Result<(Value, Value), DbError> {
        let mut base_doc = Value::Object(Vec::new());
        if let Some(f_entries) = filter.as_object() {
            for (k, v) in f_entries {
                let is_op = v
                    .as_object()
                    .is_some_and(|o| o.iter().any(|(ok, _)| ok.starts_with('$')));
                if !k.starts_with('$') && !is_op {
                    base_doc
                        .try_set_path(k, v.clone())
                        .map_err(DbError::BadRequest)?;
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
        base_doc
            .validate_depth(MAX_JSON_DEPTH)
            .map_err(DbError::BadRequest)?;
        Ok((base_doc, oid))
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
        let _guard = self.acquire_collection_exclusive(col)?;
        let dpath = self.data_file(col);
        let mpath = self.meta_file(col);
        let xpath = self.idx_dat_file(col);

        if !dpath.exists() {
            let indexes = self.load_index_defs_unlocked(col);
            let empty_data = DiskIndexData::empty_for_defs(indexes.clone());
            let plan = empty_data.plan_query(filter, None);
            let mut upserted_id = Value::Null;
            if upsert {
                let (base_doc, oid) = Self::build_upsert_doc(filter, update)?;
                self.save_collection_atomic(col, &[base_doc], &indexes)?;
                upserted_id = oid;
            }
            return Ok((
                plan.plan_name,
                0,
                Value::Object(vec![
                    ("matched_count".to_string(), Value::Int(0)),
                    ("modified_count".to_string(), Value::Int(0)),
                    ("upserted_id".to_string(), upserted_id),
                ]),
            ));
        }

        if let Ok(reader) = DiskIndexReader::open_verified(&dpath, &mpath, &xpath) {
            let plan = reader.plan_query(filter, None);
            let doc_count = reader.doc_count();
            if let CandidateSource::RowList {
                rows, exact_match, ..
            } = plan.source
            {
                if rows.len() <= FAST_PATH_MAX_CANDIDATES
                    || rows.len().saturating_mul(4) <= doc_count
                {
                    let examined = rows.len();
                    let fetched = Self::read_rows_by_indices(&dpath, reader.rows(), &rows)?;
                    let mut matched_count = 0i64;
                    let mut modified_count = 0i64;
                    let mut modified_updates: Vec<(usize, Value, Value)> = Vec::new();

                    for (row_idx, old_doc) in rows.into_iter().zip(fetched) {
                        if exact_match || matches_filter(&old_doc, filter) {
                            matched_count += 1;
                            let mut new_doc = old_doc.clone();
                            if apply_update(&mut new_doc, update).map_err(DbError::BadRequest)? {
                                new_doc
                                    .validate_depth(MAX_JSON_DEPTH)
                                    .map_err(DbError::BadRequest)?;
                                modified_count += 1;
                                modified_updates.push((row_idx, old_doc, new_doc));
                            }
                            if !multi {
                                break;
                            }
                        }
                    }

                    if matched_count == 0 && upsert {
                        let (base_doc, oid) = Self::build_upsert_doc(filter, update)?;
                        Self::validate_batch_unique_against_reader(
                            &dpath,
                            &reader,
                            std::slice::from_ref(&base_doc),
                            None,
                            None,
                        )?;
                        self.clean_orphan_tmp_files(col);
                        self.append_docs_atomic(col, reader, &[base_doc])?;
                        return Ok((
                            plan.plan_name,
                            examined,
                            Value::Object(vec![
                                ("matched_count".to_string(), Value::Int(0)),
                                ("modified_count".to_string(), Value::Int(0)),
                                ("upserted_id".to_string(), oid),
                            ]),
                        ));
                    }

                    if modified_count > 0 {
                        let mod_row_ids: Vec<usize> =
                            modified_updates.iter().map(|(r, _, _)| *r).collect();
                        let mod_row_set: BTreeSet<usize> = mod_row_ids.iter().copied().collect();
                        let mod_new_docs: Vec<Value> =
                            modified_updates.iter().map(|(_, _, n)| n.clone()).collect();
                        Self::validate_batch_unique_against_reader(
                            &dpath,
                            &reader,
                            &mod_new_docs,
                            Some(&mod_row_set),
                            Some(&mod_row_ids),
                        )?;

                        self.clean_orphan_tmp_files(col);
                        let mut serialized_rows: Vec<(usize, String)> =
                            Vec::with_capacity(modified_updates.len());
                        for (row_idx, _, new_doc) in &modified_updates {
                            let mut s = String::with_capacity(256);
                            new_doc.write_json_into(&mut s);
                            serialized_rows.push((*row_idx, s));
                        }
                        let mut edits: BTreeMap<usize, RowEdit<'_>> = BTreeMap::new();
                        for (row_idx, s) in &serialized_rows {
                            edits.insert(*row_idx, RowEdit::Replace(s.as_bytes()));
                        }
                        let new_spans =
                            self.rewrite_ndjson_with_edits(col, reader.rows(), &edits)?;

                        let tmp_xpath = self.tmp_idx_dat_file(col);
                        if let (Ok(mut idx_data), Ok(new_data_fp)) =
                            (reader.into_data(), FileFingerprint::for_data_file(&dpath))
                        {
                            idx_data.apply_row_updates(new_spans, &modified_updates, new_data_fp);
                            if idx_data.write_atomic(&tmp_xpath, &xpath).is_err() {
                                let _ = fs::remove_file(&tmp_xpath);
                                let _ = fs::remove_file(&xpath);
                            }
                        } else {
                            let _ = fs::remove_file(&xpath);
                        }
                    }

                    return Ok((
                        plan.plan_name,
                        examined,
                        Value::Object(vec![
                            ("matched_count".to_string(), Value::Int(matched_count)),
                            ("modified_count".to_string(), Value::Int(modified_count)),
                            ("upserted_id".to_string(), Value::Null),
                        ]),
                    ));
                }
            }
        }

        // Fallback path (large/unindexed scan or missing/stale .idx.dat)
        let mut docs = self.load_docs_unlocked(col)?;
        let indexes = self.load_index_defs_unlocked(col);
        let data_fp = FileFingerprint::for_data_file(&dpath)?;
        let meta_fp = FileFingerprint::for_meta_file(&mpath)?;
        let idx_data = DiskIndexData::build_from_docs_and_spans(
            Vec::new(),
            &docs,
            indexes.clone(),
            data_fp,
            meta_fp,
        );
        let plan = idx_data.plan_query(filter, None);
        let candidates: Vec<usize> = match plan.source {
            CandidateSource::RowList { rows, .. } => rows,
            CandidateSource::AllRows => (0..docs.len()).collect(),
        };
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
            let (base_doc, oid) = Self::build_upsert_doc(filter, update)?;
            docs.push(base_doc);
            upserted_id = oid;
        }

        if modified_count > 0 || !matches!(upserted_id, Value::Null) {
            self.save_collection_atomic(col, &docs, &indexes)?;
        }

        Ok((
            plan.plan_name,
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
        let _guard = self.acquire_collection_exclusive(col)?;
        let dpath = self.data_file(col);
        let mpath = self.meta_file(col);
        let xpath = self.idx_dat_file(col);

        if !dpath.exists() {
            let indexes = self.load_index_defs_unlocked(col);
            let empty_data = DiskIndexData::empty_for_defs(indexes);
            let plan = empty_data.plan_query(filter, None);
            return Ok((
                plan.plan_name,
                0,
                Value::Object(vec![("deleted_count".to_string(), Value::Int(0))]),
            ));
        }

        if let Ok(reader) = DiskIndexReader::open_verified(&dpath, &mpath, &xpath) {
            let plan = reader.plan_query(filter, None);
            let doc_count = reader.doc_count();
            if let CandidateSource::RowList {
                rows, exact_match, ..
            } = plan.source
            {
                if rows.len() <= FAST_PATH_MAX_CANDIDATES
                    || rows.len().saturating_mul(4) <= doc_count
                {
                    let examined = rows.len();
                    let mut to_remove = BTreeSet::new();
                    if exact_match {
                        if multi {
                            to_remove.extend(rows);
                        } else if let Some(&first) = rows.first() {
                            to_remove.insert(first);
                        }
                    } else {
                        let fetched = Self::read_rows_by_indices(&dpath, reader.rows(), &rows)?;
                        for (row_idx, doc) in rows.into_iter().zip(fetched) {
                            if matches_filter(&doc, filter) {
                                to_remove.insert(row_idx);
                                if !multi {
                                    break;
                                }
                            }
                        }
                    }

                    let deleted_count = to_remove.len() as i64;
                    if deleted_count > 0 {
                        self.clean_orphan_tmp_files(col);
                        let mut edits: BTreeMap<usize, RowEdit<'_>> = BTreeMap::new();
                        for &r in &to_remove {
                            edits.insert(r, RowEdit::Delete);
                        }
                        let new_spans =
                            self.rewrite_ndjson_with_edits(col, reader.rows(), &edits)?;

                        let tmp_xpath = self.tmp_idx_dat_file(col);
                        if let (Ok(mut idx_data), Ok(new_data_fp)) =
                            (reader.into_data(), FileFingerprint::for_data_file(&dpath))
                        {
                            idx_data.apply_row_deletes(
                                doc_count,
                                &to_remove,
                                new_spans,
                                new_data_fp,
                            );
                            if idx_data.write_atomic(&tmp_xpath, &xpath).is_err() {
                                let _ = fs::remove_file(&tmp_xpath);
                                let _ = fs::remove_file(&xpath);
                            }
                        } else {
                            let _ = fs::remove_file(&xpath);
                        }
                    }

                    return Ok((
                        plan.plan_name,
                        examined,
                        Value::Object(vec![(
                            "deleted_count".to_string(),
                            Value::Int(deleted_count),
                        )]),
                    ));
                }
            }
        }

        // Fallback path
        let mut docs = self.load_docs_unlocked(col)?;
        let indexes = self.load_index_defs_unlocked(col);
        let data_fp = FileFingerprint::for_data_file(&dpath)?;
        let meta_fp = FileFingerprint::for_meta_file(&mpath)?;
        let idx_data = DiskIndexData::build_from_docs_and_spans(
            Vec::new(),
            &docs,
            indexes.clone(),
            data_fp,
            meta_fp,
        );
        let plan = idx_data.plan_query(filter, None);
        let candidates: Vec<usize> = match plan.source {
            CandidateSource::RowList { rows, .. } => rows,
            CandidateSource::AllRows => (0..docs.len()).collect(),
        };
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
            self.save_collection_atomic(col, &docs, &indexes)?;
        }

        Ok((
            plan.plan_name,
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
        let col_guard = self.acquire_collection_shared(col)?;

        let leading_match = pipeline.first().and_then(|stage| {
            let entries = stage.as_object()?;
            if entries.len() == 1 && entries[0].0 == "$match" && entries[0].1.as_object().is_some()
            {
                Some(&entries[0].1)
            } else {
                None
            }
        });

        if let Some(filter_val) = leading_match {
            let (_col_guard, handle_opt) = self.ensure_disk_index_for_read(col, col_guard)?;
            let dpath = self.data_file(col);
            let Some(handle) = handle_opt else {
                let empty_data = DiskIndexData::empty_for_defs(self.load_index_defs_unlocked(col));
                let plan = empty_data.plan_query(filter_val, None);
                let plan_name = match plan.source {
                    CandidateSource::AllRows => "PIPELINE".to_string(),
                    CandidateSource::RowList { .. } => format!("{}+PIPELINE", plan.plan_name),
                };
                let out =
                    run_aggregation(Vec::new(), &pipeline[1..]).map_err(DbError::BadRequest)?;
                return Ok((
                    plan_name,
                    0,
                    Value::Object(vec![
                        ("returned_count".to_string(), Value::Int(out.len() as i64)),
                        ("documents".to_string(), Value::Array(out)),
                    ]),
                ));
            };

            let plan = handle.plan_query(filter_val, None);
            match plan.source {
                CandidateSource::RowList {
                    rows, exact_match, ..
                } => {
                    let candidates_len = rows.len();
                    let all_rows = handle.rows();
                    let mut matched = Vec::new();
                    for chunk in rows.chunks(READ_BATCH_SIZE) {
                        let docs = Self::read_rows_by_indices(&dpath, all_rows, chunk)?;
                        for d in docs {
                            if exact_match || matches_filter(&d, filter_val) {
                                matched.push(d);
                            }
                        }
                    }
                    let out =
                        run_aggregation(matched, &pipeline[1..]).map_err(DbError::BadRequest)?;
                    return Ok((
                        format!("{}+PIPELINE", plan.plan_name),
                        candidates_len,
                        Value::Object(vec![
                            ("returned_count".to_string(), Value::Int(out.len() as i64)),
                            ("documents".to_string(), Value::Array(out)),
                        ]),
                    ));
                }
                CandidateSource::AllRows => {
                    let file = File::open(&dpath)
                        .map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
                    let mut reader = BufReader::with_capacity(64 * 1024, file);
                    let mut line = String::with_capacity(512);
                    let mut line_no = 0usize;
                    let mut examined = 0usize;
                    let mut matched = Vec::new();
                    loop {
                        line.clear();
                        let n = reader.read_line(&mut line).map_err(|e| {
                            DbError::Io(format!("Line {} IO error: {}", line_no + 1, e))
                        })?;
                        if n == 0 {
                            break;
                        }
                        line_no += 1;
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        examined += 1;
                        let d = parse_json(trimmed).map_err(|e| {
                            DbError::Io(format!("Corrupt record at line {}: {}", line_no, e))
                        })?;
                        if matches_filter(&d, filter_val) {
                            matched.push(d);
                        }
                    }
                    let out =
                        run_aggregation(matched, &pipeline[1..]).map_err(DbError::BadRequest)?;
                    return Ok((
                        "PIPELINE".to_string(),
                        examined,
                        Value::Object(vec![
                            ("returned_count".to_string(), Value::Int(out.len() as i64)),
                            ("documents".to_string(), Value::Array(out)),
                        ]),
                    ));
                }
            }
        }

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
        if field.is_empty()
            || field.len() > 256
            || field.chars().any(|c| c.is_control())
            || field.split('.').any(|s| s.is_empty() || s.starts_with('$'))
            || field.split('.').count() > MAX_JSON_DEPTH
        {
            return Err(DbError::BadRequest("Invalid index field path".to_string()));
        }
        let _guard = self.acquire_collection_exclusive(col)?;
        let dpath = self.data_file(col);
        let mpath = self.meta_file(col);
        let xpath = self.idx_dat_file(col);
        let tmp_xpath = self.tmp_idx_dat_file(col);

        let mut indexes = self.load_index_defs_unlocked(col);
        let idx_name = if field == "_id" {
            "_id_".to_string()
        } else {
            format!("{}_1", field.replace('.', "_"))
        };
        let eff_unique = if field == "_id" { true } else { unique };

        if eff_unique && dpath.exists() {
            let file = File::open(&dpath).map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
            let mut reader = BufReader::with_capacity(64 * 1024, file);
            let mut line = String::with_capacity(512);
            let mut line_no = 0usize;
            let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
            loop {
                line.clear();
                let n = reader
                    .read_line(&mut line)
                    .map_err(|e| DbError::Io(format!("Line {} IO error: {}", line_no + 1, e)))?;
                if n == 0 {
                    break;
                }
                line_no += 1;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let doc = parse_json(trimmed).map_err(|e| {
                    DbError::Io(format!("Corrupt record at line {}: {}", line_no, e))
                })?;
                for k in extract_unique_ordered_keys(&doc, field) {
                    if !seen.insert(k) {
                        return Err(DbError::DuplicateKey(format!(
                            "E11000 duplicate key error collection index: {} dup key on field '{}'",
                            idx_name, field
                        )));
                    }
                }
            }
        }

        let existing_reader = if dpath.exists() {
            DiskIndexReader::open_verified(&dpath, &mpath, &xpath).ok()
        } else {
            None
        };

        let mut replaced = false;
        for i in &mut indexes {
            if i.field == field {
                if field != "_id" {
                    i.unique = unique;
                }
                replaced = true;
                break;
            }
        }
        if !replaced {
            indexes.push(IndexDef {
                name: idx_name.clone(),
                field: field.to_string(),
                unique,
            });
        }

        self.clean_orphan_tmp_files(col);
        self.write_meta_atomic(col, &indexes)?;

        if dpath.exists() {
            let built = if let Some(reader) = existing_reader {
                if let Ok(mut idx_data) = reader.into_data() {
                    if let Some(sec) = idx_data.sections.iter_mut().find(|s| s.def.field == field) {
                        if field != "_id" {
                            sec.def.unique = unique;
                        }
                    } else {
                        let new_sec = DiskIndexData::build_missing_section_from_data(
                            &dpath,
                            IndexDef {
                                name: idx_name.clone(),
                                field: field.to_string(),
                                unique,
                            },
                        )?;
                        idx_data.sections.push(new_sec);
                    }
                    idx_data.meta_fp = FileFingerprint::for_meta_file(&mpath)?;
                    Ok(idx_data)
                } else {
                    DiskIndexData::build_from_files(&dpath, &mpath)
                }
            } else {
                DiskIndexData::build_from_files(&dpath, &mpath)
            };

            match built {
                Ok(idx_data) => {
                    if idx_data.write_atomic(&tmp_xpath, &xpath).is_err() {
                        let _ = fs::remove_file(&tmp_xpath);
                        let _ = fs::remove_file(&xpath);
                    }
                }
                Err(_) => {
                    let _ = fs::remove_file(&xpath);
                }
            }
        }

        Ok(Value::Object(vec![
            ("index_name".to_string(), Value::Str(idx_name)),
            ("field".to_string(), Value::Str(field.to_string())),
            ("unique".to_string(), Value::Bool(eff_unique)),
        ]))
    }

    pub fn drop_index(&self, col: &str, field_or_name: &str) -> Result<Value, DbError> {
        Self::validate_collection_name(col)?;
        if field_or_name == "_id" || field_or_name == "_id_" {
            return Err(DbError::BadRequest(
                "Cannot drop primary _id index".to_string(),
            ));
        }
        let _guard = self.acquire_collection_exclusive(col)?;
        let dpath = self.data_file(col);
        let mpath = self.meta_file(col);
        let xpath = self.idx_dat_file(col);
        let tmp_xpath = self.tmp_idx_dat_file(col);

        let mut indexes = self.load_index_defs_unlocked(col);
        let before = indexes.len();
        indexes.retain(|i| i.field != field_or_name && i.name != field_or_name);
        let dropped = before != indexes.len();
        if dropped {
            let existing_reader = if dpath.exists() {
                DiskIndexReader::open_verified(&dpath, &mpath, &xpath).ok()
            } else {
                None
            };

            self.clean_orphan_tmp_files(col);
            self.write_meta_atomic(col, &indexes)?;

            if dpath.exists() {
                let updated = if let Some(reader) = existing_reader {
                    if let Ok(mut idx_data) = reader.into_data() {
                        idx_data.sections.retain(|s| {
                            s.def.field != field_or_name && s.def.name != field_or_name
                        });
                        idx_data.meta_fp = FileFingerprint::for_meta_file(&mpath)?;
                        Ok(idx_data)
                    } else {
                        DiskIndexData::build_from_files(&dpath, &mpath)
                    }
                } else {
                    DiskIndexData::build_from_files(&dpath, &mpath)
                };
                match updated {
                    Ok(idx_data) => {
                        if idx_data.write_atomic(&tmp_xpath, &xpath).is_err() {
                            let _ = fs::remove_file(&tmp_xpath);
                            let _ = fs::remove_file(&xpath);
                        }
                    }
                    Err(_) => {
                        let _ = fs::remove_file(&xpath);
                    }
                }
            }
        }
        Ok(Value::Object(vec![(
            "dropped".to_string(),
            Value::Bool(dropped),
        )]))
    }

    pub fn drop_collection(&self, col: &str) -> Result<Value, DbError> {
        Self::validate_collection_name(col)?;
        let _guard = self.acquire_collection_exclusive(col)?;
        self.clean_orphan_tmp_files(col);
        let dpath = self.data_file(col);
        let mpath = self.meta_file(col);
        let xpath = self.idx_dat_file(col);
        let mut dropped = false;
        if dpath.exists() {
            let _ = fs::remove_file(&dpath);
            dropped = true;
        }
        if mpath.exists() {
            let _ = fs::remove_file(&mpath);
            dropped = true;
        }
        if xpath.exists() {
            let _ = fs::remove_file(&xpath);
        }
        Ok(Value::Object(vec![(
            "dropped".to_string(),
            Value::Bool(dropped),
        )]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static STORAGE_TEST_SEQ: AtomicUsize = AtomicUsize::new(1);

    fn temp_storage_dir(label: &str) -> PathBuf {
        let id = STORAGE_TEST_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "rustdoc_stor_{}_{}_{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn per_collection_lock_splitting_allows_auth_shared_and_collection_writes() {
        let dir = temp_storage_dir("lock_split");
        let engine = DbEngine::open(&dir).unwrap();

        // Holding auth LOCK_SH must not deadlock collection exclusive writes/DDL
        let auth_sh = engine.acquire_shared().unwrap();
        engine.create_index("alpha", "k", true).unwrap();
        engine
            .insert_docs(
                "alpha",
                vec![parse_json(r#"{"_id":"1","k":"v1"}"#).unwrap()],
            )
            .unwrap();
        engine
            .update_docs(
                "alpha",
                &parse_json(r#"{"_id":"1"}"#).unwrap(),
                &parse_json(r#"{"$set":{"v":2}}"#).unwrap(),
                false,
                false,
            )
            .unwrap();
        let list = engine.list_collections().unwrap();
        assert_eq!(
            list.get("collections").unwrap().as_array().unwrap().len(),
            1
        );
        engine
            .delete_docs("alpha", &parse_json(r#"{"_id":"1"}"#).unwrap(), false)
            .unwrap();
        drop(auth_sh);

        // Holding collection EX lock on alpha does not block collection EX lock on beta
        let _alpha_ex = engine.acquire_collection_exclusive("alpha").unwrap();
        let _beta_ex = engine.acquire_collection_exclusive("beta").unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_depth_and_index_field_validations() {
        let dir = temp_storage_dir("p0_val");
        let engine = DbEngine::open(&dir).unwrap();

        let mut deep = Value::Int(1);
        for _ in 0..65 {
            deep = Value::Object(vec![("k".to_string(), deep)]);
        }
        assert!(matches!(
            engine.insert_docs("c", vec![deep.clone()]),
            Err(DbError::BadRequest(_))
        ));

        // Upsert rejects invalid field path segments and excessive depth
        assert!(matches!(
            engine.update_docs(
                "c",
                &parse_json(r#"{"a..b": 1}"#).unwrap(),
                &parse_json(r#"{"$set":{"x":1}}"#).unwrap(),
                false,
                true,
            ),
            Err(DbError::BadRequest(_))
        ));
        let deep_filter = Value::Object(vec![("x".to_string(), deep)]);
        assert!(matches!(
            engine.update_docs(
                "c",
                &deep_filter,
                &parse_json(r#"{"$set":{"y":1}}"#).unwrap(),
                false,
                true,
            ),
            Err(DbError::BadRequest(_))
        ));

        // create_index validation
        let long_field = "a".repeat(257);
        let deep_field = (0..65).map(|_| "k").collect::<Vec<_>>().join(".");
        for bad in [
            "",
            "$bad",
            "a.$bad",
            ".a",
            "a.",
            "a..b",
            "a\nb",
            long_field.as_str(),
            deep_field.as_str(),
        ] {
            assert!(
                matches!(
                    engine.create_index("c", bad, false),
                    Err(DbError::BadRequest(_))
                ),
                "Expected rejection for index field {:?}",
                bad
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn self_healing_idx_dat_and_non_destructive_ddl_and_fast_paths() {
        let dir = temp_storage_dir("self_heal");
        let engine = DbEngine::open(&dir).unwrap();

        let seed = parse_json(
            r#"[
                {"_id":"d1","name":"Alice","dept":"eng","score":50,"tags":["a","b"],"scores":[60,95]},
                {"_id":"d2","name":"Alan","dept":"eng","score":90,"tags":["b","c"],"scores":[75]},
                {"_id":"d3","name":"Bob","dept":"sales","score":50,"tags":["c"],"scores":[85,90]},
                {"_id":"d4","name":"Charlie","dept":"eng","score":70,"tags":["a"],"scores":[50,60]}
            ]"#,
        )
        .unwrap();
        engine
            .insert_docs("emp", seed.as_array().unwrap().to_vec())
            .unwrap();

        let dpath = engine.data_file("emp");
        let xpath = engine.idx_dat_file("emp");
        assert!(xpath.is_file());

        // create_index & drop_index MUST NOT rewrite .ndjson (verify inode unchanged!)
        #[cfg(unix)]
        let ino_before = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&dpath).unwrap());
        engine.create_index("emp", "score", false).unwrap();
        engine.create_index("emp", "dept", false).unwrap();
        engine.create_index("emp", "name", false).unwrap();
        engine.create_index("emp", "scores", false).unwrap();
        engine.create_index("emp", "tags", false).unwrap();
        #[cfg(unix)]
        {
            let ino_after = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&dpath).unwrap());
            assert_eq!(ino_before, ino_after);
        }

        // Verify query plans and equivalence across ranges, sort, regex, $and, $or, aggregate
        let queries: Vec<(&str, Option<&str>, &str)> = vec![
            (r#"{}"#, Some(r#"{"score":-1}"#), "IXSCAN_SORT(score)"),
            (
                r#"{"score":{"$gte":50,"$lt":90}}"#,
                Some(r#"{"score":-1}"#),
                "IXSCAN_RANGE(score)",
            ),
            (
                r#"{"scores":{"$gte":70,"$lte":80}}"#,
                None,
                "IXSCAN_RANGE(scores)",
            ),
            (r#"{"name":{"$regex":"^Al"}}"#, None, "IXSCAN_RANGE(name)"),
            (r#"{"name":{"$regex":"^Alan$"}}"#, None, "IXSCAN(name)"),
            (
                r#"{"$and":[{"dept":"eng"},{"score":{"$gte":70}}]}"#,
                None,
                "IXSCAN_AND(score,dept)",
            ),
            (
                r#"{"$or":[{"_id":"d3"},{"name":"Alice"}]}"#,
                None,
                "IXSCAN_OR(",
            ),
        ];

        for (q_str, sort_opt_str, exp_prefix) in queries {
            let q = parse_json(q_str).unwrap();
            let s_val = sort_opt_str.map(|s| parse_json(s).unwrap());
            let (plan, _, res) = engine
                .find_docs("emp", &q, s_val.as_ref(), None, 0, 100, false)
                .unwrap();
            assert!(
                plan.starts_with(exp_prefix),
                "Expected plan starting with {} for {}, got {}",
                exp_prefix,
                q_str,
                plan
            );
            let ix_docs = res.get("documents").unwrap().as_array().unwrap().to_vec();
            let coll_docs = engine
                .find_docs_force_collscan("emp", &q, s_val.as_ref())
                .unwrap();
            assert_eq!(ix_docs, coll_docs, "Mismatch on query {}", q_str);
        }

        // count_docs O(1) and range
        let (c_plan, c_ex, c_res) = engine.count_docs("emp", &Value::Object(vec![])).unwrap();
        assert_eq!(c_plan, "COLLSCAN");
        assert_eq!(c_ex, 0);
        assert_eq!(c_res.get("count").unwrap().as_i64(), Some(4));

        let (cr_plan, cr_ex, cr_res) = engine
            .count_docs("emp", &parse_json(r#"{"score":{"$gte":70}}"#).unwrap())
            .unwrap();
        assert_eq!(cr_plan, "IXSCAN_RANGE(score)");
        assert_eq!(cr_ex, 0);
        assert_eq!(cr_res.get("count").unwrap().as_i64(), Some(2));

        // Leading $match pushdown in aggregate_docs
        let pipe = parse_json(
            r#"[{"$match":{"dept":"eng","score":{"$gte":70}}},{"$group":{"_id":"$dept","total":{"$sum":"$score"}}}]"#,
        )
        .unwrap();
        let (agg_plan, agg_ex, agg_res) = engine
            .aggregate_docs("emp", pipe.as_array().unwrap())
            .unwrap();
        assert!(agg_plan.starts_with("IXSCAN_AND(") && agg_plan.ends_with("+PIPELINE"));
        assert_eq!(agg_ex, 2);
        assert_eq!(
            agg_res.get("documents").unwrap().as_array().unwrap()[0]
                .get("total")
                .unwrap()
                .as_i64(),
            Some(160)
        );

        // Corrupt .idx.dat -> self-heals on read
        let mut bad_dat = fs::read(&xpath).unwrap();
        bad_dat[10] ^= 0xFF;
        fs::write(&xpath, &bad_dat).unwrap();
        let (p_heal, _, r_heal) = engine
            .find_docs(
                "emp",
                &parse_json(r#"{"name":"Bob"}"#).unwrap(),
                None,
                None,
                0,
                10,
                false,
            )
            .unwrap();
        assert_eq!(p_heal, "IXSCAN(name)");
        assert_eq!(r_heal.get("returned_count").unwrap().as_i64(), Some(1));
        assert!(DiskIndexReader::open_verified(&dpath, &engine.meta_file("emp"), &xpath).is_ok());

        // External .ndjson edit without trailing newline + insert_docs fast path
        let mut raw_ndjson = fs::read_to_string(&dpath).unwrap();
        raw_ndjson.pop(); // remove trailing \n
        fs::write(&dpath, raw_ndjson).unwrap();
        engine
            .insert_docs(
                "emp",
                vec![parse_json(r#"{"_id":"d5","name":"Eve","dept":"eng","score":80}"#).unwrap()],
            )
            .unwrap();
        assert_eq!(
            engine
                .count_docs("emp", &Value::Object(vec![]))
                .unwrap()
                .2
                .get("count")
                .unwrap()
                .as_i64(),
            Some(5)
        );

        // Fast-path update + unique constraint enforcement + delete + drop_index + drop_collection
        engine.create_index("emp", "code", true).unwrap();
        engine
            .update_docs(
                "emp",
                &parse_json(r#"{"_id":"d1"}"#).unwrap(),
                &parse_json(r#"{"$set":{"code":"C1"}}"#).unwrap(),
                false,
                false,
            )
            .unwrap();
        assert!(matches!(
            engine.update_docs(
                "emp",
                &parse_json(r#"{"_id":"d2"}"#).unwrap(),
                &parse_json(r#"{"$set":{"code":"C1"}}"#).unwrap(),
                false,
                false,
            ),
            Err(DbError::DuplicateKey(_))
        ));

        let (_, _, del_res) = engine
            .delete_docs("emp", &parse_json(r#"{"_id":"d5"}"#).unwrap(), false)
            .unwrap();
        assert_eq!(del_res.get("deleted_count").unwrap().as_i64(), Some(1));

        // drop_index keeps .ndjson untouched
        #[cfg(unix)]
        let ino_before_drop = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&dpath).unwrap());
        engine.drop_index("emp", "tags").unwrap();
        #[cfg(unix)]
        {
            let ino_after_drop =
                std::os::unix::fs::MetadataExt::ino(&fs::metadata(&dpath).unwrap());
            assert_eq!(ino_before_drop, ino_after_drop);
        }

        // drop_collection cleans .ndjson, .idx.json, .idx.dat but preserves .<col>.lock
        engine.drop_collection("emp").unwrap();
        assert!(!dpath.exists());
        assert!(!engine.meta_file("emp").exists());
        assert!(!xpath.exists());
        assert!(engine.collection_lock_path("emp").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nested_array_unique_constraint_equivalence() {
        let dir = temp_storage_dir("nested_arr_uniq");
        let engine = DbEngine::open(&dir).unwrap();
        engine.create_index("arrs", "tags", true).unwrap();

        // [1, 2] extracts unique keys {1, 2}, NOT whole-array [1, 2].
        engine
            .insert_docs(
                "arrs",
                vec![parse_json(r#"{"_id":"a1","tags":[1,2]}"#).unwrap()],
            )
            .unwrap();

        // [[1, 2]] extracts unique key {[1, 2]}, which does NOT collide with a1's {1, 2}!
        engine
            .insert_docs(
                "arrs",
                vec![parse_json(r#"{"_id":"a2","tags":[[1,2]]}"#).unwrap()],
            )
            .unwrap();

        // Another [[1, 2]] DOES collide on element [1, 2] -> DuplicateKey!
        assert!(matches!(
            engine.insert_docs(
                "arrs",
                vec![parse_json(r#"{"_id":"a3","tags":[[1,2]]}"#).unwrap()],
            ),
            Err(DbError::DuplicateKey(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pagination_early_exit_upsert_delete_all_and_readonly_fallback() {
        let dir = temp_storage_dir("edge_paths");
        let engine = DbEngine::open(&dir).unwrap();
        engine.create_index("logs", "ts", false).unwrap();

        let docs: Vec<Value> = (1..=10)
            .map(|i| {
                parse_json(&format!(
                    r#"{{"_id":"id_{}","ts":{},"kind":"{}"}}"#,
                    i,
                    100 - i,
                    if i % 2 == 0 { "even" } else { "odd" }
                ))
                .unwrap()
            })
            .collect();
        engine.insert_docs("logs", docs).unwrap();

        // Empty filter pagination (seek-read ONLY skip..skip+limit)
        let (p_page, ex_page, res_page) = engine
            .find_docs("logs", &Value::Object(vec![]), None, None, 3, 4, false)
            .unwrap();
        assert_eq!(p_page, "COLLSCAN");
        assert_eq!(ex_page, 4);
        assert_eq!(res_page.get("total_matched").unwrap().as_i64(), Some(10));
        let page_ids: Vec<&str> = res_page
            .get("documents")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d.get("_id").unwrap().as_str().unwrap())
            .collect();
        assert_eq!(page_ids, vec!["id_4", "id_5", "id_6", "id_7"]);

        // findOne with unindexed filter + indexed sort DESC (early exit!)
        let q_even = parse_json(r#"{"kind":"even"}"#).unwrap();
        let s_desc = parse_json(r#"{"ts":-1}"#).unwrap();
        let (p_fo, ex_fo, res_fo) = engine
            .find_docs("logs", &q_even, Some(&s_desc), None, 0, 1, true)
            .unwrap();
        assert_eq!(p_fo, "IXSCAN_SORT(ts)");
        assert_eq!(ex_fo, 2); // ts=99 (id_1 odd), ts=98 (id_2 even -> stops!)
        assert_eq!(
            res_fo.get("document").unwrap().get("_id").unwrap().as_str(),
            Some("id_2")
        );

        // Upsert onto non-empty collection via fast path
        let (_, _, up_res) = engine
            .update_docs(
                "logs",
                &parse_json(r#"{"_id":"id_99"}"#).unwrap(),
                &parse_json(r#"{"$set":{"ts":200,"kind":"odd"}}"#).unwrap(),
                false,
                true,
            )
            .unwrap();
        assert_eq!(up_res.get("upserted_id").unwrap().as_str(), Some("id_99"));
        assert_eq!(
            engine
                .count_docs("logs", &Value::Object(vec![]))
                .unwrap()
                .2
                .get("count")
                .unwrap()
                .as_i64(),
            Some(11)
        );

        // Delete all rows via indexed range fast path
        let (del_plan, _, del_res) = engine
            .delete_docs("logs", &parse_json(r#"{"ts":{"$gte":0}}"#).unwrap(), true)
            .unwrap();
        assert_eq!(del_plan, "IXSCAN_RANGE(ts)");
        assert_eq!(del_res.get("deleted_count").unwrap().as_i64(), Some(11));
        assert_eq!(
            engine
                .count_docs("logs", &Value::Object(vec![]))
                .unwrap()
                .2
                .get("count")
                .unwrap()
                .as_i64(),
            Some(0)
        );

        // Read-only fallback if .idx.dat missing and directory cannot write new .idx.dat
        #[cfg(unix)]
        {
            engine
                .insert_docs("logs", vec![parse_json(r#"{"_id":"ro1","ts":5}"#).unwrap()])
                .unwrap();
            let xpath = engine.idx_dat_file("logs");
            let col_dir = dir.join("collections");
            fs::remove_file(&xpath).unwrap();
            let _ = fs::set_permissions(&col_dir, fs::Permissions::from_mode(0o555));
            let res = engine.find_docs(
                "logs",
                &parse_json(r#"{"ts":5}"#).unwrap(),
                None,
                None,
                0,
                10,
                false,
            );
            let _ = fs::set_permissions(&col_dir, fs::Permissions::from_mode(0o755));
            let (p_ro, _, out_ro) = res.unwrap();
            assert_eq!(p_ro, "IXSCAN(ts)");
            assert_eq!(out_ro.get("returned_count").unwrap().as_i64(), Some(1));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
