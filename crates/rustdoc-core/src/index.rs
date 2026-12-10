//! Secondary & Unique Index Engine + Persistent On-Disk Offset/B-Tree Index (`.idx.dat`).
//!
//! Formally modeled in `formal/RustDocIndexEquivalence.tla`:
//! - `IXSCAN` candidate generation + post-filter is observationally equivalent
//!   to `COLLSCAN` across scalar, missing, explicit `null`, and multikey array fields.
//! - Candidate row indices are strictly deduplicated, preventing duplicate rows on
//!   arrays with repeated values (e.g. `["mage", "mage"]`).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::ops::Bound;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::rc::Rc;
#[cfg(not(unix))]
use std::time::UNIX_EPOCH;

use crate::json::{ordered_key_prefix_upper_bound, parse_json, Value};
use crate::DbError;

pub const IDX_DAT_MAGIC: &[u8; 8] = b"RDOCIDX2";
pub const IDX_DAT_VERSION: u32 = 2;
pub const IDX_DAT_KEY_CODEC_VERSION: u32 = 1;

pub const IDX_FLAG_UNIQUE: u8 = 0x01;
pub const IDX_FLAG_MULTIKEY: u8 = 0x02;
pub const IDX_FLAG_HAS_OBJECT: u8 = 0x04;

const HEADER_BYTES: usize = 8 + 4 + 4 + 49 + 49 + 8 + 4; // 126 bytes
const FOOTER_BYTES: usize = 12; // 4B CRC32 + 8B FNV-1a
const MAX_INDEX_COUNT: usize = 4096;
const MAX_NAME_LEN: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexDef {
    pub name: String,
    pub field: String,
    pub unique: bool,
}

pub struct CollectionIndexState {
    pub indexes: Vec<IndexDef>,
    /// field_path -> (canonical_key -> sorted deduplicated row indices)
    pub entries: BTreeMap<String, BTreeMap<String, Vec<usize>>>,
}

/// Extracts the deduplicated set of canonical index keys contributed by `doc` for `field`.
///
/// Matches `ExtractDocIndexKeys(doc, field)` in `formal/RustDocIndexEquivalence.tla`:
/// - Missing field (`None`) or `Value::Null` -> `{"N:"}` (ensuring `{"f": null}` hits both).
/// - `Value::Array(items)` -> whole-array key `J:[...]` PLUS each element's key `it.to_index_key()`.
/// - Scalar / Object -> `{val.to_index_key()}`.
pub fn extract_doc_index_keys(doc: &Value, field: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    match doc.get_path(field) {
        None | Some(Value::Null) => {
            keys.insert(Value::Null.to_index_key());
        }
        Some(arr @ Value::Array(items)) => {
            keys.insert(arr.to_index_key());
            for it in items {
                keys.insert(it.to_index_key());
            }
        }
        Some(other) => {
            keys.insert(other.to_index_key());
        }
    }
    keys
}

/// Extracts non-null unique-checked keys for a single document (sparse on null/missing,
/// multikey-aware across distinct documents, self-deduplicated within the same document).
pub fn extract_unique_constraint_keys(doc: &Value, field: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    match doc.get_path(field) {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for it in items {
                if !matches!(it, Value::Null) {
                    keys.insert(it.to_index_key());
                }
            }
        }
        Some(other) => {
            keys.insert(other.to_index_key());
        }
    }
    keys
}

/// Extracts order-preserving binary index keys for `doc` on `field`, along with
/// `(is_array_val, is_object_val)` structural flags.
pub fn extract_doc_ordered_keys(doc: &Value, field: &str) -> (BTreeSet<Vec<u8>>, bool, bool) {
    let mut keys = BTreeSet::new();
    let mut is_array = false;
    let mut is_object = false;
    match doc.get_path(field) {
        None | Some(Value::Null) => {
            keys.insert(Value::Null.to_ordered_index_key());
        }
        Some(arr @ Value::Array(items)) => {
            is_array = true;
            keys.insert(arr.to_ordered_index_key());
            for it in items {
                if matches!(it, Value::Object(_)) {
                    is_object = true;
                }
                keys.insert(it.to_ordered_index_key());
            }
        }
        Some(obj @ Value::Object(_)) => {
            is_object = true;
            keys.insert(obj.to_ordered_index_key());
        }
        Some(other) => {
            keys.insert(other.to_ordered_index_key());
        }
    }
    (keys, is_array, is_object)
}

/// Extracts sparse, multikey-aware order-preserving unique keys for a single document.
pub fn extract_unique_ordered_keys(doc: &Value, field: &str) -> BTreeSet<Vec<u8>> {
    let mut keys = BTreeSet::new();
    match doc.get_path(field) {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for it in items {
                if !matches!(it, Value::Null) {
                    keys.insert(it.to_ordered_index_key());
                }
            }
        }
        Some(other) => {
            keys.insert(other.to_ordered_index_key());
        }
    }
    keys
}

impl CollectionIndexState {
    pub fn build(indexes: Vec<IndexDef>, docs: &[Value]) -> Self {
        let mut entries: BTreeMap<String, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
        for idx_def in &indexes {
            let mut fmap: BTreeMap<String, Vec<usize>> = BTreeMap::new();
            for (row_idx, doc) in docs.iter().enumerate() {
                for key in extract_doc_index_keys(doc, &idx_def.field) {
                    fmap.entry(key).or_default().push(row_idx);
                }
            }
            entries.insert(idx_def.field.clone(), fmap);
        }
        Self { indexes, entries }
    }

    pub fn validate_unique_constraints(
        indexes: &[IndexDef],
        docs: &[Value],
    ) -> Result<(), DbError> {
        for idx_def in indexes.iter().filter(|i| i.unique) {
            let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
            for doc in docs {
                for k in extract_unique_ordered_keys(doc, &idx_def.field) {
                    if !seen.insert(k) {
                        return Err(DbError::DuplicateKey(format!(
                            "E11000 duplicate key error collection index: {} dup key on field '{}'",
                            idx_def.name, idx_def.field
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Chooses `IXSCAN(<field>)` when a top-level conjunct targets an indexed field
    /// with direct equality, `$eq`, or `$in`; otherwise falls back to `COLLSCAN`.
    pub fn plan_candidates(&self, filter: &Value, docs_len: usize) -> (String, Vec<usize>) {
        if let Some(filter_entries) = filter.as_object() {
            for (field, cond) in filter_entries {
                if field.starts_with('$') {
                    continue;
                }
                if let Some(fmap) = self.entries.get(field) {
                    let is_op_obj = cond.as_object().is_some_and(|o| {
                        !o.is_empty() && o.iter().all(|(k, _)| k.starts_with('$'))
                    });

                    if !is_op_obj {
                        let rows = fmap.get(&cond.to_index_key()).cloned().unwrap_or_default();
                        return (format!("IXSCAN({})", field), rows);
                    }

                    if let Some(ops) = cond.as_object() {
                        if let Some((_, eq_v)) = ops.iter().find(|(k, _)| k == "$eq") {
                            let rows = fmap.get(&eq_v.to_index_key()).cloned().unwrap_or_default();
                            return (format!("IXSCAN({})", field), rows);
                        }
                        if let Some((_, in_v)) = ops.iter().find(|(k, _)| k == "$in") {
                            if let Some(arr) = in_v.as_array() {
                                let mut row_set = BTreeSet::new();
                                for item in arr {
                                    if let Some(rlist) = fmap.get(&item.to_index_key()) {
                                        for &r in rlist {
                                            row_set.insert(r);
                                        }
                                    }
                                }
                                return (
                                    format!("IXSCAN({})", field),
                                    row_set.into_iter().collect(),
                                );
                            }
                        }
                    }
                }
            }
        }
        ("COLLSCAN".to_string(), (0..docs_len).collect())
    }

    pub fn plan_query(&self, filter: &Value, _sort: Option<&Value>) -> QueryPlan {
        let Some(entries) = filter.as_object() else {
            return QueryPlan {
                plan_name: "COLLSCAN".to_string(),
                source: CandidateSource::AllRows,
            };
        };
        if entries.is_empty() {
            return QueryPlan {
                plan_name: "COLLSCAN".to_string(),
                source: CandidateSource::AllRows,
            };
        }

        let mut conjuncts: Vec<(&str, String, Vec<usize>, bool)> = Vec::new();
        let mut has_unindexed = false;
        let mut or_arr_opt: Option<&[Value]> = None;

        for (k, v) in entries {
            match k.as_str() {
                "$and" => {
                    if let Some(arr) = v.as_array() {
                        for sub in arr {
                            let sub_plan = self.plan_query(sub, None);
                            match sub_plan.source {
                                CandidateSource::RowList {
                                    rows, exact_match, ..
                                } => {
                                    conjuncts.push(("", sub_plan.plan_name, rows, exact_match));
                                }
                                CandidateSource::AllRows => {
                                    if !sub.as_object().is_some_and(|o| o.is_empty()) {
                                        has_unindexed = true;
                                    }
                                }
                            }
                        }
                    } else {
                        has_unindexed = true;
                    }
                }
                "$or" => {
                    if let Some(arr) = v.as_array() {
                        or_arr_opt = Some(arr);
                    } else {
                        has_unindexed = true;
                    }
                }
                "$nor" => {
                    has_unindexed = true;
                }
                field => {
                    if let Some(fmap) = self.entries.get(field) {
                        if let Some((pname, rows)) = Self::plan_field_eq_or_in(field, fmap, v) {
                            conjuncts.push((field, pname, rows, false));
                        } else {
                            has_unindexed = true;
                        }
                    } else {
                        has_unindexed = true;
                    }
                }
            }
        }

        let or_plan = or_arr_opt.and_then(|arr| {
            if arr.is_empty() {
                return None;
            }
            let mut row_set = BTreeSet::new();
            let mut labels = Vec::with_capacity(arr.len().min(4));
            for sub in arr {
                match self.plan_query(sub, None).source {
                    CandidateSource::RowList { rows, .. } => {
                        row_set.extend(rows);
                        if labels.len() < 4 {
                            if let Some(obj) = sub.as_object() {
                                if let Some((f, _)) = obj.first() {
                                    labels.push(f.as_str());
                                }
                            }
                        }
                    }
                    CandidateSource::AllRows => return None,
                }
            }
            let suffix = if arr.len() > 4 { ",..." } else { "" };
            Some(QueryPlan {
                plan_name: format!("IXSCAN_OR({}{})", labels.join(","), suffix),
                source: CandidateSource::RowList {
                    rows: row_set.into_iter().collect(),
                    exact_match: false,
                    already_sorted: false,
                },
            })
        });

        if conjuncts.is_empty() {
            if let Some(op) = or_plan {
                if !has_unindexed {
                    return op;
                }
            }
            return QueryPlan {
                plan_name: "COLLSCAN".to_string(),
                source: CandidateSource::AllRows,
            };
        }

        conjuncts.sort_by_key(|c| c.2.len());
        let mut acc = conjuncts[0].2.clone();
        let mut distinct_fields: Vec<&str> = Vec::new();
        for (f, _, rows, _) in conjuncts.iter().skip(1) {
            if !f.is_empty() && !distinct_fields.contains(f) {
                distinct_fields.push(f);
            }
            if acc.is_empty() {
                break;
            }
            acc = intersect_sorted(&acc, rows);
        }
        if !conjuncts[0].0.is_empty() && !distinct_fields.contains(&conjuncts[0].0) {
            distinct_fields.insert(0, conjuncts[0].0);
        }

        if let Some(op) = or_plan {
            if let CandidateSource::RowList { rows: ref or_r, .. } = op.source {
                if or_r.len() < acc.len() {
                    return op;
                }
            }
        }

        let plan_name = if distinct_fields.len() >= 2 {
            format!("IXSCAN_AND({})", distinct_fields.join(","))
        } else {
            conjuncts[0].1.clone()
        };
        let exact_match = acc.is_empty()
            || (!has_unindexed && or_arr_opt.is_none() && conjuncts.iter().all(|c| c.3));
        QueryPlan {
            plan_name,
            source: CandidateSource::RowList {
                rows: acc,
                exact_match,
                already_sorted: false,
            },
        }
    }

    fn plan_field_eq_or_in(
        field: &str,
        fmap: &BTreeMap<String, Vec<usize>>,
        cond: &Value,
    ) -> Option<(String, Vec<usize>)> {
        let is_op_obj = cond
            .as_object()
            .is_some_and(|o| !o.is_empty() && o.iter().all(|(k, _)| k.starts_with('$')));
        if !is_op_obj {
            let rows = fmap.get(&cond.to_index_key()).cloned().unwrap_or_default();
            return Some((format!("IXSCAN({})", field), rows));
        }
        let ops = cond.as_object()?;
        if let Some((_, eq_v)) = ops.iter().find(|(k, _)| k == "$eq") {
            let rows = fmap.get(&eq_v.to_index_key()).cloned().unwrap_or_default();
            return Some((format!("IXSCAN({})", field), rows));
        }
        if let Some((_, in_v)) = ops.iter().find(|(k, _)| k == "$in") {
            let rows = if let Some(arr) = in_v.as_array() {
                let mut row_set = BTreeSet::new();
                for item in arr {
                    if let Some(rlist) = fmap.get(&item.to_index_key()) {
                        row_set.extend(rlist.iter().copied());
                    }
                }
                row_set.into_iter().collect()
            } else {
                Vec::new()
            };
            return Some((format!("IXSCAN({})", field), rows));
        }
        None
    }
}

// ============================================================================
// Pure-Rust IEEE-802.3 CRC32 & FNV-1a 64-bit Checksums
// ============================================================================

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            if (c & 1) != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

#[derive(Clone, Copy, Debug)]
pub struct Crc32(u32);

impl Default for Crc32 {
    fn default() -> Self {
        Self(0xFFFF_FFFF)
    }
}

impl Crc32 {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut crc = self.0;
        for &b in data {
            let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
            crc = CRC32_TABLE[idx] ^ (crc >> 8);
        }
        self.0 = crc;
    }

    pub fn finish(self) -> u32 {
        !self.0
    }
}

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut h = Crc32::new();
    h.update(data);
    h.finish()
}

#[derive(Clone, Copy, Debug)]
pub struct Fnv1a64(u64);

impl Default for Fnv1a64 {
    fn default() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl Fnv1a64 {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.0 ^= b as u64;
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    pub fn finish(self) -> u64 {
        self.0
    }
}

pub fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h = Fnv1a64::new();
    h.update(data);
    h.finish()
}

// ============================================================================
// Persistent Offset & Ordered Key Index (<col>.idx.dat)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileFingerprint {
    pub exists: bool,
    pub ino: u64,
    pub len: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub ctime_sec: i64,
    pub ctime_nsec: i32,
    pub sample_hash: u64,
}

impl FileFingerprint {
    pub fn absent() -> Self {
        Self {
            exists: false,
            ino: 0,
            len: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
            sample_hash: 0,
        }
    }

    pub fn for_data_file(path: &Path) -> Result<Self, DbError> {
        Self::compute(path, false)
    }

    pub fn for_meta_file(path: &Path) -> Result<Self, DbError> {
        Self::compute(path, true)
    }

    fn compute(path: &Path, full_hash: bool) -> Result<Self, DbError> {
        let mut file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::absent()),
            Err(e) => {
                return Err(DbError::Io(format!(
                    "Failed to stat/open '{}' for fingerprint: {}",
                    path.display(),
                    e
                )))
            }
        };
        let meta = file
            .metadata()
            .map_err(|e| DbError::Io(format!("Failed reading metadata: {}", e)))?;
        let len = meta.len();

        #[cfg(unix)]
        let (ino, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec) = (
            meta.ino(),
            meta.mtime(),
            meta.mtime_nsec() as u32,
            meta.ctime(),
            meta.ctime_nsec() as i32,
        );

        #[cfg(not(unix))]
        let (ino, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec) = {
            let (ms, mn) = match meta.modified() {
                Ok(t) => match t.duration_since(UNIX_EPOCH) {
                    Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
                    Err(e) => (-(e.duration().as_secs() as i64), 0),
                },
                Err(_) => (0, 0),
            };
            (0u64, ms, mn, 0i64, 0i32)
        };

        let mut h = Fnv1a64::new();
        if full_hash {
            let mut buf = [0u8; 4096];
            loop {
                let n = file
                    .read(&mut buf)
                    .map_err(|e| DbError::Io(format!("Fingerprint hash read failed: {}", e)))?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
        } else {
            let mut buf = [0u8; 512];
            let head_len = (len as usize).min(512);
            if head_len > 0 {
                file.read_exact(&mut buf[..head_len])
                    .map_err(|e| DbError::Io(format!("Fingerprint head read failed: {}", e)))?;
                h.update(&buf[..head_len]);
            }
            if len > 512 {
                file.seek(SeekFrom::Start(len - 512))
                    .map_err(|e| DbError::Io(format!("Fingerprint tail seek failed: {}", e)))?;
                file.read_exact(&mut buf)
                    .map_err(|e| DbError::Io(format!("Fingerprint tail read failed: {}", e)))?;
                h.update(&buf);
            }
        }

        Ok(Self {
            exists: true,
            ino,
            len,
            mtime_sec,
            mtime_nsec,
            ctime_sec,
            ctime_nsec,
            sample_hash: h.finish(),
        })
    }

    fn write_to<W: Write>(&self, w: &mut W) -> std::io::Result<()> {
        w.write_all(&[u8::from(self.exists)])?;
        w.write_all(&self.ino.to_le_bytes())?;
        w.write_all(&self.len.to_le_bytes())?;
        w.write_all(&self.mtime_sec.to_le_bytes())?;
        w.write_all(&self.mtime_nsec.to_le_bytes())?;
        w.write_all(&self.ctime_sec.to_le_bytes())?;
        w.write_all(&self.ctime_nsec.to_le_bytes())?;
        w.write_all(&self.sample_hash.to_le_bytes())
    }

    fn decode(buf: &[u8]) -> Result<Self, DbError> {
        if buf.len() != 49 {
            return Err(DbError::Io("Invalid fingerprint length".to_string()));
        }
        let exists = match buf[0] {
            0 => false,
            1 => true,
            _ => return Err(DbError::Io("Invalid fingerprint exists flag".to_string())),
        };
        Ok(Self {
            exists,
            ino: u64::from_le_bytes(buf[1..9].try_into().unwrap()),
            len: u64::from_le_bytes(buf[9..17].try_into().unwrap()),
            mtime_sec: i64::from_le_bytes(buf[17..25].try_into().unwrap()),
            mtime_nsec: u32::from_le_bytes(buf[25..29].try_into().unwrap()),
            ctime_sec: i64::from_le_bytes(buf[29..37].try_into().unwrap()),
            ctime_nsec: i32::from_le_bytes(buf[37..41].try_into().unwrap()),
            sample_hash: u64::from_le_bytes(buf[41..49].try_into().unwrap()),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RowSpan {
    pub offset: u64,
    pub json_len: u32,
    pub raw_len: u32,
}

#[derive(Clone, Debug)]
pub struct IndexSection {
    pub def: IndexDef,
    pub is_multikey: bool,
    pub has_object: bool,
    pub entries: BTreeMap<Vec<u8>, Vec<u32>>,
}

impl IndexSection {
    fn flags_byte(&self) -> u8 {
        let mut f = 0u8;
        if self.def.unique {
            f |= IDX_FLAG_UNIQUE;
        }
        if self.is_multikey {
            f |= IDX_FLAG_MULTIKEY;
        }
        if self.has_object {
            f |= IDX_FLAG_HAS_OBJECT;
        }
        f
    }

    fn encoded_byte_len(&self) -> u64 {
        let mut total: u64 = 0;
        for (k, plist) in &self.entries {
            total += 4 + (k.len() as u64) + 4 + (plist.len() as u64) * 4;
        }
        total
    }

    pub fn refresh_structural_flags(&mut self) {
        self.is_multikey = self
            .entries
            .range::<[u8], _>((
                Bound::Included(&[0x04u8][..]),
                Bound::Excluded(&[0x05u8][..]),
            ))
            .next()
            .is_some();
        self.has_object = self
            .entries
            .range::<[u8], _>((
                Bound::Included(&[0x03u8][..]),
                Bound::Excluded(&[0x04u8][..]),
            ))
            .next()
            .is_some();
    }
}

#[derive(Clone, Debug)]
pub struct DiskIndexData {
    pub data_fp: FileFingerprint,
    pub meta_fp: FileFingerprint,
    pub rows: Vec<RowSpan>,
    pub sections: Vec<IndexSection>,
}

struct ChecksumWriter<W: Write> {
    inner: W,
    crc: Crc32,
    fnv: Fnv1a64,
}

impl<W: Write> ChecksumWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            crc: Crc32::new(),
            fnv: Fnv1a64::new(),
        }
    }

    fn write_all_checked(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.crc.update(buf);
        self.fnv.update(buf);
        self.inner.write_all(buf)
    }

    fn finish_footer(mut self) -> std::io::Result<W> {
        let crc = self.crc.finish();
        let fnv = self.fnv.finish();
        self.inner.write_all(&crc.to_le_bytes())?;
        self.inner.write_all(&fnv.to_le_bytes())?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for ChecksumWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.crc.update(&buf[..n]);
        self.fnv.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub fn load_index_defs_from_meta(meta_path: &Path) -> Vec<IndexDef> {
    let mut indexes = vec![IndexDef {
        name: "_id_".to_string(),
        field: "_id".to_string(),
        unique: true,
    }];

    if meta_path.exists() {
        if let Ok(raw) = fs::read_to_string(meta_path) {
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
    indexes
}

impl DiskIndexData {
    pub fn empty_for_defs(indexes: Vec<IndexDef>) -> Self {
        let sections = indexes
            .into_iter()
            .map(|def| IndexSection {
                def,
                is_multikey: false,
                has_object: false,
                entries: BTreeMap::new(),
            })
            .collect();
        Self {
            data_fp: FileFingerprint::absent(),
            meta_fp: FileFingerprint::absent(),
            rows: Vec::new(),
            sections,
        }
    }

    pub fn build_from_docs_and_spans(
        rows: Vec<RowSpan>,
        docs: &[Value],
        indexes: Vec<IndexDef>,
        data_fp: FileFingerprint,
        meta_fp: FileFingerprint,
    ) -> Self {
        let mut sections = Vec::with_capacity(indexes.len());
        for def in indexes {
            let mut entries: BTreeMap<Vec<u8>, Vec<u32>> = BTreeMap::new();
            let mut is_multikey = false;
            let mut has_object = false;
            for (row_idx, doc) in docs.iter().enumerate() {
                let (keys, is_arr, is_obj) = extract_doc_ordered_keys(doc, &def.field);
                is_multikey |= is_arr;
                has_object |= is_obj;
                for k in keys {
                    entries.entry(k).or_default().push(row_idx as u32);
                }
            }
            sections.push(IndexSection {
                def,
                is_multikey,
                has_object,
                entries,
            });
        }
        Self {
            data_fp,
            meta_fp,
            rows,
            sections,
        }
    }

    pub fn build_from_files(data_path: &Path, meta_path: &Path) -> Result<Self, DbError> {
        let indexes = load_index_defs_from_meta(meta_path);
        let data_fp = FileFingerprint::for_data_file(data_path)?;
        let meta_fp = FileFingerprint::for_meta_file(meta_path)?;

        let mut sections: Vec<IndexSection> = indexes
            .into_iter()
            .map(|def| IndexSection {
                def,
                is_multikey: false,
                has_object: false,
                entries: BTreeMap::new(),
            })
            .collect();
        let mut rows = Vec::new();

        if data_fp.exists {
            let file =
                File::open(data_path).map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
            let mut reader = BufReader::with_capacity(64 * 1024, file);
            let mut line_buf: Vec<u8> = Vec::with_capacity(512);
            let mut byte_offset: u64 = 0;
            let mut line_no: usize = 0;

            loop {
                line_buf.clear();
                let n = reader
                    .read_until(b'\n', &mut line_buf)
                    .map_err(|e| DbError::Io(format!("Line {} IO error: {}", line_no + 1, e)))?;
                if n == 0 {
                    break;
                }
                line_no += 1;

                let mut start = 0usize;
                while start < line_buf.len() && line_buf[start].is_ascii_whitespace() {
                    start += 1;
                }
                let mut end = line_buf.len();
                while end > start && line_buf[end - 1].is_ascii_whitespace() {
                    end -= 1;
                }

                if start < end {
                    let trimmed = std::str::from_utf8(&line_buf[start..end]).map_err(|e| {
                        DbError::Io(format!("Corrupt UTF-8 at line {}: {}", line_no, e))
                    })?;
                    let doc = parse_json(trimmed).map_err(|e| {
                        DbError::Io(format!("Corrupt record at line {}: {}", line_no, e))
                    })?;

                    let row_idx = u32::try_from(rows.len())
                        .map_err(|_| DbError::Io("Row count exceeds u32::MAX".to_string()))?;
                    let json_len = u32::try_from(end - start)
                        .map_err(|_| DbError::Io("Record length exceeds u32::MAX".to_string()))?;
                    let raw_len = u32::try_from(n)
                        .map_err(|_| DbError::Io("Raw line length exceeds u32::MAX".to_string()))?;

                    rows.push(RowSpan {
                        offset: byte_offset + start as u64,
                        json_len,
                        raw_len,
                    });

                    for sec in &mut sections {
                        let (keys, is_arr, is_obj) = extract_doc_ordered_keys(&doc, &sec.def.field);
                        sec.is_multikey |= is_arr;
                        sec.has_object |= is_obj;
                        for k in keys {
                            sec.entries.entry(k).or_default().push(row_idx);
                        }
                    }
                }
                byte_offset += n as u64;
            }
        }

        Ok(Self {
            data_fp,
            meta_fp,
            rows,
            sections,
        })
    }

    pub fn build_missing_section_from_data(
        data_path: &Path,
        def: IndexDef,
    ) -> Result<IndexSection, DbError> {
        let mut sec = IndexSection {
            def,
            is_multikey: false,
            has_object: false,
            entries: BTreeMap::new(),
        };
        if !data_path.exists() {
            return Ok(sec);
        }
        let file = File::open(data_path).map_err(|e| DbError::Io(format!("Read error: {}", e)))?;
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut line_buf: Vec<u8> = Vec::with_capacity(512);
        let mut row_idx: u32 = 0;
        let mut line_no: usize = 0;
        loop {
            line_buf.clear();
            let n = reader
                .read_until(b'\n', &mut line_buf)
                .map_err(|e| DbError::Io(format!("Line {} IO error: {}", line_no + 1, e)))?;
            if n == 0 {
                break;
            }
            line_no += 1;
            let mut start = 0usize;
            while start < line_buf.len() && line_buf[start].is_ascii_whitespace() {
                start += 1;
            }
            let mut end = line_buf.len();
            while end > start && line_buf[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            if start < end {
                let trimmed = std::str::from_utf8(&line_buf[start..end]).map_err(|e| {
                    DbError::Io(format!("Corrupt UTF-8 at line {}: {}", line_no, e))
                })?;
                let doc = parse_json(trimmed).map_err(|e| {
                    DbError::Io(format!("Corrupt record at line {}: {}", line_no, e))
                })?;
                let (keys, is_arr, is_obj) = extract_doc_ordered_keys(&doc, &sec.def.field);
                sec.is_multikey |= is_arr;
                sec.has_object |= is_obj;
                for k in keys {
                    sec.entries.entry(k).or_default().push(row_idx);
                }
                row_idx += 1;
            }
        }
        Ok(sec)
    }

    pub fn append_rows(
        &mut self,
        new_rows: Vec<RowSpan>,
        new_docs: &[Value],
        new_data_fp: FileFingerprint,
    ) -> Result<(), DbError> {
        let base_idx = self.rows.len();
        self.rows.extend(new_rows);
        for (i, doc) in new_docs.iter().enumerate() {
            let row_idx = u32::try_from(base_idx + i)
                .map_err(|_| DbError::Io("Row count exceeds u32::MAX".to_string()))?;
            for sec in &mut self.sections {
                let (keys, is_arr, is_obj) = extract_doc_ordered_keys(doc, &sec.def.field);
                sec.is_multikey |= is_arr;
                sec.has_object |= is_obj;
                for k in keys {
                    sec.entries.entry(k).or_default().push(row_idx);
                }
            }
        }
        self.data_fp = new_data_fp;
        Ok(())
    }

    pub fn apply_row_updates(
        &mut self,
        new_rows: Vec<RowSpan>,
        modified: &[(usize, Value, Value)],
        new_data_fp: FileFingerprint,
    ) {
        self.rows = new_rows;
        for sec in &mut self.sections {
            for (row_idx, old_doc, new_doc) in modified {
                let r32 = *row_idx as u32;
                let (old_keys, _, _) = extract_doc_ordered_keys(old_doc, &sec.def.field);
                let (new_keys, _, _) = extract_doc_ordered_keys(new_doc, &sec.def.field);
                for k in &old_keys {
                    if !new_keys.contains(k) {
                        if let Some(plist) = sec.entries.get_mut(k) {
                            if let Ok(pos) = plist.binary_search(&r32) {
                                plist.remove(pos);
                            }
                            if plist.is_empty() {
                                sec.entries.remove(k);
                            }
                        }
                    }
                }
                for k in new_keys {
                    if !old_keys.contains(&k) {
                        let plist = sec.entries.entry(k).or_default();
                        if let Err(pos) = plist.binary_search(&r32) {
                            plist.insert(pos, r32);
                        }
                    }
                }
            }
            sec.refresh_structural_flags();
        }
        self.data_fp = new_data_fp;
    }

    pub fn apply_row_deletes(
        &mut self,
        old_doc_count: usize,
        deleted_rows: &BTreeSet<usize>,
        new_rows: Vec<RowSpan>,
        new_data_fp: FileFingerprint,
    ) {
        let mut remap: Vec<Option<u32>> = vec![None; old_doc_count];
        let mut next_id = 0u32;
        for (old_idx, slot) in remap.iter_mut().enumerate() {
            if !deleted_rows.contains(&old_idx) {
                *slot = Some(next_id);
                next_id += 1;
            }
        }
        self.rows = new_rows;
        for sec in &mut self.sections {
            let mut empty_keys: Vec<Vec<u8>> = Vec::new();
            for (k, plist) in &mut sec.entries {
                let mut write_idx = 0usize;
                for read_idx in 0..plist.len() {
                    let old_r = plist[read_idx] as usize;
                    if let Some(new_r) = remap.get(old_r).copied().flatten() {
                        plist[write_idx] = new_r;
                        write_idx += 1;
                    }
                }
                plist.truncate(write_idx);
                if plist.is_empty() {
                    empty_keys.push(k.clone());
                }
            }
            for k in empty_keys {
                sec.entries.remove(&k);
            }
            sec.refresh_structural_flags();
        }
        self.data_fp = new_data_fp;
    }

    pub fn write_atomic(&self, tmp_path: &Path, final_path: &Path) -> Result<(), DbError> {
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let file = opts.open(tmp_path).map_err(|e| {
            DbError::Io(format!(
                "Failed to create temp index cache '{}': {}",
                tmp_path.display(),
                e
            ))
        })?;
        #[cfg(unix)]
        {
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }

        let row_table_bytes = (self.rows.len() as u64) * 16;
        let mut dir_bytes: u64 = 0;
        for sec in &self.sections {
            dir_bytes +=
                4 + sec.def.name.len() as u64 + 4 + sec.def.field.len() as u64 + 1 + 8 + 8 + 4;
        }
        let mut cur_sec_offset = (HEADER_BYTES as u64) + row_table_bytes + dir_bytes;

        let mut cw = ChecksumWriter::new(BufWriter::with_capacity(64 * 1024, file));
        // Header
        cw.write_all_checked(IDX_DAT_MAGIC)
            .and_then(|_| cw.write_all_checked(&IDX_DAT_VERSION.to_le_bytes()))
            .and_then(|_| cw.write_all_checked(&IDX_DAT_KEY_CODEC_VERSION.to_le_bytes()))
            .map_err(|e| DbError::Io(format!("Failed writing .idx.dat header: {}", e)))?;
        self.data_fp
            .write_to(&mut cw)
            .and_then(|_| self.meta_fp.write_to(&mut cw))
            .and_then(|_| cw.write_all_checked(&(self.rows.len() as u64).to_le_bytes()))
            .and_then(|_| cw.write_all_checked(&(self.sections.len() as u32).to_le_bytes()))
            .map_err(|e| DbError::Io(format!("Failed writing .idx.dat header: {}", e)))?;

        // Row Offset Table
        for r in &self.rows {
            cw.write_all_checked(&r.offset.to_le_bytes())
                .and_then(|_| cw.write_all_checked(&r.json_len.to_le_bytes()))
                .and_then(|_| cw.write_all_checked(&r.raw_len.to_le_bytes()))
                .map_err(|e| DbError::Io(format!("Failed writing .idx.dat rows: {}", e)))?;
        }

        // Index Directory
        for sec in &self.sections {
            let sec_len = sec.encoded_byte_len();
            let name_bytes = sec.def.name.as_bytes();
            let field_bytes = sec.def.field.as_bytes();
            cw.write_all_checked(&(name_bytes.len() as u32).to_le_bytes())
                .and_then(|_| cw.write_all_checked(name_bytes))
                .and_then(|_| cw.write_all_checked(&(field_bytes.len() as u32).to_le_bytes()))
                .and_then(|_| cw.write_all_checked(field_bytes))
                .and_then(|_| cw.write_all_checked(&[sec.flags_byte()]))
                .and_then(|_| cw.write_all_checked(&cur_sec_offset.to_le_bytes()))
                .and_then(|_| cw.write_all_checked(&sec_len.to_le_bytes()))
                .and_then(|_| cw.write_all_checked(&(sec.entries.len() as u32).to_le_bytes()))
                .map_err(|e| DbError::Io(format!("Failed writing .idx.dat dir: {}", e)))?;
            cur_sec_offset += sec_len;
        }

        // Index Key Sections
        for sec in &self.sections {
            for (k, plist) in &sec.entries {
                cw.write_all_checked(&(k.len() as u32).to_le_bytes())
                    .and_then(|_| cw.write_all_checked(k))
                    .and_then(|_| cw.write_all_checked(&(plist.len() as u32).to_le_bytes()))
                    .map_err(|e| DbError::Io(format!("Failed writing .idx.dat section: {}", e)))?;
                for &r in plist {
                    cw.write_all_checked(&r.to_le_bytes()).map_err(|e| {
                        DbError::Io(format!("Failed writing .idx.dat postings: {}", e))
                    })?;
                }
            }
        }

        let mut bw = cw
            .finish_footer()
            .map_err(|e| DbError::Io(format!("Failed writing .idx.dat footer: {}", e)))?;
        bw.flush()
            .map_err(|e| DbError::Io(format!("Failed flushing .idx.dat: {}", e)))?;
        let f = bw
            .into_inner()
            .map_err(|e| DbError::Io(format!("Failed finishing .idx.dat: {}", e)))?;
        f.sync_all()
            .map_err(|e| DbError::Io(format!("fsync failed on .idx.dat: {}", e)))?;

        fs::rename(tmp_path, final_path)
            .map_err(|e| DbError::Io(format!("Atomic rename failed on .idx.dat: {}", e)))?;
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(final_path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct IndexDirEntry {
    def: IndexDef,
    is_multikey: bool,
    has_object: bool,
    section_offset: u64,
    section_len: u64,
    key_count: u32,
}

pub struct DiskIndexReader {
    file: RefCell<File>,
    data_fp: FileFingerprint,
    meta_fp: FileFingerprint,
    rows: Vec<RowSpan>,
    defs: Vec<IndexDef>,
    dir_entries: Vec<IndexDirEntry>,
    section_cache: RefCell<Vec<Option<Rc<IndexSection>>>>,
}

impl DiskIndexReader {
    pub fn open_verified(
        data_path: &Path,
        meta_path: &Path,
        idx_dat_path: &Path,
    ) -> Result<Self, DbError> {
        let actual_data_fp = FileFingerprint::for_data_file(data_path)?;
        let actual_meta_fp = FileFingerprint::for_meta_file(meta_path)?;
        if !actual_data_fp.exists {
            return Err(DbError::Io(
                "Collection data file does not exist".to_string(),
            ));
        }

        let file = File::open(idx_dat_path)
            .map_err(|e| DbError::Io(format!("Failed to open .idx.dat: {}", e)))?;
        let file_len = file
            .metadata()
            .map_err(|e| DbError::Io(format!("Failed to stat .idx.dat: {}", e)))?
            .len();

        if file_len < (HEADER_BYTES + FOOTER_BYTES) as u64 {
            return Err(DbError::Io("Truncated .idx.dat file".to_string()));
        }

        let mut br = BufReader::with_capacity(64 * 1024, file);
        let mut crc = Crc32::new();
        let mut fnv = Fnv1a64::new();

        let mut hdr = [0u8; HEADER_BYTES];
        br.read_exact(&mut hdr)
            .map_err(|e| DbError::Io(format!("Failed reading .idx.dat header: {}", e)))?;
        crc.update(&hdr);
        fnv.update(&hdr);

        if &hdr[0..8] != IDX_DAT_MAGIC {
            return Err(DbError::Io("Invalid .idx.dat magic".to_string()));
        }
        let version = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
        let key_ver = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
        if version != IDX_DAT_VERSION || key_ver != IDX_DAT_KEY_CODEC_VERSION {
            return Err(DbError::Io("Unsupported .idx.dat version".to_string()));
        }

        let data_fp = FileFingerprint::decode(&hdr[16..65])?;
        let meta_fp = FileFingerprint::decode(&hdr[65..114])?;
        if data_fp != actual_data_fp || meta_fp != actual_meta_fp {
            return Err(DbError::Io("Stale .idx.dat fingerprint".to_string()));
        }

        let doc_count_u64 = u64::from_le_bytes(hdr[114..122].try_into().unwrap());
        let index_count = u32::from_le_bytes(hdr[122..126].try_into().unwrap()) as usize;

        if doc_count_u64 > u32::MAX as u64 || index_count > MAX_INDEX_COUNT {
            return Err(DbError::Io("Corrupt .idx.dat counts".to_string()));
        }
        let doc_count = doc_count_u64 as usize;
        let row_table_bytes = doc_count
            .checked_mul(16)
            .ok_or_else(|| DbError::Io("Row table overflow".to_string()))?;
        let body_limit = file_len - FOOTER_BYTES as u64;
        if (HEADER_BYTES as u64)
            .checked_add(row_table_bytes as u64)
            .is_none_or(|end| end > body_limit)
        {
            return Err(DbError::Io(
                "Truncated .idx.dat row offset table".to_string(),
            ));
        }

        let mut row_buf = vec![0u8; row_table_bytes];
        br.read_exact(&mut row_buf)
            .map_err(|e| DbError::Io(format!("Failed reading .idx.dat row table: {}", e)))?;
        crc.update(&row_buf);
        fnv.update(&row_buf);

        let mut rows = Vec::with_capacity(doc_count);
        for chunk in row_buf.as_chunks::<16>().0 {
            let offset = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
            let json_len = u32::from_le_bytes(chunk[8..12].try_into().unwrap());
            let raw_len = u32::from_le_bytes(chunk[12..16].try_into().unwrap());
            let span_end = offset
                .checked_add(json_len as u64)
                .ok_or_else(|| DbError::Io("Corrupt row offset overflow".to_string()))?;
            if span_end > actual_data_fp.len || raw_len < json_len {
                return Err(DbError::Io(
                    "Out-of-bounds row span in .idx.dat".to_string(),
                ));
            }
            rows.push(RowSpan {
                offset,
                json_len,
                raw_len,
            });
        }

        let mut pos = (HEADER_BYTES as u64) + (row_table_bytes as u64);
        let mut dir_entries = Vec::with_capacity(index_count);
        let mut defs = Vec::with_capacity(index_count);

        for _ in 0..index_count {
            let name =
                Self::read_checked_string(&mut br, &mut crc, &mut fnv, &mut pos, body_limit)?;
            let field =
                Self::read_checked_string(&mut br, &mut crc, &mut fnv, &mut pos, body_limit)?;

            if pos + 21 > body_limit {
                return Err(DbError::Io(
                    "Truncated .idx.dat directory entry".to_string(),
                ));
            }
            let mut tail = [0u8; 21];
            br.read_exact(&mut tail)
                .map_err(|e| DbError::Io(format!("Failed reading .idx.dat dir entry: {}", e)))?;
            crc.update(&tail);
            fnv.update(&tail);
            pos += 21;

            let flags = tail[0];
            if flags > 0b111 {
                return Err(DbError::Io("Invalid .idx.dat flags".to_string()));
            }
            let section_offset = u64::from_le_bytes(tail[1..9].try_into().unwrap());
            let section_len = u64::from_le_bytes(tail[9..17].try_into().unwrap());
            let key_count = u32::from_le_bytes(tail[17..21].try_into().unwrap());

            let def = IndexDef {
                name,
                field,
                unique: (flags & IDX_FLAG_UNIQUE) != 0,
            };
            defs.push(def.clone());
            dir_entries.push(IndexDirEntry {
                def,
                is_multikey: (flags & IDX_FLAG_MULTIKEY) != 0,
                has_object: (flags & IDX_FLAG_HAS_OBJECT) != 0,
                section_offset,
                section_len,
                key_count,
            });
        }

        // Verify section boundaries and exact contiguous packing
        let mut expected_sec_off = pos;
        for de in &dir_entries {
            if de.section_offset != expected_sec_off {
                return Err(DbError::Io(
                    "Non-contiguous .idx.dat section offset".to_string(),
                ));
            }
            let sec_end = de
                .section_offset
                .checked_add(de.section_len)
                .ok_or_else(|| DbError::Io("Section length overflow in .idx.dat".to_string()))?;
            if sec_end > body_limit {
                return Err(DbError::Io(
                    "Section extends past .idx.dat body".to_string(),
                ));
            }
            expected_sec_off = sec_end;
        }
        if expected_sec_off != body_limit {
            return Err(DbError::Io(
                "Trailing bytes in .idx.dat sections".to_string(),
            ));
        }

        // Stream remaining bytes [pos .. body_limit] to verify full-file checksums
        let mut remaining = body_limit - pos;
        let mut chunk_buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = (remaining as usize).min(chunk_buf.len());
            br.read_exact(&mut chunk_buf[..want])
                .map_err(|e| DbError::Io(format!("Failed reading .idx.dat sections: {}", e)))?;
            crc.update(&chunk_buf[..want]);
            fnv.update(&chunk_buf[..want]);
            remaining -= want as u64;
        }

        let mut footer = [0u8; FOOTER_BYTES];
        br.read_exact(&mut footer)
            .map_err(|e| DbError::Io(format!("Failed reading .idx.dat footer: {}", e)))?;
        let exp_crc = u32::from_le_bytes(footer[0..4].try_into().unwrap());
        let exp_fnv = u64::from_le_bytes(footer[4..12].try_into().unwrap());
        if crc.finish() != exp_crc || fnv.finish() != exp_fnv {
            return Err(DbError::Io("Checksum mismatch in .idx.dat".to_string()));
        }

        let cache_len = dir_entries.len();
        Ok(Self {
            file: RefCell::new(br.into_inner()),
            data_fp,
            meta_fp,
            rows,
            defs,
            dir_entries,
            section_cache: RefCell::new(vec![None; cache_len]),
        })
    }

    fn read_checked_string<R: Read>(
        r: &mut R,
        crc: &mut Crc32,
        fnv: &mut Fnv1a64,
        pos: &mut u64,
        limit: u64,
    ) -> Result<String, DbError> {
        if *pos + 4 > limit {
            return Err(DbError::Io("Truncated .idx.dat string length".to_string()));
        }
        let mut len_b = [0u8; 4];
        r.read_exact(&mut len_b)
            .map_err(|e| DbError::Io(format!("Failed reading .idx.dat string len: {}", e)))?;
        crc.update(&len_b);
        fnv.update(&len_b);
        *pos += 4;

        let slen = u32::from_le_bytes(len_b) as usize;
        if slen > MAX_NAME_LEN || *pos + (slen as u64) > limit {
            return Err(DbError::Io("Invalid .idx.dat string length".to_string()));
        }
        let mut sbuf = vec![0u8; slen];
        r.read_exact(&mut sbuf)
            .map_err(|e| DbError::Io(format!("Failed reading .idx.dat string: {}", e)))?;
        crc.update(&sbuf);
        fnv.update(&sbuf);
        *pos += slen as u64;

        String::from_utf8(sbuf)
            .map_err(|_| DbError::Io("Invalid UTF-8 string in .idx.dat".to_string()))
    }

    pub fn doc_count(&self) -> usize {
        self.rows.len()
    }

    pub fn rows(&self) -> &[RowSpan] {
        &self.rows
    }

    pub fn index_defs(&self) -> &[IndexDef] {
        &self.defs
    }

    pub fn data_fp(&self) -> &FileFingerprint {
        &self.data_fp
    }

    pub fn meta_fp(&self) -> &FileFingerprint {
        &self.meta_fp
    }

    pub fn load_section(&self, field: &str) -> Result<Option<Rc<IndexSection>>, DbError> {
        let Some(idx) = self.dir_entries.iter().position(|d| d.def.field == field) else {
            return Ok(None);
        };
        if let Some(cached) = self.section_cache.borrow()[idx].as_ref() {
            return Ok(Some(Rc::clone(cached)));
        }

        let de = &self.dir_entries[idx];
        let sec_len_usize = usize::try_from(de.section_len)
            .map_err(|_| DbError::Io("Section too large for platform".to_string()))?;
        let mut sec_buf = vec![0u8; sec_len_usize];
        {
            let mut f = self.file.borrow_mut();
            f.seek(SeekFrom::Start(de.section_offset))
                .map_err(|e| DbError::Io(format!("Failed seeking .idx.dat section: {}", e)))?;
            f.read_exact(&mut sec_buf)
                .map_err(|e| DbError::Io(format!("Failed reading .idx.dat section: {}", e)))?;
        }

        let mut cursor = 0usize;
        let mut entries = BTreeMap::new();
        let doc_count = self.rows.len() as u32;
        let mut prev_key: Option<&[u8]> = None;

        for _ in 0..de.key_count {
            if cursor + 4 > sec_buf.len() {
                return Err(DbError::Io(
                    "Truncated key len in .idx.dat section".to_string(),
                ));
            }
            let klen = u32::from_le_bytes(sec_buf[cursor..cursor + 4].try_into().unwrap()) as usize;
            cursor += 4;
            if cursor + klen + 4 > sec_buf.len() {
                return Err(DbError::Io(
                    "Truncated key data in .idx.dat section".to_string(),
                ));
            }
            let key_slice = &sec_buf[cursor..cursor + klen];
            cursor += klen;
            if let Some(pk) = prev_key {
                if key_slice <= pk {
                    return Err(DbError::Io(
                        "Unsorted or duplicate key in .idx.dat section".to_string(),
                    ));
                }
            }
            prev_key = Some(key_slice);

            let pcount =
                u32::from_le_bytes(sec_buf[cursor..cursor + 4].try_into().unwrap()) as usize;
            cursor += 4;
            let pbytes = pcount
                .checked_mul(4)
                .ok_or_else(|| DbError::Io("Posting count overflow in .idx.dat".to_string()))?;
            if pcount == 0 || cursor + pbytes > sec_buf.len() {
                return Err(DbError::Io(
                    "Corrupt posting list in .idx.dat section".to_string(),
                ));
            }
            let mut plist = Vec::with_capacity(pcount);
            let mut prev_r: Option<u32> = None;
            for pchunk in sec_buf[cursor..cursor + pbytes].as_chunks::<4>().0 {
                let r = u32::from_le_bytes(*pchunk);
                if r >= doc_count || prev_r.is_some_and(|pr| r <= pr) {
                    return Err(DbError::Io(
                        "Invalid or unsorted row index in .idx.dat".to_string(),
                    ));
                }
                prev_r = Some(r);
                plist.push(r);
            }
            cursor += pbytes;
            entries.insert(key_slice.to_vec(), plist);
        }

        if cursor != sec_buf.len() {
            return Err(DbError::Io(
                "Trailing bytes in .idx.dat section".to_string(),
            ));
        }

        let sec = Rc::new(IndexSection {
            def: de.def.clone(),
            is_multikey: de.is_multikey,
            has_object: de.has_object,
            entries,
        });
        self.section_cache.borrow_mut()[idx] = Some(Rc::clone(&sec));
        Ok(Some(sec))
    }

    pub fn into_data(self) -> Result<DiskIndexData, DbError> {
        let mut sections = Vec::with_capacity(self.dir_entries.len());
        for de in &self.dir_entries {
            let sec = self
                .load_section(&de.def.field)?
                .ok_or_else(|| DbError::Io("Missing index section".to_string()))?;
            sections.push((*sec).clone());
        }
        Ok(DiskIndexData {
            data_fp: self.data_fp,
            meta_fp: self.meta_fp,
            rows: self.rows,
            sections,
        })
    }

    pub fn plan_query(&self, filter: &Value, sort: Option<&Value>) -> QueryPlan {
        plan_query_with_backend(self, filter, sort)
    }
}

impl DiskIndexData {
    pub fn plan_query(&self, filter: &Value, sort: Option<&Value>) -> QueryPlan {
        plan_query_with_backend(self, filter, sort)
    }
}

// ============================================================================
// Expanded Query Planner (#6 PERF-02)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CandidateSource {
    AllRows,
    RowList {
        rows: Vec<usize>,
        exact_match: bool,
        already_sorted: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryPlan {
    pub plan_name: String,
    pub source: CandidateSource,
}

trait IndexBackend {
    fn index_flags(&self, field: &str) -> Option<(bool, bool, bool)>;
    fn lookup_key(&self, field: &str, key: &[u8]) -> Result<Vec<usize>, DbError>;
    fn range_keys(
        &self,
        field: &str,
        lo: Bound<&[u8]>,
        hi: Bound<&[u8]>,
    ) -> Result<Vec<usize>, DbError>;
    fn scan_sorted(&self, field: &str, desc: bool) -> Result<Vec<usize>, DbError>;
    fn scan_range_sorted(
        &self,
        field: &str,
        lo: Bound<&[u8]>,
        hi: Bound<&[u8]>,
        desc: bool,
    ) -> Result<Vec<usize>, DbError>;
}

fn collect_range_rows(
    entries: &BTreeMap<Vec<u8>, Vec<u32>>,
    lo: Bound<&[u8]>,
    hi: Bound<&[u8]>,
) -> Vec<usize> {
    if !is_nonempty_range(lo, hi) {
        return Vec::new();
    }
    let mut row_set = BTreeSet::new();
    for (_, plist) in entries.range::<[u8], _>((lo, hi)) {
        row_set.extend(plist.iter().map(|&r| r as usize));
    }
    row_set.into_iter().collect()
}

fn collect_sorted_rows(entries: &BTreeMap<Vec<u8>, Vec<u32>>, desc: bool) -> Vec<usize> {
    let mut out = Vec::new();
    if desc {
        for (_, plist) in entries.iter().rev() {
            out.extend(plist.iter().map(|&r| r as usize));
        }
    } else {
        for plist in entries.values() {
            out.extend(plist.iter().map(|&r| r as usize));
        }
    }
    out
}

fn collect_range_sorted_rows(
    entries: &BTreeMap<Vec<u8>, Vec<u32>>,
    lo: Bound<&[u8]>,
    hi: Bound<&[u8]>,
    desc: bool,
) -> Vec<usize> {
    if !is_nonempty_range(lo, hi) {
        return Vec::new();
    }
    let mut out = Vec::new();
    if desc {
        for (_, plist) in entries.range::<[u8], _>((lo, hi)).rev() {
            out.extend(plist.iter().map(|&r| r as usize));
        }
    } else {
        for (_, plist) in entries.range::<[u8], _>((lo, hi)) {
            out.extend(plist.iter().map(|&r| r as usize));
        }
    }
    out
}

impl IndexBackend for DiskIndexReader {
    fn index_flags(&self, field: &str) -> Option<(bool, bool, bool)> {
        self.dir_entries
            .iter()
            .find(|de| de.def.field == field)
            .map(|de| (de.def.unique, de.is_multikey, de.has_object))
    }

    fn lookup_key(&self, field: &str, key: &[u8]) -> Result<Vec<usize>, DbError> {
        let Some(sec) = self.load_section(field)? else {
            return Ok(Vec::new());
        };
        Ok(sec
            .entries
            .get(key)
            .map(|v| v.iter().map(|&r| r as usize).collect())
            .unwrap_or_default())
    }

    fn range_keys(
        &self,
        field: &str,
        lo: Bound<&[u8]>,
        hi: Bound<&[u8]>,
    ) -> Result<Vec<usize>, DbError> {
        let Some(sec) = self.load_section(field)? else {
            return Ok(Vec::new());
        };
        Ok(collect_range_rows(&sec.entries, lo, hi))
    }

    fn scan_sorted(&self, field: &str, desc: bool) -> Result<Vec<usize>, DbError> {
        let Some(sec) = self.load_section(field)? else {
            return Ok(Vec::new());
        };
        Ok(collect_sorted_rows(&sec.entries, desc))
    }

    fn scan_range_sorted(
        &self,
        field: &str,
        lo: Bound<&[u8]>,
        hi: Bound<&[u8]>,
        desc: bool,
    ) -> Result<Vec<usize>, DbError> {
        let Some(sec) = self.load_section(field)? else {
            return Ok(Vec::new());
        };
        Ok(collect_range_sorted_rows(&sec.entries, lo, hi, desc))
    }
}

impl IndexBackend for DiskIndexData {
    fn index_flags(&self, field: &str) -> Option<(bool, bool, bool)> {
        self.sections
            .iter()
            .find(|s| s.def.field == field)
            .map(|s| (s.def.unique, s.is_multikey, s.has_object))
    }

    fn lookup_key(&self, field: &str, key: &[u8]) -> Result<Vec<usize>, DbError> {
        let Some(sec) = self.sections.iter().find(|s| s.def.field == field) else {
            return Ok(Vec::new());
        };
        Ok(sec
            .entries
            .get(key)
            .map(|v| v.iter().map(|&r| r as usize).collect())
            .unwrap_or_default())
    }

    fn range_keys(
        &self,
        field: &str,
        lo: Bound<&[u8]>,
        hi: Bound<&[u8]>,
    ) -> Result<Vec<usize>, DbError> {
        let Some(sec) = self.sections.iter().find(|s| s.def.field == field) else {
            return Ok(Vec::new());
        };
        Ok(collect_range_rows(&sec.entries, lo, hi))
    }

    fn scan_sorted(&self, field: &str, desc: bool) -> Result<Vec<usize>, DbError> {
        let Some(sec) = self.sections.iter().find(|s| s.def.field == field) else {
            return Ok(Vec::new());
        };
        Ok(collect_sorted_rows(&sec.entries, desc))
    }

    fn scan_range_sorted(
        &self,
        field: &str,
        lo: Bound<&[u8]>,
        hi: Bound<&[u8]>,
        desc: bool,
    ) -> Result<Vec<usize>, DbError> {
        let Some(sec) = self.sections.iter().find(|s| s.def.field == field) else {
            return Ok(Vec::new());
        };
        Ok(collect_range_sorted_rows(&sec.entries, lo, hi, desc))
    }
}

fn is_scalar_or_null(v: &Value) -> bool {
    matches!(
        v,
        Value::Null | Value::Bool(_) | Value::Int(_) | Value::Float(_) | Value::Str(_)
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RangeCategory {
    Number,
    Str,
    Bool,
}

impl RangeCategory {
    fn for_value(v: &Value) -> Option<Self> {
        match v {
            Value::Int(_) => Some(RangeCategory::Number),
            Value::Float(f) if !f.is_nan() => Some(RangeCategory::Number),
            Value::Str(_) => Some(RangeCategory::Str),
            Value::Bool(_) => Some(RangeCategory::Bool),
            _ => None,
        }
    }

    fn bounds(&self) -> (Vec<u8>, Vec<u8>) {
        match self {
            RangeCategory::Number => (vec![0x01], vec![0x02]),
            RangeCategory::Str => (vec![0x02], vec![0x03]),
            RangeCategory::Bool => (vec![0x05], vec![0x06]),
        }
    }
}

fn bound_as_ref(b: &Bound<Vec<u8>>) -> Bound<&[u8]> {
    match b {
        Bound::Included(v) => Bound::Included(v.as_slice()),
        Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
        Bound::Unbounded => Bound::Unbounded,
    }
}

fn is_nonempty_range(lo: Bound<&[u8]>, hi: Bound<&[u8]>) -> bool {
    match (lo, hi) {
        (Bound::Included(a), Bound::Included(b)) => a <= b,
        (Bound::Included(a), Bound::Excluded(b))
        | (Bound::Excluded(a), Bound::Included(b))
        | (Bound::Excluded(a), Bound::Excluded(b)) => a < b,
        _ => true,
    }
}

fn tighten_lower(cur: Bound<Vec<u8>>, next: Bound<Vec<u8>>) -> Bound<Vec<u8>> {
    match (cur, next) {
        (Bound::Unbounded, b) | (b, Bound::Unbounded) => b,
        (Bound::Included(a), Bound::Included(b)) => {
            if a >= b {
                Bound::Included(a)
            } else {
                Bound::Included(b)
            }
        }
        (Bound::Excluded(a), Bound::Excluded(b)) => {
            if a >= b {
                Bound::Excluded(a)
            } else {
                Bound::Excluded(b)
            }
        }
        (Bound::Excluded(a), Bound::Included(b)) => {
            if a >= b {
                Bound::Excluded(a)
            } else {
                Bound::Included(b)
            }
        }
        (Bound::Included(a), Bound::Excluded(b)) => {
            if b >= a {
                Bound::Excluded(b)
            } else {
                Bound::Included(a)
            }
        }
    }
}

fn tighten_upper(cur: Bound<Vec<u8>>, next: Bound<Vec<u8>>) -> Bound<Vec<u8>> {
    match (cur, next) {
        (Bound::Unbounded, b) | (b, Bound::Unbounded) => b,
        (Bound::Included(a), Bound::Included(b)) => {
            if a <= b {
                Bound::Included(a)
            } else {
                Bound::Included(b)
            }
        }
        (Bound::Excluded(a), Bound::Excluded(b)) => {
            if a <= b {
                Bound::Excluded(a)
            } else {
                Bound::Excluded(b)
            }
        }
        (Bound::Excluded(a), Bound::Included(b)) => {
            if a <= b {
                Bound::Excluded(a)
            } else {
                Bound::Included(b)
            }
        }
        (Bound::Included(a), Bound::Excluded(b)) => {
            if b <= a {
                Bound::Excluded(b)
            } else {
                Bound::Included(a)
            }
        }
    }
}

fn intersect_sorted(a: &[usize], b: &[usize]) -> Vec<usize> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    if a.len() * 16 < b.len() {
        let mut out = Vec::with_capacity(a.len());
        for &x in a {
            if b.binary_search(&x).is_ok() {
                out.push(x);
            }
        }
        return out;
    }
    if b.len() * 16 < a.len() {
        let mut out = Vec::with_capacity(b.len());
        for &x in b {
            if a.binary_search(&x).is_ok() {
                out.push(x);
            }
        }
        return out;
    }
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

type RangeBoundsPair = (Bound<Vec<u8>>, Bound<Vec<u8>>);

#[derive(Clone, Debug)]
struct FieldCandPlan {
    field: String,
    plan_name: String,
    rows: Vec<usize>,
    exact_match: bool,
    is_unique_eq_hit: bool,
    single_range_bounds: Option<RangeBoundsPair>,
    is_eq_single_field_sortable: bool,
}

fn plan_field_condition<B: IndexBackend>(
    backend: &B,
    field: &str,
    cond: &Value,
) -> Result<Option<FieldCandPlan>, DbError> {
    let Some((unique, is_multikey, has_object)) = backend.index_flags(field) else {
        return Ok(None);
    };
    let is_op_obj = cond
        .as_object()
        .is_some_and(|o| !o.is_empty() && o.iter().all(|(k, _)| k.starts_with('$')));

    if !is_op_obj {
        let rows = backend.lookup_key(field, &cond.to_ordered_index_key())?;
        let exact = !is_multikey && !has_object && is_scalar_or_null(cond);
        return Ok(Some(FieldCandPlan {
            field: field.to_string(),
            plan_name: format!("IXSCAN({})", field),
            is_unique_eq_hit: unique && rows.len() <= 1,
            rows,
            exact_match: exact,
            single_range_bounds: None,
            is_eq_single_field_sortable: !is_multikey && !has_object,
        }));
    }

    let Some(ops) = cond.as_object() else {
        return Ok(None);
    };

    if let Some((_, eq_v)) = ops.iter().find(|(k, _)| k == "$eq") {
        let rows = backend.lookup_key(field, &eq_v.to_ordered_index_key())?;
        let exact = ops.len() == 1 && !is_multikey && !has_object && is_scalar_or_null(eq_v);
        return Ok(Some(FieldCandPlan {
            field: field.to_string(),
            plan_name: format!("IXSCAN({})", field),
            is_unique_eq_hit: unique && rows.len() <= 1,
            rows,
            exact_match: exact,
            single_range_bounds: None,
            is_eq_single_field_sortable: ops.len() == 1 && !is_multikey && !has_object,
        }));
    }

    if let Some((_, in_v)) = ops.iter().find(|(k, _)| k == "$in") {
        let (rows, all_scalar) = if let Some(arr) = in_v.as_array() {
            let mut key_set = BTreeSet::new();
            let mut scalars = true;
            for item in arr {
                if !is_scalar_or_null(item) {
                    scalars = false;
                }
                key_set.insert(item.to_ordered_index_key());
            }
            let mut row_set = BTreeSet::new();
            for k in key_set {
                row_set.extend(backend.lookup_key(field, &k)?);
            }
            (row_set.into_iter().collect(), scalars)
        } else {
            (Vec::new(), true)
        };
        let exact = ops.len() == 1 && !is_multikey && !has_object && all_scalar;
        return Ok(Some(FieldCandPlan {
            field: field.to_string(),
            plan_name: format!("IXSCAN({})", field),
            is_unique_eq_hit: false,
            rows,
            exact_match: exact,
            single_range_bounds: None,
            is_eq_single_field_sortable: false,
        }));
    }

    // Range operators: $gt, $gte, $lt, $lte
    let range_ops: Vec<(&str, &Value)> = ops
        .iter()
        .filter(|(k, _)| matches!(k.as_str(), "$gt" | "$gte" | "$lt" | "$lte"))
        .map(|(k, v)| (k.as_str(), v))
        .collect();

    if !range_ops.is_empty() {
        let all_ops_are_range = range_ops.len() == ops.len();
        if !is_multikey {
            let mut category: Option<RangeCategory> = None;
            let mut lo = Bound::Unbounded;
            let mut hi = Bound::Unbounded;
            let mut empty = false;

            for (op, target) in &range_ops {
                let Some(cat) = RangeCategory::for_value(target) else {
                    empty = true;
                    break;
                };
                if let Some(prev) = category {
                    if prev != cat {
                        empty = true;
                        break;
                    }
                } else {
                    category = Some(cat);
                    let (cmin, cmax_excl) = cat.bounds();
                    lo = Bound::Included(cmin);
                    hi = Bound::Excluded(cmax_excl);
                }
                let tkey = target.to_ordered_index_key();
                match *op {
                    "$gt" => lo = tighten_lower(lo, Bound::Excluded(tkey)),
                    "$gte" => lo = tighten_lower(lo, Bound::Included(tkey)),
                    "$lt" => hi = tighten_upper(hi, Bound::Excluded(tkey)),
                    "$lte" => hi = tighten_upper(hi, Bound::Included(tkey)),
                    _ => {}
                }
            }

            if empty || !is_nonempty_range(bound_as_ref(&lo), bound_as_ref(&hi)) {
                return Ok(Some(FieldCandPlan {
                    field: field.to_string(),
                    plan_name: format!("IXSCAN_RANGE({})", field),
                    rows: Vec::new(),
                    exact_match: all_ops_are_range,
                    is_unique_eq_hit: false,
                    single_range_bounds: Some((lo, hi)),
                    is_eq_single_field_sortable: false,
                }));
            }

            let rows = backend.range_keys(field, bound_as_ref(&lo), bound_as_ref(&hi))?;
            return Ok(Some(FieldCandPlan {
                field: field.to_string(),
                plan_name: format!("IXSCAN_RANGE({})", field),
                rows,
                exact_match: all_ops_are_range && !has_object,
                is_unique_eq_hit: false,
                single_range_bounds: Some((lo, hi)),
                is_eq_single_field_sortable: false,
            }));
        } else {
            // Multikey range soundness: evaluate each bound separately against its
            // own comparable category bounds and intersect candidate row IDs.
            let mut acc: Option<Vec<usize>> = None;
            for (op, target) in &range_ops {
                let Some(cat) = RangeCategory::for_value(target) else {
                    acc = Some(Vec::new());
                    break;
                };
                let (cmin, cmax_excl) = cat.bounds();
                let tkey = target.to_ordered_index_key();
                let (lo, hi) = match *op {
                    "$gt" => (Bound::Excluded(tkey), Bound::Excluded(cmax_excl)),
                    "$gte" => (Bound::Included(tkey), Bound::Excluded(cmax_excl)),
                    "$lt" => (Bound::Included(cmin), Bound::Excluded(tkey)),
                    "$lte" => (Bound::Included(cmin), Bound::Included(tkey)),
                    _ => unreachable!(),
                };
                let part = backend.range_keys(field, bound_as_ref(&lo), bound_as_ref(&hi))?;
                acc = Some(match acc {
                    None => part,
                    Some(prev) => intersect_sorted(&prev, &part),
                });
                if acc.as_ref().is_some_and(|v| v.is_empty()) {
                    break;
                }
            }
            let rows = acc.unwrap_or_default();
            return Ok(Some(FieldCandPlan {
                field: field.to_string(),
                plan_name: format!("IXSCAN_RANGE({})", field),
                rows,
                exact_match: false,
                is_unique_eq_hit: false,
                single_range_bounds: None,
                is_eq_single_field_sortable: false,
            }));
        }
    }

    // Case-sensitive prefix $regex
    if let Some((_, pat_val)) = ops.iter().find(|(k, _)| k == "$regex") {
        if let Some(raw_pat) = pat_val.as_str() {
            let ci = ops
                .iter()
                .find(|(k, _)| k == "$options")
                .and_then(|(_, v)| v.as_str())
                .unwrap_or("")
                .contains('i');
            if !ci
                && !raw_pat.starts_with("(?i)")
                && !raw_pat.contains('|')
                && raw_pat.starts_with('^')
            {
                let anchored_end = raw_pat.ends_with('$');
                let core = raw_pat.trim_start_matches('^').trim_end_matches('$');
                let mut key = Vec::with_capacity(1 + core.len());
                key.push(0x02);
                key.extend_from_slice(core.as_bytes());
                if anchored_end {
                    let rows = backend.lookup_key(field, &key)?;
                    return Ok(Some(FieldCandPlan {
                        field: field.to_string(),
                        plan_name: format!("IXSCAN({})", field),
                        rows,
                        exact_match: false,
                        is_unique_eq_hit: false,
                        single_range_bounds: None,
                        is_eq_single_field_sortable: false,
                    }));
                } else {
                    let upper = ordered_key_prefix_upper_bound(&key).unwrap_or_else(|| vec![0x03]);
                    let rows = backend.range_keys(
                        field,
                        Bound::Included(key.as_slice()),
                        Bound::Excluded(upper.as_slice()),
                    )?;
                    return Ok(Some(FieldCandPlan {
                        field: field.to_string(),
                        plan_name: format!("IXSCAN_RANGE({})", field),
                        rows,
                        exact_match: false,
                        is_unique_eq_hit: false,
                        single_range_bounds: None,
                        is_eq_single_field_sortable: false,
                    }));
                }
            }
        }
    }

    Ok(None)
}

struct CollectedFilter<'a> {
    conjuncts: Vec<FieldCandPlan>,
    has_unindexed: bool,
    top_or: Option<&'a [Value]>,
}

fn collect_conjuncts<'a, B: IndexBackend>(
    backend: &B,
    filter: &'a Value,
    top_level: bool,
    out: &mut CollectedFilter<'a>,
) -> Result<(), DbError> {
    let Some(entries) = filter.as_object() else {
        return Ok(());
    };

    for (k, v) in entries {
        match k.as_str() {
            "$and" => {
                if let Some(arr) = v.as_array() {
                    for sub in arr {
                        collect_conjuncts(backend, sub, false, out)?;
                    }
                } else {
                    out.has_unindexed = true;
                }
            }
            "$or" => {
                if top_level {
                    if let Some(arr) = v.as_array() {
                        if arr.is_empty() {
                            out.has_unindexed = true;
                        } else {
                            out.top_or = Some(arr);
                        }
                    } else {
                        out.has_unindexed = true;
                    }
                } else if let Some(or_plan) = plan_or_slice(backend, v)? {
                    out.conjuncts.push(FieldCandPlan {
                        field: String::new(),
                        plan_name: or_plan.plan_name,
                        rows: match or_plan.source {
                            CandidateSource::RowList { rows, .. } => rows,
                            CandidateSource::AllRows => unreachable!(),
                        },
                        exact_match: false,
                        is_unique_eq_hit: false,
                        single_range_bounds: None,
                        is_eq_single_field_sortable: false,
                    });
                } else {
                    out.has_unindexed = true;
                }
            }
            "$nor" => {
                out.has_unindexed = true;
            }
            field => {
                if let Some(fplan) = plan_field_condition(backend, field, v)? {
                    out.conjuncts.push(fplan);
                } else {
                    out.has_unindexed = true;
                }
            }
        }
    }
    Ok(())
}

fn plan_or_slice<B: IndexBackend>(backend: &B, v: &Value) -> Result<Option<QueryPlan>, DbError> {
    let Some(arr) = v.as_array() else {
        return Ok(None);
    };
    if arr.is_empty() {
        return Ok(None);
    }
    let mut row_set = BTreeSet::new();
    let mut branch_labels: Vec<String> = Vec::with_capacity(arr.len().min(4));
    for sub in arr {
        let sub_plan = plan_query_inner(backend, sub, None)?;
        match sub_plan.source {
            CandidateSource::RowList { rows, .. } => {
                row_set.extend(rows);
                if branch_labels.len() < 4 {
                    branch_labels.push(sub_plan.plan_name);
                }
            }
            CandidateSource::AllRows => return Ok(None),
        }
    }
    let suffix = if arr.len() > 4 { ",..." } else { "" };
    Ok(Some(QueryPlan {
        plan_name: format!("IXSCAN_OR({}{})", branch_labels.join(","), suffix),
        source: CandidateSource::RowList {
            rows: row_set.into_iter().collect(),
            exact_match: false,
            already_sorted: false,
        },
    }))
}

fn plan_query_with_backend<B: IndexBackend>(
    backend: &B,
    filter: &Value,
    sort: Option<&Value>,
) -> QueryPlan {
    plan_query_inner(backend, filter, sort).unwrap_or(QueryPlan {
        plan_name: "COLLSCAN".to_string(),
        source: CandidateSource::AllRows,
    })
}

fn plan_query_inner<B: IndexBackend>(
    backend: &B,
    filter: &Value,
    sort: Option<&Value>,
) -> Result<QueryPlan, DbError> {
    let single_sort: Option<(&str, bool)> = sort
        .and_then(|s| s.as_object())
        .filter(|entries| entries.len() == 1)
        .and_then(|entries| {
            let field = entries[0].0.as_str();
            let desc = entries[0].1.as_i64().unwrap_or(1) < 0;
            let (_, is_mk, has_obj) = backend.index_flags(field)?;
            if !is_mk && !has_obj {
                Some((field, desc))
            } else {
                None
            }
        });

    let Some(entries) = filter.as_object() else {
        return Ok(QueryPlan {
            plan_name: "COLLSCAN".to_string(),
            source: CandidateSource::AllRows,
        });
    };

    if entries.is_empty() {
        if let Some((sort_field, desc)) = single_sort {
            let rows = backend.scan_sorted(sort_field, desc)?;
            return Ok(QueryPlan {
                plan_name: format!("IXSCAN_SORT({})", sort_field),
                source: CandidateSource::RowList {
                    rows,
                    exact_match: true,
                    already_sorted: true,
                },
            });
        }
        return Ok(QueryPlan {
            plan_name: "COLLSCAN".to_string(),
            source: CandidateSource::AllRows,
        });
    }

    let mut collected = CollectedFilter {
        conjuncts: Vec::new(),
        has_unindexed: false,
        top_or: None,
    };
    collect_conjuncts(backend, filter, true, &mut collected)?;

    let or_plan = match collected.top_or {
        Some(arr) => plan_or_slice(backend, &Value::Array(arr.to_vec()))?,
        None => None,
    };
    if collected.top_or.is_some() && or_plan.is_none() {
        collected.has_unindexed = true;
    }

    if collected.conjuncts.is_empty() {
        if let Some(op) = or_plan {
            return Ok(op);
        }
        if let Some((sort_field, desc)) = single_sort {
            let rows = backend.scan_sorted(sort_field, desc)?;
            return Ok(QueryPlan {
                plan_name: format!("IXSCAN_SORT({})", sort_field),
                source: CandidateSource::RowList {
                    rows,
                    exact_match: false,
                    already_sorted: true,
                },
            });
        }
        return Ok(QueryPlan {
            plan_name: "COLLSCAN".to_string(),
            source: CandidateSource::AllRows,
        });
    }

    // Immediate short-circuit if a unique equality yields <= 1 candidate
    if let Some(uniq_hit) = collected.conjuncts.iter().find(|c| c.is_unique_eq_hit) {
        let other_conditions =
            collected.has_unindexed || collected.conjuncts.len() > 1 || collected.top_or.is_some();
        let exact_match = uniq_hit.rows.is_empty() || (!other_conditions && uniq_hit.exact_match);
        return Ok(QueryPlan {
            plan_name: uniq_hit.plan_name.clone(),
            source: CandidateSource::RowList {
                rows: uniq_hit.rows.clone(),
                exact_match,
                already_sorted: uniq_hit.rows.len() <= 1 || single_sort.is_none(),
            },
        });
    }

    // Same-field range + sort optimization (single non-multikey range on the sort field)
    if collected.conjuncts.len() == 1 && or_plan.is_none() {
        if let Some((sort_field, desc)) = single_sort {
            let c = &collected.conjuncts[0];
            if c.field == sort_field {
                if let Some((ref lo, ref hi)) = c.single_range_bounds {
                    let rows = backend.scan_range_sorted(
                        sort_field,
                        bound_as_ref(lo),
                        bound_as_ref(hi),
                        desc,
                    )?;
                    let exact = rows.is_empty() || (!collected.has_unindexed && c.exact_match);
                    return Ok(QueryPlan {
                        plan_name: c.plan_name.clone(),
                        source: CandidateSource::RowList {
                            rows,
                            exact_match: exact,
                            already_sorted: true,
                        },
                    });
                }
                if c.is_eq_single_field_sortable {
                    let exact = rows_empty_or(&c.rows, !collected.has_unindexed && c.exact_match);
                    return Ok(QueryPlan {
                        plan_name: c.plan_name.clone(),
                        source: CandidateSource::RowList {
                            rows: c.rows.clone(),
                            exact_match: exact,
                            already_sorted: true,
                        },
                    });
                }
            }
        }
    }

    // Selectivity-ordered intersection of conjuncts
    collected.conjuncts.sort_by_key(|c| c.rows.len());
    let mut acc = collected.conjuncts[0].rows.clone();
    let mut distinct_fields: Vec<&str> = Vec::new();
    for c in &collected.conjuncts {
        if !c.field.is_empty() && !distinct_fields.contains(&c.field.as_str()) {
            distinct_fields.push(c.field.as_str());
        }
    }
    for c in collected.conjuncts.iter().skip(1) {
        if acc.is_empty() {
            break;
        }
        acc = intersect_sorted(&acc, &c.rows);
    }

    if let Some(op) = or_plan {
        if let CandidateSource::RowList { rows: ref or_r, .. } = op.source {
            if or_r.len() < acc.len() {
                return Ok(op);
            }
        }
    }

    let plan_name = if distinct_fields.len() >= 2 {
        format!("IXSCAN_AND({})", distinct_fields.join(","))
    } else {
        collected.conjuncts[0].plan_name.clone()
    };
    let all_exact = !collected.has_unindexed
        && collected.top_or.is_none()
        && collected.conjuncts.iter().all(|c| c.exact_match);
    let exact_match = acc.is_empty() || all_exact;
    let already_sorted = acc.len() <= 1;

    Ok(QueryPlan {
        plan_name,
        source: CandidateSource::RowList {
            rows: acc,
            exact_match,
            already_sorted,
        },
    })
}

fn rows_empty_or(rows: &[usize], cond: bool) -> bool {
    rows.is_empty() || cond
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static IDX_TEST_SEQ: AtomicUsize = AtomicUsize::new(1);

    fn temp_idx_dir(label: &str) -> std::path::PathBuf {
        let id = IDX_TEST_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "rustdoc_idx_{}_{}_{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn checksum_vectors_and_ordered_key_extraction() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
        assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
        assert_ne!(fnv1a_64(b"abc"), fnv1a_64(b"abd"));

        let doc_arr = parse_json(r#"{"tags":["a","a",null],"obj":{"k":1}}"#).unwrap();
        let (keys, is_arr, is_obj) = extract_doc_ordered_keys(&doc_arr, "tags");
        assert!(is_arr);
        assert!(!is_obj);
        assert!(keys.contains(&Value::Str("a".into()).to_ordered_index_key()));
        assert!(keys.contains(&Value::Null.to_ordered_index_key()));
        assert!(keys.contains(
            &Value::Array(vec![
                Value::Str("a".into()),
                Value::Str("a".into()),
                Value::Null
            ])
            .to_ordered_index_key()
        ));

        let ukeys = extract_unique_ordered_keys(&doc_arr, "tags");
        assert_eq!(ukeys.len(), 1);
        assert!(ukeys.contains(&Value::Str("a".into()).to_ordered_index_key()));

        let (okeys, is_arr2, is_obj2) = extract_doc_ordered_keys(&doc_arr, "obj");
        assert!(!is_arr2);
        assert!(is_obj2);
        assert_eq!(okeys.len(), 1);

        let (mkeys, is_arr3, is_obj3) = extract_doc_ordered_keys(&doc_arr, "missing");
        assert!(!is_arr3);
        assert!(!is_obj3);
        assert_eq!(
            mkeys.into_iter().collect::<Vec<_>>(),
            vec![Value::Null.to_ordered_index_key()]
        );
    }

    #[test]
    fn disk_index_roundtrip_lazy_load_and_corruption_detection() {
        let dir = temp_idx_dir("roundtrip");
        let dpath = dir.join("items.ndjson");
        let mpath = dir.join("items.idx.json");
        let xpath = dir.join("items.idx.dat");
        let tmp_xpath = dir.join(".items.idx.dat.tmp");

        fs::write(
            &dpath,
            concat!(
                "  {\"_id\":\"1\",\"age\":20,\"name\":\"Alice\",\"scores\":[60,95]}  \n",
                "\n",
                "{\"_id\":\"2\",\"age\":30,\"name\":\"Bob\",\"scores\":[75]}\n",
                "{\"_id\":\"3\",\"age\":30.0,\"name\":\"Amy\",\"scores\":[85,90]}"
            ),
        )
        .unwrap();
        fs::write(
            &mpath,
            r#"{"indexes":[{"name":"_id_","field":"_id","unique":true},{"name":"age_1","field":"age","unique":false},{"name":"name_1","field":"name","unique":false},{"name":"scores_1","field":"scores","unique":false}]}"#,
        )
        .unwrap();

        let data = DiskIndexData::build_from_files(&dpath, &mpath).unwrap();
        assert_eq!(data.rows.len(), 3);
        assert_eq!(data.rows[0].offset, 2);
        assert_eq!(data.rows[1].raw_len, data.rows[1].json_len + 1);
        data.write_atomic(&tmp_xpath, &xpath).unwrap();

        let reader = DiskIndexReader::open_verified(&dpath, &mpath, &xpath).unwrap();
        assert_eq!(reader.doc_count(), 3);
        assert_eq!(reader.index_defs().len(), 4);

        // Plan on age loads ONLY age section, leaving name/scores/_id unloaded
        let p_age = reader.plan_query(&parse_json(r#"{"age":30}"#).unwrap(), None);
        assert_eq!(p_age.plan_name, "IXSCAN(age)");
        assert_eq!(
            p_age.source,
            CandidateSource::RowList {
                rows: vec![1, 2],
                exact_match: true,
                already_sorted: false,
            }
        );
        {
            let cache = reader.section_cache.borrow();
            assert!(cache[0].is_none()); // _id untouched
            assert!(cache[1].is_some()); // age loaded
            assert!(cache[2].is_none()); // name untouched
            assert!(cache[3].is_none()); // scores untouched
        }

        // Multikey range soundness: [60, 95] matches {$gte: 70, $lte: 80}
        let p_mk = reader.plan_query(
            &parse_json(r#"{"scores":{"$gte":70,"$lte":80}}"#).unwrap(),
            None,
        );
        assert_eq!(p_mk.plan_name, "IXSCAN_RANGE(scores)");
        assert_eq!(
            p_mk.source,
            CandidateSource::RowList {
                rows: vec![0, 1],
                exact_match: false,
                already_sorted: false,
            }
        );

        // Corrupt a single byte in .idx.dat -> open_verified MUST fail cleanly
        let mut raw = fs::read(&xpath).unwrap();
        let mid = raw.len() / 2;
        raw[mid] ^= 0x55;
        fs::write(&xpath, &raw).unwrap();
        assert!(DiskIndexReader::open_verified(&dpath, &mpath, &xpath).is_err());

        // Truncated .idx.dat -> open_verified MUST fail cleanly
        fs::write(&xpath, &raw[..40]).unwrap();
        assert!(DiskIndexReader::open_verified(&dpath, &mpath, &xpath).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn planner_and_or_regex_sort_and_exactness() {
        let dir = temp_idx_dir("planner");
        let dpath = dir.join("users.ndjson");
        let mpath = dir.join("users.idx.json");
        let xpath = dir.join("users.idx.dat");
        let tmp_xpath = dir.join(".users.idx.dat.tmp");

        fs::write(
            &dpath,
            concat!(
                "{\"_id\":\"u1\",\"dept\":\"eng\",\"score\":50,\"name\":\"Alice\"}\n",
                "{\"_id\":\"u2\",\"dept\":\"eng\",\"score\":90,\"name\":\"Alan\"}\n",
                "{\"_id\":\"u3\",\"dept\":\"sales\",\"score\":50,\"name\":\"Bob\"}\n",
                "{\"_id\":\"u4\",\"dept\":\"eng\",\"score\":70,\"name\":\"Charlie\"}\n"
            ),
        )
        .unwrap();
        fs::write(
            &mpath,
            r#"{"indexes":[{"name":"_id_","field":"_id","unique":true},{"name":"dept_1","field":"dept","unique":false},{"name":"score_1","field":"score","unique":false},{"name":"name_1","field":"name","unique":false}]}"#,
        )
        .unwrap();

        let data = DiskIndexData::build_from_files(&dpath, &mpath).unwrap();
        data.write_atomic(&tmp_xpath, &xpath).unwrap();
        let reader = DiskIndexReader::open_verified(&dpath, &mpath, &xpath).unwrap();

        // Sort DESC preserves stable tie-breaking (u1 then u3 for score=50)
        let p_sort = reader.plan_query(
            &Value::Object(vec![]),
            Some(&parse_json(r#"{"score":-1}"#).unwrap()),
        );
        assert_eq!(p_sort.plan_name, "IXSCAN_SORT(score)");
        assert_eq!(
            p_sort.source,
            CandidateSource::RowList {
                rows: vec![1, 3, 0, 2],
                exact_match: true,
                already_sorted: true,
            }
        );

        // Same-field range + sort DESC
        let p_rsort = reader.plan_query(
            &parse_json(r#"{"score":{"$gte":50,"$lt":90}}"#).unwrap(),
            Some(&parse_json(r#"{"score":-1}"#).unwrap()),
        );
        assert_eq!(p_rsort.plan_name, "IXSCAN_RANGE(score)");
        assert_eq!(
            p_rsort.source,
            CandidateSource::RowList {
                rows: vec![3, 0, 2],
                exact_match: true,
                already_sorted: true,
            }
        );

        // Prefix $regex and anchored exact $regex
        let p_rx_pre =
            reader.plan_query(&parse_json(r#"{"name":{"$regex":"^Al"}}"#).unwrap(), None);
        assert_eq!(p_rx_pre.plan_name, "IXSCAN_RANGE(name)");
        assert_eq!(
            p_rx_pre.source,
            CandidateSource::RowList {
                rows: vec![0, 1],
                exact_match: false,
                already_sorted: false,
            }
        );

        let p_rx_exact = reader.plan_query(
            &parse_json(r#"{"name":{"$regex":"^Alan$"}}"#).unwrap(),
            None,
        );
        assert_eq!(p_rx_exact.plan_name, "IXSCAN(name)");
        assert_eq!(
            p_rx_exact.source,
            CandidateSource::RowList {
                rows: vec![1],
                exact_match: false,
                already_sorted: true,
            }
        );

        // Case-insensitive regex falls back to COLLSCAN
        let p_rx_ci = reader.plan_query(
            &parse_json(r#"{"name":{"$regex":"^al","$options":"i"}}"#).unwrap(),
            None,
        );
        assert_eq!(p_rx_ci.plan_name, "COLLSCAN");

        // $and intersection across two fields
        let p_and = reader.plan_query(
            &parse_json(r#"{"$and":[{"dept":"eng"},{"score":{"$gte":70}}]}"#).unwrap(),
            None,
        );
        assert!(p_and.plan_name.starts_with("IXSCAN_AND("));
        assert_eq!(
            p_and.source,
            CandidateSource::RowList {
                rows: vec![1, 3],
                exact_match: true,
                already_sorted: false,
            }
        );

        // $or union
        let p_or = reader.plan_query(
            &parse_json(r#"{"$or":[{"_id":"u3"},{"name":"Alice"}]}"#).unwrap(),
            None,
        );
        assert!(p_or.plan_name.starts_with("IXSCAN_OR("));
        assert_eq!(
            p_or.source,
            CandidateSource::RowList {
                rows: vec![0, 2],
                exact_match: false,
                already_sorted: false,
            }
        );

        // NaN / non-comparable range targets yield empty candidates cleanly
        let nan_q = Value::Object(vec![(
            "score".to_string(),
            Value::Object(vec![("$gt".to_string(), Value::Float(f64::NAN))]),
        )]);
        let p_nan = reader.plan_query(&nan_q, None);
        assert_eq!(p_nan.plan_name, "IXSCAN_RANGE(score)");
        assert_eq!(
            p_nan.source,
            CandidateSource::RowList {
                rows: vec![],
                exact_match: true,
                already_sorted: true,
            }
        );

        let null_range = reader.plan_query(&parse_json(r#"{"score":{"$lt":null}}"#).unwrap(), None);
        assert_eq!(null_range.plan_name, "IXSCAN_RANGE(score)");
        assert_eq!(
            null_range.source,
            CandidateSource::RowList {
                rows: vec![],
                exact_match: true,
                already_sorted: true,
            }
        );

        // Unique short-circuit: querying _id + dept loads _id and does not need to intersect dept
        let p_uniq_sc =
            reader.plan_query(&parse_json(r#"{"_id":"u2","dept":"eng"}"#).unwrap(), None);
        assert_eq!(p_uniq_sc.plan_name, "IXSCAN(_id)");
        assert_eq!(
            p_uniq_sc.source,
            CandidateSource::RowList {
                rows: vec![1],
                exact_match: false,
                already_sorted: true,
            }
        );

        // CollectionIndexState::plan_query for $and / $or
        let docs = vec![
            parse_json(r#"{"_id":"u1","dept":"eng"}"#).unwrap(),
            parse_json(r#"{"_id":"u2","dept":"sales"}"#).unwrap(),
        ];
        let cis = CollectionIndexState::build(reader.index_defs().to_vec(), &docs);
        let cp = cis.plan_query(
            &parse_json(r#"{"$or":[{"_id":"u1"},{"dept":"sales"}]}"#).unwrap(),
            None,
        );
        assert!(cp.plan_name.starts_with("IXSCAN_OR("));

        let _ = fs::remove_dir_all(&dir);
    }
}
