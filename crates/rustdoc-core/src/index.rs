//! Secondary & Unique Index Engine.
//!
//! Formally modeled in `formal/RustDocIndexEquivalence.tla`:
//! - `IXSCAN` candidate generation + post-filter is observationally equivalent
//!   to `COLLSCAN` across scalar, missing, explicit `null`, and multikey array fields.
//! - Candidate row indices are strictly deduplicated (`BTreeSet<usize>`), preventing
//!   duplicate rows on arrays with repeated values (e.g. `["mage", "mage"]`).

use std::collections::{BTreeMap, BTreeSet};

use crate::json::Value;
use crate::DbError;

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
        Some(Value::Array(items)) => {
            keys.insert(Value::Array(items.clone()).to_index_key());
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
            let mut seen: BTreeSet<String> = BTreeSet::new();
            for doc in docs {
                for k in extract_unique_constraint_keys(doc, &idx_def.field) {
                    if !seen.insert(k.clone()) {
                        return Err(DbError::DuplicateKey(format!(
                            "E11000 duplicate key error collection index: {} dup key on field '{}' ({})",
                            idx_def.name, idx_def.field, k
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
}
