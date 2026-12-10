use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::{Value, MAX_JSON_DEPTH};

// ============================================================================
// MongoDB Query Language (MQL) Filter Matcher
// ============================================================================

pub fn matches_filter(doc: &Value, filter: &Value) -> bool {
    let entries = match filter.as_object() {
        Some(e) => e,
        None => return true,
    };

    for (key, cond) in entries {
        match key.as_str() {
            "$and" => {
                if let Some(arr) = cond.as_array() {
                    if !arr.iter().all(|sub| matches_filter(doc, sub)) {
                        return false;
                    }
                }
            }
            "$or" => {
                if let Some(arr) = cond.as_array() {
                    if !arr.iter().any(|sub| matches_filter(doc, sub)) {
                        return false;
                    }
                }
            }
            "$nor" => {
                if let Some(arr) = cond.as_array() {
                    if arr.iter().any(|sub| matches_filter(doc, sub)) {
                        return false;
                    }
                }
            }
            field_path => {
                let actual = doc.get_path(field_path);
                if !matches_field_condition(actual, cond) {
                    return false;
                }
            }
        }
    }
    true
}

fn is_operator_object(v: &Value) -> bool {
    match v.as_object() {
        Some(entries) if !entries.is_empty() => entries.iter().all(|(k, _)| k.starts_with('$')),
        _ => false,
    }
}

fn matches_field_condition(actual: Option<&Value>, cond: &Value) -> bool {
    if is_operator_object(cond) {
        let ops = cond.as_object().unwrap();
        let options_str = ops
            .iter()
            .find(|(k, _)| k == "$options")
            .and_then(|(_, v)| v.as_str())
            .unwrap_or("");
        let case_insensitive = options_str.contains('i');

        for (op, target) in ops {
            if op == "$options" {
                continue;
            }
            let pass = match op.as_str() {
                "$exists" => {
                    let want = target.as_bool().unwrap_or(true);
                    actual.is_some() == want
                }
                "$type" => match (actual, target.as_str()) {
                    (Some(v), Some(t)) => {
                        if t == "number" {
                            matches!(v, Value::Int(_) | Value::Float(_))
                        } else {
                            v.type_name() == t
                        }
                    }
                    _ => false,
                },
                "$not" => !matches_field_condition(actual, target),
                "$eq" => match_eq_or_array_elem(actual, target),
                "$ne" => !match_eq_or_array_elem(actual, target),
                "$gt" => compare_with_array_support(actual, target, |ord| ord == Ordering::Greater),
                "$gte" => compare_with_array_support(actual, target, |ord| {
                    ord == Ordering::Greater || ord == Ordering::Equal
                }),
                "$lt" => compare_with_array_support(actual, target, |ord| ord == Ordering::Less),
                "$lte" => compare_with_array_support(actual, target, |ord| {
                    ord == Ordering::Less || ord == Ordering::Equal
                }),
                "$in" => match target.as_array() {
                    Some(candidates) => {
                        candidates.iter().any(|c| match_eq_or_array_elem(actual, c))
                    }
                    None => false,
                },
                "$nin" => match target.as_array() {
                    Some(candidates) => {
                        !candidates.iter().any(|c| match_eq_or_array_elem(actual, c))
                    }
                    None => true,
                },
                "$contains" | "$regex" => match (actual, target.as_str()) {
                    (Some(Value::Str(s)), Some(pat)) => match_pattern(s, pat, case_insensitive),
                    (Some(Value::Array(items)), Some(pat)) => items.iter().any(|it| {
                        it.as_str()
                            .map(|s| match_pattern(s, pat, case_insensitive))
                            .unwrap_or(false)
                    }),
                    _ => false,
                },
                "$size" => match (actual, target.as_i64()) {
                    (Some(Value::Array(items)), Some(sz)) => items.len() as i64 == sz,
                    _ => false,
                },
                "$all" => match (actual, target.as_array()) {
                    (Some(Value::Array(items)), Some(req)) => {
                        req.iter().all(|r| items.iter().any(|it| it.mongo_eq(r)))
                    }
                    _ => false,
                },
                "$elemMatch" => match actual {
                    Some(Value::Array(items)) => {
                        if is_operator_object(target) {
                            items
                                .iter()
                                .any(|it| matches_field_condition(Some(it), target))
                        } else {
                            items.iter().any(|it| matches_filter(it, target))
                        }
                    }
                    _ => false,
                },
                _ => false,
            };
            if !pass {
                return false;
            }
        }
        true
    } else {
        match_eq_or_array_elem(actual, cond)
    }
}

fn match_eq_or_array_elem(actual: Option<&Value>, target: &Value) -> bool {
    match actual {
        None => matches!(target, Value::Null),
        Some(v) => {
            if v.mongo_eq(target) {
                return true;
            }
            if let Value::Array(items) = v {
                return items.iter().any(|it| it.mongo_eq(target));
            }
            false
        }
    }
}

fn compare_with_array_support<F>(actual: Option<&Value>, target: &Value, pred: F) -> bool
where
    F: Fn(Ordering) -> bool,
{
    let Some(v) = actual else {
        return false;
    };
    // 異なるBSON型間（例: 文字列と数値）の大小比較は false
    if same_comparable_category(v, target) && pred(v.mongo_cmp(target)) {
        return true;
    }
    if let Value::Array(items) = v {
        return items
            .iter()
            .any(|it| same_comparable_category(it, target) && pred(it.mongo_cmp(target)));
    }
    false
}

fn same_comparable_category(a: &Value, b: &Value) -> bool {
    matches!(
        (a, b),
        (
            Value::Int(_) | Value::Float(_),
            Value::Int(_) | Value::Float(_)
        ) | (Value::Str(_), Value::Str(_))
            | (Value::Bool(_), Value::Bool(_))
    )
}

/// 軽量パターンマッチ (^前方一致, $後方一致, |OR分岐, 部分一致, (?i)大文字小文字無視)
fn match_pattern(text: &str, raw_pat: &str, ci_flag: bool) -> bool {
    let mut pat = raw_pat;
    let mut ci = ci_flag;
    if let Some(rest) = pat.strip_prefix("(?i)") {
        ci = true;
        pat = rest;
    }
    let hay: Cow<'_, str> = if ci {
        Cow::Owned(text.to_lowercase())
    } else {
        Cow::Borrowed(text)
    };
    let pat_norm: Cow<'_, str> = if ci {
        Cow::Owned(pat.to_lowercase())
    } else {
        Cow::Borrowed(pat)
    };

    for alt in pat_norm.split('|') {
        let anchored_start = alt.starts_with('^');
        let anchored_end = alt.ends_with('$');
        let core = alt.trim_start_matches('^').trim_end_matches('$');
        let matched = match (anchored_start, anchored_end) {
            (true, true) => hay.as_ref() == core,
            (true, false) => hay.starts_with(core),
            (false, true) => hay.ends_with(core),
            (false, false) => hay.contains(core),
        };
        if matched {
            return true;
        }
    }
    false
}

// ============================================================================
// MongoDB Update Operators ($set, $unset, $inc, $mul, $min, $max, $push, etc.)
// ============================================================================

fn validate_field_path(path: &str) -> Result<usize, String> {
    if path.is_empty() {
        return Err("Invalid empty field path segment".to_string());
    }
    let mut count = 0usize;
    for seg in path.split('.') {
        if seg.is_empty() {
            return Err("Invalid empty field path segment".to_string());
        }
        count += 1;
    }
    Ok(count)
}

fn is_id_path(path: &str) -> bool {
    path == "_id" || path.starts_with("_id.")
}

pub fn apply_update(doc: &mut Value, update: &Value) -> Result<bool, String> {
    let Some(entries) = update.as_object() else {
        return Err("Update specification must be a JSON object".to_string());
    };
    if entries.is_empty() {
        return Ok(false);
    }

    let orig_id = doc.get("_id").cloned();

    // 全キーが $ 始まりならオペレータ更新、それ以外は置換ドキュメント
    let has_ops = entries.iter().any(|(k, _)| k.starts_with('$'));
    if !has_ops {
        let mut replacement = update.clone();
        if let Some(id_val) = orig_id {
            replacement.insert_front("_id".to_string(), id_val);
        }
        replacement.validate_depth(MAX_JSON_DEPTH)?;
        if *doc != replacement {
            *doc = replacement;
            return Ok(true);
        }
        return Ok(false);
    }

    let mut modified = false;

    for (op, spec) in entries {
        let Some(fields) = spec.as_object() else {
            return Err(format!("Operator {} requires an object argument", op));
        };
        match op.as_str() {
            "$set" => {
                for (path, val) in fields {
                    if path == "_id" {
                        continue;
                    }
                    validate_field_path(path)?;
                    if is_id_path(path) {
                        continue;
                    }
                    modified |= doc.try_set_path(path, val.clone())?;
                }
            }
            "$unset" => {
                for (path, _) in fields {
                    if path == "_id" {
                        continue;
                    }
                    validate_field_path(path)?;
                    if is_id_path(path) {
                        continue;
                    }
                    modified |= doc.try_unset_path(path)?;
                }
            }
            "$inc" => {
                for (path, delta) in fields {
                    if path == "_id" {
                        continue;
                    }
                    validate_field_path(path)?;
                    if is_id_path(path) {
                        continue;
                    }
                    let cur = doc.get_path(path).unwrap_or(&Value::Int(0));
                    let next = match (cur, delta) {
                        (Value::Int(a), Value::Int(b)) => Value::Int(a.saturating_add(*b)),
                        (a, b) => {
                            let fa = a.as_f64().unwrap_or(0.0);
                            let fb = b
                                .as_f64()
                                .ok_or_else(|| "$inc delta must be numeric".to_string())?;
                            Value::Float(fa + fb)
                        }
                    };
                    modified |= doc.try_set_path(path, next)?;
                }
            }
            "$mul" => {
                for (path, factor) in fields {
                    if path == "_id" {
                        continue;
                    }
                    validate_field_path(path)?;
                    if is_id_path(path) {
                        continue;
                    }
                    let cur = doc.get_path(path).unwrap_or(&Value::Int(0));
                    let next = match (cur, factor) {
                        (Value::Int(a), Value::Int(b)) => Value::Int(a.saturating_mul(*b)),
                        (a, b) => {
                            let fa = a.as_f64().unwrap_or(0.0);
                            let fb = b
                                .as_f64()
                                .ok_or_else(|| "$mul factor must be numeric".to_string())?;
                            Value::Float(fa * fb)
                        }
                    };
                    modified |= doc.try_set_path(path, next)?;
                }
            }
            "$min" => {
                for (path, candidate) in fields {
                    if path == "_id" {
                        continue;
                    }
                    validate_field_path(path)?;
                    if is_id_path(path) {
                        continue;
                    }
                    let should_set = match doc.get_path(path) {
                        None => true,
                        Some(cur) => candidate.mongo_cmp(cur) == Ordering::Less,
                    };
                    if should_set {
                        modified |= doc.try_set_path(path, candidate.clone())?;
                    }
                }
            }
            "$max" => {
                for (path, candidate) in fields {
                    if path == "_id" {
                        continue;
                    }
                    validate_field_path(path)?;
                    if is_id_path(path) {
                        continue;
                    }
                    let should_set = match doc.get_path(path) {
                        None => true,
                        Some(cur) => candidate.mongo_cmp(cur) == Ordering::Greater,
                    };
                    if should_set {
                        modified |= doc.try_set_path(path, candidate.clone())?;
                    }
                }
            }
            "$push" => {
                for (path, item) in fields {
                    validate_field_path(path)?;
                    let (mut arr, existed) = match doc.get_path(path) {
                        Some(Value::Array(a)) => (a.clone(), true),
                        None => (Vec::new(), false),
                        _ => return Err(format!("Cannot $push to non-array field '{}'", path)),
                    };
                    if is_id_path(path) {
                        continue;
                    }
                    let before_len = arr.len();
                    if let Some(each_arr) = item.get("$each").and_then(|v| v.as_array()) {
                        arr.extend(each_arr.iter().cloned());
                    } else {
                        arr.push(item.clone());
                    }
                    if !existed || arr.len() != before_len {
                        modified |= doc.try_set_path(path, Value::Array(arr))?;
                    }
                }
            }
            "$addToSet" => {
                for (path, item) in fields {
                    validate_field_path(path)?;
                    let (mut arr, existed) = match doc.get_path(path) {
                        Some(Value::Array(a)) => (a.clone(), true),
                        None => (Vec::new(), false),
                        _ => return Err(format!("Cannot $addToSet to non-array field '{}'", path)),
                    };
                    if is_id_path(path) {
                        continue;
                    }
                    let before_len = arr.len();
                    if let Some(each_arr) = item.get("$each").and_then(|v| v.as_array()) {
                        for v in each_arr {
                            if !arr.iter().any(|x| x.mongo_eq(v)) {
                                arr.push(v.clone());
                            }
                        }
                    } else if !arr.iter().any(|x| x.mongo_eq(item)) {
                        arr.push(item.clone());
                    }
                    if !existed || arr.len() != before_len {
                        modified |= doc.try_set_path(path, Value::Array(arr))?;
                    }
                }
            }
            "$pull" => {
                for (path, cond) in fields {
                    validate_field_path(path)?;
                    if is_id_path(path) {
                        continue;
                    }
                    if let Some(Value::Array(a)) = doc.get_path(path) {
                        let mut arr = a.clone();
                        let before_len = arr.len();
                        arr.retain(|el| {
                            if is_operator_object(cond) {
                                !matches_field_condition(Some(el), cond)
                            } else if cond.as_object().is_some() && el.as_object().is_some() {
                                !matches_filter(el, cond)
                            } else {
                                !el.mongo_eq(cond)
                            }
                        });
                        if arr.len() < before_len {
                            modified |= doc.try_set_path(path, Value::Array(arr))?;
                        }
                    }
                }
            }
            "$pop" => {
                for (path, dir) in fields {
                    validate_field_path(path)?;
                    if is_id_path(path) {
                        continue;
                    }
                    if let Some(Value::Array(a)) = doc.get_path(path) {
                        if !a.is_empty() {
                            let mut arr = a.clone();
                            if dir.as_i64().unwrap_or(1) < 0 {
                                arr.remove(0);
                            } else {
                                arr.pop();
                            }
                            modified |= doc.try_set_path(path, Value::Array(arr))?;
                        }
                    }
                }
            }
            "$rename" => {
                for (old_path, new_name) in fields {
                    if old_path == "_id" {
                        continue;
                    }
                    validate_field_path(old_path)?;
                    if is_id_path(old_path) {
                        continue;
                    }
                    let Some(target_path) = new_name.as_str() else {
                        return Err("$rename target must be a string field path".to_string());
                    };
                    if target_path == "_id" {
                        continue;
                    }
                    let target_depth = validate_field_path(target_path)?;
                    if is_id_path(target_path) || old_path == target_path {
                        continue;
                    }
                    if let Some(v) = doc.get_path(old_path).cloned() {
                        if target_depth.saturating_add(v.nesting_depth()) > MAX_JSON_DEPTH {
                            return Err(format!(
                                "JSON nesting depth exceeded (max {})",
                                MAX_JSON_DEPTH
                            ));
                        }
                        modified |= doc.try_unset_path(old_path)?;
                        modified |= doc.try_set_path(target_path, v)?;
                    }
                }
            }
            "$currentDate" => {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                for (path, _) in fields {
                    if path == "_id" {
                        continue;
                    }
                    validate_field_path(path)?;
                    if is_id_path(path) {
                        continue;
                    }
                    modified |= doc.try_set_path(path, Value::Int(ts))?;
                }
            }
            other => return Err(format!("Unsupported update operator '{}'", other)),
        }
    }

    if let Some(id_val) = orig_id {
        if doc
            .as_object()
            .and_then(|e| e.first())
            .map(|(k, _)| k.as_str())
            != Some("_id")
        {
            doc.insert_front("_id".to_string(), id_val);
            modified = true;
        }
    }

    doc.validate_depth(MAX_JSON_DEPTH)?;
    Ok(modified)
}

// ============================================================================
// Sort & Projection
// ============================================================================

pub fn sort_documents(docs: &mut [Value], sort_spec: &Value) {
    let Some(keys) = sort_spec.as_object() else {
        return;
    };
    if keys.is_empty() {
        return;
    }
    docs.sort_by(|a, b| {
        for (field, dir_val) in keys {
            let desc = dir_val.as_i64().unwrap_or(1) < 0;
            let va = a.get_path(field).unwrap_or(&Value::Null);
            let vb = b.get_path(field).unwrap_or(&Value::Null);
            let ord = va.mongo_cmp(vb);
            if ord != Ordering::Equal {
                return if desc { ord.reverse() } else { ord };
            }
        }
        Ordering::Equal
    });
}

pub fn apply_projection(doc: &Value, proj_spec: &Value) -> Value {
    let Some(fields) = proj_spec.as_object() else {
        return doc.clone();
    };
    if fields.is_empty() {
        return doc.clone();
    }

    let include_id = fields
        .iter()
        .find(|(k, _)| k == "_id")
        .map(|(_, v)| is_truthy_proj(v))
        .unwrap_or(true);

    let has_inclusions = fields
        .iter()
        .filter(|(k, _)| k != "_id")
        .any(|(_, v)| is_truthy_proj(v) || v.as_str().is_some());

    if has_inclusions {
        let mut out = Value::Object(Vec::new());
        if include_id {
            if let Some(id_v) = doc.get("_id") {
                out.set_top("_id".to_string(), id_v.clone());
            }
        }
        for (path, rule) in fields {
            if path == "_id" {
                continue;
            }
            if let Some(expr_str) = rule.as_str() {
                if let Some(src_field) = expr_str.strip_prefix('$') {
                    if let Some(v) = doc.get_path(src_field) {
                        out.set_path(path, v.clone());
                    }
                }
            } else if is_truthy_proj(rule) {
                if let Some(v) = doc.get_path(path) {
                    out.set_path(path, v.clone());
                }
            }
        }
        out
    } else {
        let mut out = doc.clone();
        if !include_id {
            out.unset_path("_id");
        }
        for (path, rule) in fields {
            if path != "_id" && !is_truthy_proj(rule) {
                out.unset_path(path);
            }
        }
        out
    }
}

fn is_truthy_proj(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Int(n) => *n != 0,
        Value::Float(f) => *f != 0.0,
        _ => false,
    }
}

// ============================================================================
// Aggregation Pipeline ($match, $project, $unwind, $group, $sort, $skip, $limit, $count)
// ============================================================================

pub fn run_aggregation(mut docs: Vec<Value>, pipeline: &[Value]) -> Result<Vec<Value>, String> {
    for stage in pipeline {
        let Some(entries) = stage.as_object() else {
            return Err("Each pipeline stage must be an object".to_string());
        };
        if entries.len() != 1 {
            return Err("Each pipeline stage must contain exactly one stage operator".to_string());
        }
        let (stage_op, arg) = &entries[0];
        match stage_op.as_str() {
            "$match" => {
                docs.retain(|d| matches_filter(d, arg));
            }
            "$project" => {
                docs = docs.iter().map(|d| apply_projection(d, arg)).collect();
            }
            "$sort" => {
                sort_documents(&mut docs, arg);
            }
            "$skip" => {
                let n = arg.as_i64().unwrap_or(0).max(0) as usize;
                if n >= docs.len() {
                    docs.clear();
                } else {
                    docs.drain(0..n);
                }
            }
            "$limit" => {
                let n = arg.as_i64().unwrap_or(100).max(0) as usize;
                docs.truncate(n);
            }
            "$count" => {
                let field_name = arg
                    .as_str()
                    .ok_or_else(|| "$count requires a string field name".to_string())?;
                let c = docs.len() as i64;
                docs = vec![Value::Object(vec![(field_name.to_string(), Value::Int(c))])];
            }
            "$unwind" => {
                let path_raw = arg
                    .as_str()
                    .or_else(|| arg.get("path").and_then(|v| v.as_str()))
                    .ok_or_else(|| {
                        "$unwind requires a field path string starting with '$'".to_string()
                    })?;
                let field_path = path_raw.strip_prefix('$').unwrap_or(path_raw);
                let mut unwound = Vec::new();
                for d in &docs {
                    if let Some(Value::Array(items)) = d.get_path(field_path) {
                        for item in items {
                            let mut clone_doc = d.clone();
                            clone_doc.set_path(field_path, item.clone());
                            unwound.push(clone_doc);
                        }
                    }
                }
                docs = unwound;
            }
            "$group" => {
                docs = eval_group_stage(&docs, arg)?;
            }
            other => {
                return Err(format!("Unsupported aggregation stage '{}'", other));
            }
        }
    }
    Ok(docs)
}

fn eval_expr(doc: &Value, expr: &Value) -> Value {
    match expr {
        Value::Str(s) if s.starts_with('$') => {
            doc.get_path(&s[1..]).cloned().unwrap_or(Value::Null)
        }
        Value::Object(entries) => {
            let mut obj = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                obj.push((k.clone(), eval_expr(doc, v)));
            }
            Value::Object(obj)
        }
        other => other.clone(),
    }
}

fn eval_group_stage(docs: &[Value], spec: &Value) -> Result<Vec<Value>, String> {
    let Some(spec_entries) = spec.as_object() else {
        return Err("$group specification must be an object".to_string());
    };
    let id_expr = spec
        .get("_id")
        .ok_or_else(|| "$group requires an '_id' field".to_string())?;

    // Maintain BTreeMap on ordered binary group key -> (group_id_val, Vec<&Value>)
    let mut groups: BTreeMap<Vec<u8>, (Value, Vec<&Value>)> = BTreeMap::new();
    for d in docs {
        let gid = eval_expr(d, id_expr);
        let gkey = gid.to_ordered_index_key();
        groups
            .entry(gkey)
            .or_insert_with(|| (gid, Vec::new()))
            .1
            .push(d);
    }

    let mut results = Vec::with_capacity(groups.len());
    for (_, (gid_val, members)) in groups {
        let mut out_entries = vec![("_id".to_string(), gid_val)];
        for (acc_field, acc_spec) in spec_entries {
            if acc_field == "_id" {
                continue;
            }
            let Some(acc_ops) = acc_spec.as_object() else {
                return Err(format!("Accumulator '{}' must be an object", acc_field));
            };
            if acc_ops.len() != 1 {
                return Err(format!(
                    "Accumulator '{}' must have one operator",
                    acc_field
                ));
            }
            let (op, target_expr) = &acc_ops[0];
            let computed = match op.as_str() {
                "$count" => Value::Int(members.len() as i64),
                "$sum" => {
                    let mut is_float = false;
                    let mut sum_i: i64 = 0;
                    let mut sum_f: f64 = 0.0;
                    for m in &members {
                        match eval_expr(m, target_expr) {
                            Value::Int(n) => {
                                sum_i = sum_i.saturating_add(n);
                                sum_f += n as f64;
                            }
                            Value::Float(f) => {
                                is_float = true;
                                sum_f += f;
                            }
                            _ => {}
                        }
                    }
                    if is_float {
                        Value::Float(sum_f)
                    } else {
                        Value::Int(sum_i)
                    }
                }
                "$avg" => {
                    let mut sum = 0.0f64;
                    let mut cnt = 0usize;
                    for m in &members {
                        if let Some(f) = eval_expr(m, target_expr).as_f64() {
                            sum += f;
                            cnt += 1;
                        }
                    }
                    if cnt == 0 {
                        Value::Null
                    } else {
                        Value::Float(sum / (cnt as f64))
                    }
                }
                "$min" => {
                    let mut best: Option<Value> = None;
                    for m in &members {
                        let v = eval_expr(m, target_expr);
                        if matches!(v, Value::Null) {
                            continue;
                        }
                        if best
                            .as_ref()
                            .is_none_or(|b| v.mongo_cmp(b) == Ordering::Less)
                        {
                            best = Some(v);
                        }
                    }
                    best.unwrap_or(Value::Null)
                }
                "$max" => {
                    let mut best: Option<Value> = None;
                    for m in &members {
                        let v = eval_expr(m, target_expr);
                        if matches!(v, Value::Null) {
                            continue;
                        }
                        if best
                            .as_ref()
                            .is_none_or(|b| v.mongo_cmp(b) == Ordering::Greater)
                        {
                            best = Some(v);
                        }
                    }
                    best.unwrap_or(Value::Null)
                }
                "$first" => members
                    .first()
                    .map(|m| eval_expr(m, target_expr))
                    .unwrap_or(Value::Null),
                "$last" => members
                    .last()
                    .map(|m| eval_expr(m, target_expr))
                    .unwrap_or(Value::Null),
                "$push" => {
                    let arr: Vec<Value> =
                        members.iter().map(|m| eval_expr(m, target_expr)).collect();
                    Value::Array(arr)
                }
                "$addToSet" => {
                    let mut arr: Vec<Value> = Vec::new();
                    for m in &members {
                        let v = eval_expr(m, target_expr);
                        if !arr.iter().any(|x| x.mongo_eq(&v)) {
                            arr.push(v);
                        }
                    }
                    Value::Array(arr)
                }
                other => return Err(format!("Unsupported group accumulator '{}'", other)),
            };
            out_entries.push((acc_field.clone(), computed));
        }
        results.push(Value::Object(out_entries));
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_json;

    #[test]
    fn apply_update_modified_tracking_and_errors() {
        let mut doc =
            parse_json(r#"{"_id":"d1","n":10,"tags":["a","b"],"nested":{"x":1}}"#).unwrap();

        // No-ops must return Ok(false)
        assert_eq!(
            apply_update(&mut doc, &parse_json(r#"{"$set":{"n":10}}"#).unwrap()),
            Ok(false)
        );
        assert_eq!(
            apply_update(
                &mut doc,
                &parse_json(r#"{"$unset":{"missing":1}}"#).unwrap()
            ),
            Ok(false)
        );
        assert_eq!(
            apply_update(&mut doc, &parse_json(r#"{"$inc":{"n":0}}"#).unwrap()),
            Ok(false)
        );
        assert_eq!(
            apply_update(&mut doc, &parse_json(r#"{"$mul":{"n":1}}"#).unwrap()),
            Ok(false)
        );
        assert_eq!(
            apply_update(&mut doc, &parse_json(r#"{"$min":{"n":20}}"#).unwrap()),
            Ok(false)
        );
        assert_eq!(
            apply_update(&mut doc, &parse_json(r#"{"$max":{"n":5}}"#).unwrap()),
            Ok(false)
        );
        assert_eq!(
            apply_update(
                &mut doc,
                &parse_json(r#"{"$push":{"tags":{"$each":[]}}}"#).unwrap()
            ),
            Ok(false)
        );
        assert_eq!(
            apply_update(
                &mut doc,
                &parse_json(r#"{"$addToSet":{"tags":"a"}}"#).unwrap()
            ),
            Ok(false)
        );
        assert_eq!(
            apply_update(
                &mut doc,
                &parse_json(r#"{"$addToSet":{"tags":{"$each":["a","b"]}}}"#).unwrap()
            ),
            Ok(false)
        );
        assert_eq!(
            apply_update(&mut doc, &parse_json(r#"{"$pull":{"tags":"z"}}"#).unwrap()),
            Ok(false)
        );
        assert_eq!(
            apply_update(
                &mut doc,
                &parse_json(r#"{"$rename":{"missing":"y","n":"n"}}"#).unwrap()
            ),
            Ok(false)
        );
        assert_eq!(
            apply_update(
                &mut doc,
                &parse_json(r#"{"$rename":{"_id":"other","n":"_id"}}"#).unwrap()
            ),
            Ok(false)
        );
        // Empty array $pop is a no-op
        let mut empty_arr_doc = parse_json(r#"{"_id":"e1","arr":[]}"#).unwrap();
        assert_eq!(
            apply_update(
                &mut empty_arr_doc,
                &parse_json(r#"{"$pop":{"arr":1}}"#).unwrap()
            ),
            Ok(false)
        );

        // Mutations return Ok(true)
        assert_eq!(
            apply_update(
                &mut empty_arr_doc,
                &parse_json(r#"{"$addToSet":{"new_arr":{"$each":[]}}}"#).unwrap()
            ),
            Ok(true)
        );
        assert_eq!(empty_arr_doc.get("new_arr"), Some(&Value::Array(vec![])));

        assert_eq!(
            apply_update(
                &mut doc,
                &parse_json(r#"{"$addToSet":{"tags":{"$each":["a","c"]}}}"#).unwrap()
            ),
            Ok(true)
        );
        assert_eq!(
            apply_update(&mut doc, &parse_json(r#"{"$pull":{"tags":"c"}}"#).unwrap()),
            Ok(true)
        );
        assert_eq!(
            apply_update(&mut doc, &parse_json(r#"{"$pop":{"tags":1}}"#).unwrap()),
            Ok(true)
        );
        assert_eq!(
            doc.get("tags"),
            Some(&Value::Array(vec![Value::Str("a".into())]))
        );

        // $rename validates target_path before mutating old_path
        assert!(apply_update(
            &mut doc,
            &parse_json(r#"{"$rename":{"n":"bad..path"}}"#).unwrap()
        )
        .is_err());
        assert_eq!(doc.get("n"), Some(&Value::Int(10)));
        assert!(apply_update(&mut doc, &parse_json(r#"{"$rename":{"n":""}}"#).unwrap()).is_err());
        assert_eq!(doc.get("n"), Some(&Value::Int(10)));

        let path64 = (0..64).map(|_| "k").collect::<Vec<_>>().join(".");
        let deep_rename = Value::Object(vec![(
            "$rename".to_string(),
            Value::Object(vec![("nested".to_string(), Value::Str(path64.clone()))]),
        )]);
        assert!(apply_update(&mut doc, &deep_rename).is_err());
        assert!(doc.get("nested").is_some());

        // Replacement doc: identical returns Ok(false), modified returns Ok(true), keeps _id
        let same_repl =
            parse_json(r#"{"_id":"ignored","n":10,"tags":["a"],"nested":{"x":1}}"#).unwrap();
        assert_eq!(apply_update(&mut doc, &same_repl), Ok(false));
        assert_eq!(doc.get("_id"), Some(&Value::Str("d1".into())));

        let diff_repl = parse_json(r#"{"_id":"ignored","n":99}"#).unwrap();
        assert_eq!(apply_update(&mut doc, &diff_repl), Ok(true));
        assert_eq!(doc.get("_id"), Some(&Value::Str("d1".into())));
        assert_eq!(doc.get("n"), Some(&Value::Int(99)));
        assert_eq!(doc.get("nested"), None);

        // Replacement depth > 64 rejected
        let mut deep_val = Value::Int(1);
        for _ in 0..65 {
            deep_val = Value::Object(vec![("k".to_string(), deep_val)]);
        }
        assert!(apply_update(&mut doc, &deep_val).is_err());

        // Non-front _id is moved to index 0 and marked modified
        let mut unordered = parse_json(r#"{"x":1,"_id":"u1"}"#).unwrap();
        assert_eq!(
            apply_update(&mut unordered, &parse_json(r#"{"$set":{"x":1}}"#).unwrap()),
            Ok(true)
        );
        assert_eq!(unordered.as_object().unwrap()[0].0, "_id");
    }

    #[test]
    fn match_pattern_and_group_exact_numeric_keys() {
        assert!(match_pattern("Alice", "^Ali", false));
        assert!(!match_pattern("Alice", "^ali", false));
        assert!(match_pattern("Alice", "(?i)^ali", false));
        assert!(match_pattern("Alice", "^ali", true));
        assert!(match_pattern("hello_world", "foo|world$", false));

        let docs = vec![
            parse_json(r#"{"k":42,"v":1}"#).unwrap(),
            parse_json(r#"{"k":42.0,"v":2}"#).unwrap(),
            parse_json(r#"{"k":0,"v":3}"#).unwrap(),
            parse_json(r#"{"k":-0.0,"v":4}"#).unwrap(),
            parse_json(r#"{"k":9007199254740992.0,"v":5}"#).unwrap(),
            parse_json(r#"{"k":9007199254740993,"v":6}"#).unwrap(),
        ];
        let pipe = parse_json(r#"[{"$group":{"_id":"$k","sum":{"$sum":"$v"}}}]"#).unwrap();
        let out = run_aggregation(docs, pipe.as_array().unwrap()).unwrap();
        assert_eq!(out.len(), 4);
        assert_eq!(out[0].get("sum"), Some(&Value::Int(7)));
        assert_eq!(out[1].get("sum"), Some(&Value::Int(3)));
        assert_eq!(out[2].get("sum"), Some(&Value::Int(5)));
        assert_eq!(out[3].get("sum"), Some(&Value::Int(6)));
    }
}
