use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::Value;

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
    let hay = if ci {
        text.to_lowercase()
    } else {
        text.to_string()
    };
    let pat_norm = if ci {
        pat.to_lowercase()
    } else {
        pat.to_string()
    };

    for alt in pat_norm.split('|') {
        let anchored_start = alt.starts_with('^');
        let anchored_end = alt.ends_with('$');
        let core = alt.trim_start_matches('^').trim_end_matches('$');
        let matched = match (anchored_start, anchored_end) {
            (true, true) => hay == core,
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

pub fn apply_update(doc: &mut Value, update: &Value) -> Result<bool, String> {
    let Some(entries) = update.as_object() else {
        return Err("Update specification must be a JSON object".to_string());
    };
    if entries.is_empty() {
        return Ok(false);
    }

    let orig_id = doc.get("_id").cloned();
    let before = doc.clone();

    // 全キーが $ 始まりならオペレータ更新、それ以外は置換ドキュメント
    let has_ops = entries.iter().any(|(k, _)| k.starts_with('$'));
    if !has_ops {
        let mut replacement = update.clone();
        if let Some(id_val) = orig_id {
            replacement.insert_front("_id".to_string(), id_val);
        }
        *doc = replacement;
        return Ok(*doc != before);
    }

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
                    doc.set_path(path, val.clone());
                }
            }
            "$unset" => {
                for (path, _) in fields {
                    if path == "_id" {
                        continue;
                    }
                    doc.unset_path(path);
                }
            }
            "$inc" => {
                for (path, delta) in fields {
                    if path == "_id" {
                        continue;
                    }
                    let cur = doc.get_path(path).cloned().unwrap_or(Value::Int(0));
                    let next = match (&cur, delta) {
                        (Value::Int(a), Value::Int(b)) => Value::Int(a.saturating_add(*b)),
                        (a, b) => {
                            let fa = a.as_f64().unwrap_or(0.0);
                            let fb = b
                                .as_f64()
                                .ok_or_else(|| "$inc delta must be numeric".to_string())?;
                            Value::Float(fa + fb)
                        }
                    };
                    doc.set_path(path, next);
                }
            }
            "$mul" => {
                for (path, factor) in fields {
                    if path == "_id" {
                        continue;
                    }
                    let cur = doc.get_path(path).cloned().unwrap_or(Value::Int(0));
                    let next = match (&cur, factor) {
                        (Value::Int(a), Value::Int(b)) => Value::Int(a.saturating_mul(*b)),
                        (a, b) => {
                            let fa = a.as_f64().unwrap_or(0.0);
                            let fb = b
                                .as_f64()
                                .ok_or_else(|| "$mul factor must be numeric".to_string())?;
                            Value::Float(fa * fb)
                        }
                    };
                    doc.set_path(path, next);
                }
            }
            "$min" => {
                for (path, candidate) in fields {
                    if path == "_id" {
                        continue;
                    }
                    match doc.get_path(path) {
                        None => doc.set_path(path, candidate.clone()),
                        Some(cur) if candidate.mongo_cmp(cur) == Ordering::Less => {
                            doc.set_path(path, candidate.clone());
                        }
                        _ => {}
                    }
                }
            }
            "$max" => {
                for (path, candidate) in fields {
                    if path == "_id" {
                        continue;
                    }
                    match doc.get_path(path) {
                        None => doc.set_path(path, candidate.clone()),
                        Some(cur) if candidate.mongo_cmp(cur) == Ordering::Greater => {
                            doc.set_path(path, candidate.clone());
                        }
                        _ => {}
                    }
                }
            }
            "$push" => {
                for (path, item) in fields {
                    let mut arr = match doc.get_path(path) {
                        Some(Value::Array(a)) => a.clone(),
                        None => Vec::new(),
                        _ => return Err(format!("Cannot $push to non-array field '{}'", path)),
                    };
                    if let Some(each_arr) = item.get("$each").and_then(|v| v.as_array()) {
                        arr.extend(each_arr.iter().cloned());
                    } else {
                        arr.push(item.clone());
                    }
                    doc.set_path(path, Value::Array(arr));
                }
            }
            "$addToSet" => {
                for (path, item) in fields {
                    let mut arr = match doc.get_path(path) {
                        Some(Value::Array(a)) => a.clone(),
                        None => Vec::new(),
                        _ => return Err(format!("Cannot $addToSet to non-array field '{}'", path)),
                    };
                    let to_add: Vec<Value> =
                        if let Some(each_arr) = item.get("$each").and_then(|v| v.as_array()) {
                            each_arr.to_vec()
                        } else {
                            vec![item.clone()]
                        };
                    for v in to_add {
                        if !arr.iter().any(|x| x.mongo_eq(&v)) {
                            arr.push(v);
                        }
                    }
                    doc.set_path(path, Value::Array(arr));
                }
            }
            "$pull" => {
                for (path, cond) in fields {
                    if let Some(Value::Array(a)) = doc.get_path(path) {
                        let mut arr = a.clone();
                        arr.retain(|el| {
                            if is_operator_object(cond) {
                                !matches_field_condition(Some(el), cond)
                            } else if cond.as_object().is_some() && el.as_object().is_some() {
                                !matches_filter(el, cond)
                            } else {
                                !el.mongo_eq(cond)
                            }
                        });
                        doc.set_path(path, Value::Array(arr));
                    }
                }
            }
            "$pop" => {
                for (path, dir) in fields {
                    if let Some(Value::Array(a)) = doc.get_path(path) {
                        let mut arr = a.clone();
                        if !arr.is_empty() {
                            if dir.as_i64().unwrap_or(1) < 0 {
                                arr.remove(0);
                            } else {
                                arr.pop();
                            }
                        }
                        doc.set_path(path, Value::Array(arr));
                    }
                }
            }
            "$rename" => {
                for (old_path, new_name) in fields {
                    if old_path == "_id" {
                        continue;
                    }
                    if let Some(target_path) = new_name.as_str() {
                        if let Some(v) = doc.get_path(old_path).cloned() {
                            doc.unset_path(old_path);
                            doc.set_path(target_path, v);
                        }
                    }
                }
            }
            "$currentDate" => {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                for (path, _) in fields {
                    if path != "_id" {
                        doc.set_path(path, Value::Int(ts));
                    }
                }
            }
            other => return Err(format!("Unsupported update operator '{}'", other)),
        }
    }

    if let Some(id_val) = orig_id {
        doc.insert_front("_id".to_string(), id_val);
    }

    Ok(*doc != before)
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

    // Maintain insertion order by BTreeMap on serialized group key -> (group_id_val, Vec<&Value>)
    let mut groups: BTreeMap<String, (Value, Vec<&Value>)> = BTreeMap::new();
    for d in docs {
        let gid = eval_expr(d, id_expr);
        let gkey = gid.to_index_key();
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
