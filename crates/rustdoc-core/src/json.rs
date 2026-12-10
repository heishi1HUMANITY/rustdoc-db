use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt::Write as FmtWrite;

pub const MAX_JSON_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

fn ordered_f64_bits(f: f64) -> u64 {
    let bits = f.to_bits();
    if (bits & 0x8000_0000_0000_0000) != 0 {
        !bits
    } else {
        bits ^ 0x8000_0000_0000_0000
    }
}

fn exact_num_components(v: &Value) -> Option<(u64, i16)> {
    match v {
        Value::Int(n) => {
            let f = *n as f64;
            let delta = ((*n as i128) - (f as i128)) as i16;
            let nf = if f == 0.0 { 0.0 } else { f };
            Some((ordered_f64_bits(nf), delta))
        }
        Value::Float(f) => {
            if f.is_nan() {
                Some((u64::MAX, i16::MAX))
            } else {
                let nf = if *f == 0.0 { 0.0 } else { *f };
                Some((ordered_f64_bits(nf), 0))
            }
        }
        _ => None,
    }
}

pub fn ordered_key_prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    for i in (0..prefix.len()).rev() {
        if prefix[i] < 0xFF {
            let mut bound = prefix[..=i].to_vec();
            bound[i] += 1;
            return Some(bound);
        }
    }
    None
}

impl Value {
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "bool",
            Value::Int(_) => "int",
            Value::Float(_) => "double",
            Value::Str(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            Value::Float(f) => Some(*f as i64),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Int(n) => Some(*n as f64),
            Value::Float(f) => Some(*f),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Object(o) => Some(o.as_slice()),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn set_top(&mut self, key: String, val: Value) {
        if let Value::Object(entries) = self {
            if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == &key) {
                *existing = val;
            } else {
                entries.push((key, val));
            }
        }
    }

    pub fn insert_front(&mut self, key: String, val: Value) {
        if let Value::Object(entries) = self {
            entries.retain(|(k, _)| k != &key);
            entries.insert(0, (key, val));
        }
    }

    pub fn nesting_depth(&self) -> usize {
        let mut max_depth = 0usize;
        let mut stack: Vec<(&Value, usize)> = Vec::new();
        stack.push((self, 0));
        while let Some((val, depth)) = stack.pop() {
            match val {
                Value::Array(items) => {
                    let next = depth + 1;
                    if next > max_depth {
                        max_depth = next;
                    }
                    for item in items {
                        stack.push((item, next));
                    }
                }
                Value::Object(entries) => {
                    let next = depth + 1;
                    if next > max_depth {
                        max_depth = next;
                    }
                    for (_, v) in entries {
                        stack.push((v, next));
                    }
                }
                _ => {
                    if depth > max_depth {
                        max_depth = depth;
                    }
                }
            }
        }
        max_depth
    }

    pub fn validate_depth(&self, max_depth: usize) -> Result<(), String> {
        let mut stack: Vec<(&Value, usize)> = Vec::new();
        stack.push((self, 0));
        while let Some((val, depth)) = stack.pop() {
            match val {
                Value::Array(items) => {
                    let next = depth + 1;
                    if next > max_depth {
                        return Err(format!("JSON nesting depth exceeded (max {})", max_depth));
                    }
                    for item in items {
                        stack.push((item, next));
                    }
                }
                Value::Object(entries) => {
                    let next = depth + 1;
                    if next > max_depth {
                        return Err(format!("JSON nesting depth exceeded (max {})", max_depth));
                    }
                    for (_, v) in entries {
                        stack.push((v, next));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// ドット記法 ("stats.level" 等) によるネスト値取得
    pub fn get_path(&self, path: &str) -> Option<&Value> {
        let mut curr = self;
        for part in path.split('.') {
            match curr {
                Value::Object(entries) => {
                    curr = entries.iter().find(|(k, _)| k == part).map(|(_, v)| v)?;
                }
                Value::Array(items) => {
                    let idx: usize = part.parse().ok()?;
                    curr = items.get(idx)?;
                }
                _ => return None,
            }
        }
        Some(curr)
    }

    /// ドット記法によるネスト値セット（中間オブジェクトがなければ自動生成、非再帰）
    pub fn try_set_path(&mut self, path: &str, new_val: Value) -> Result<bool, String> {
        if path.is_empty() {
            return Err("Invalid empty field path segment".to_string());
        }
        let parts: Vec<&str> = path.split('.').collect();
        if parts.iter().any(|p| p.is_empty()) {
            return Err("Invalid empty field path segment".to_string());
        }
        if parts.len().saturating_add(new_val.nesting_depth()) > MAX_JSON_DEPTH {
            return Err(format!(
                "JSON nesting depth exceeded (max {})",
                MAX_JSON_DEPTH
            ));
        }

        let mut curr = self;
        let mut changed = false;
        for (idx, &seg) in parts.iter().enumerate() {
            let is_last = idx + 1 == parts.len();
            if !matches!(curr, Value::Object(_)) {
                *curr = Value::Object(Vec::new());
                changed = true;
            }
            if let Value::Object(entries) = curr {
                if is_last {
                    if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == seg) {
                        if *existing == new_val {
                            return Ok(changed);
                        }
                        *existing = new_val;
                        return Ok(true);
                    }
                    entries.push((seg.to_string(), new_val));
                    return Ok(true);
                } else if let Some(pos) = entries.iter().position(|(k, _)| k == seg) {
                    curr = &mut entries[pos].1;
                } else {
                    entries.push((seg.to_string(), Value::Object(Vec::new())));
                    changed = true;
                    let last_idx = entries.len() - 1;
                    curr = &mut entries[last_idx].1;
                }
            }
        }
        Ok(changed)
    }

    /// ドット記法によるネストフィールド削除（非再帰）
    pub fn try_unset_path(&mut self, path: &str) -> Result<bool, String> {
        if path.is_empty() {
            return Err("Invalid empty field path segment".to_string());
        }
        let parts: Vec<&str> = path.split('.').collect();
        if parts.iter().any(|p| p.is_empty()) {
            return Err("Invalid empty field path segment".to_string());
        }

        let mut curr = self;
        for (idx, &seg) in parts.iter().enumerate() {
            let is_last = idx + 1 == parts.len();
            let Value::Object(entries) = curr else {
                return Ok(false);
            };
            if is_last {
                let before = entries.len();
                entries.retain(|(k, _)| k != seg);
                return Ok(entries.len() != before);
            }
            if let Some(pos) = entries.iter().position(|(k, _)| k == seg) {
                curr = &mut entries[pos].1;
            } else {
                return Ok(false);
            }
        }
        Ok(false)
    }

    /// ドット記法によるネスト値セット（中間オブジェクトがなければ自動生成）
    pub fn set_path(&mut self, path: &str, new_val: Value) {
        let _ = self.try_set_path(path, new_val);
    }

    /// ドット記法によるネストフィールド削除
    pub fn unset_path(&mut self, path: &str) -> bool {
        self.try_unset_path(path).unwrap_or(false)
    }

    /// MongoDB BSON比較順序に準拠した全順序比較（ソート・インデックス・範囲検索用）
    pub fn mongo_cmp(&self, other: &Value) -> Ordering {
        fn type_rank(v: &Value) -> u8 {
            match v {
                Value::Null => 0,
                Value::Int(_) | Value::Float(_) => 1,
                Value::Str(_) => 2,
                Value::Object(_) => 3,
                Value::Array(_) => 4,
                Value::Bool(_) => 5,
            }
        }
        let r1 = type_rank(self);
        let r2 = type_rank(other);
        if r1 != r2 {
            return r1.cmp(&r2);
        }
        match (self, other) {
            (Value::Null, Value::Null) => Ordering::Equal,
            (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
            (Value::Int(a), Value::Int(b)) => a.cmp(b),
            (Value::Int(_), Value::Float(_))
            | (Value::Float(_), Value::Int(_))
            | (Value::Float(_), Value::Float(_)) => {
                let ca = exact_num_components(self).unwrap();
                let cb = exact_num_components(other).unwrap();
                ca.cmp(&cb)
            }
            (Value::Str(a), Value::Str(b)) => a.cmp(b),
            (Value::Array(a), Value::Array(b)) => {
                for (va, vb) in a.iter().zip(b.iter()) {
                    let c = va.mongo_cmp(vb);
                    if c != Ordering::Equal {
                        return c;
                    }
                }
                a.len().cmp(&b.len())
            }
            (Value::Object(a), Value::Object(b)) => {
                for ((ka, va), (kb, vb)) in a.iter().zip(b.iter()) {
                    let kc = ka.cmp(kb);
                    if kc != Ordering::Equal {
                        return kc;
                    }
                    let vc = va.mongo_cmp(vb);
                    if vc != Ordering::Equal {
                        return vc;
                    }
                }
                a.len().cmp(&b.len())
            }
            _ => Ordering::Equal,
        }
    }

    pub fn mongo_eq(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::Int(a), Value::Int(b)) => a == b,
            (Value::Int(_), Value::Float(_))
            | (Value::Float(_), Value::Int(_))
            | (Value::Float(_), Value::Float(_)) => {
                exact_num_components(self) == exact_num_components(other)
            }
            _ => self == other,
        }
    }

    /// Exact canonical index key ensuring `Int(42) == Float(42.0)` and `-0.0 == 0`
    /// while preserving full 64-bit integer and IEEE-754 mantissa precision.
    pub fn to_index_key(&self) -> String {
        match self {
            Value::Null => "N:".to_string(),
            Value::Bool(b) => format!("B:{}", if *b { 1 } else { 0 }),
            Value::Int(n) => {
                let f = *n as f64;
                if (*n as i128) == (f as i128) {
                    format!("I:{}", n)
                } else {
                    format!("I64:{}", n)
                }
            }
            Value::Float(f) => {
                if f.is_nan() {
                    "F:nan".to_string()
                } else if *f == 0.0 {
                    "I:0".to_string()
                } else if f.is_finite()
                    && f.fract() == 0.0
                    && *f >= (i64::MIN as f64)
                    && *f < (i64::MAX as f64)
                {
                    let as_i = *f as i64;
                    if (as_i as f64) == *f {
                        format!("I:{}", as_i)
                    } else {
                        format!("F:{:016x}", f.to_bits())
                    }
                } else {
                    format!("F:{:016x}", f.to_bits())
                }
            }
            Value::Str(s) => format!("S:{}", s),
            other => format!("J:{}", other.to_json()),
        }
    }

    pub fn to_ordered_index_key(&self) -> Vec<u8> {
        match self {
            Value::Null => vec![0x00],
            Value::Int(_) | Value::Float(_) => {
                let (bits, delta) = exact_num_components(self).unwrap();
                let mut key = Vec::with_capacity(11);
                key.push(0x01);
                key.extend_from_slice(&bits.to_be_bytes());
                key.extend_from_slice(&((delta as u16) ^ 0x8000).to_be_bytes());
                key
            }
            Value::Str(s) => {
                let mut key = Vec::with_capacity(1 + s.len());
                key.push(0x02);
                key.extend_from_slice(s.as_bytes());
                key
            }
            Value::Object(_) => {
                let mut out = String::with_capacity(128);
                out.push('\x03');
                self.write_json_into(&mut out);
                out.into_bytes()
            }
            Value::Array(_) => {
                let mut out = String::with_capacity(128);
                out.push('\x04');
                self.write_json_into(&mut out);
                out.into_bytes()
            }
            Value::Bool(b) => vec![0x05, if *b { 1 } else { 0 }],
        }
    }

    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(128);
        self.write_json_into(&mut out);
        out
    }

    pub fn write_json_into(&self, out: &mut String) {
        enum Frame<'a> {
            Val(&'a Value),
            Lit(&'static str),
            Key(&'a str),
        }

        let mut stack: Vec<Frame<'_>> = Vec::with_capacity(32);
        stack.push(Frame::Val(self));

        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Lit(s) => out.push_str(s),
                Frame::Key(k) => write_escaped_str(out, k),
                Frame::Val(val) => match val {
                    Value::Null => out.push_str("null"),
                    Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
                    Value::Int(n) => {
                        let _ = write!(out, "{}", n);
                    }
                    Value::Float(f) => {
                        if f.is_finite() {
                            if f.fract() == 0.0 && f.abs() < 1e15 {
                                let _ = write!(out, "{:.1}", f);
                            } else {
                                let _ = write!(out, "{}", f);
                            }
                        } else {
                            out.push_str("null");
                        }
                    }
                    Value::Str(s) => write_escaped_str(out, s),
                    Value::Array(items) => {
                        if items.is_empty() {
                            out.push_str("[]");
                        } else {
                            out.push('[');
                            stack.push(Frame::Lit("]"));
                            for (i, item) in items.iter().enumerate().rev() {
                                stack.push(Frame::Val(item));
                                if i > 0 {
                                    stack.push(Frame::Lit(","));
                                }
                            }
                        }
                    }
                    Value::Object(entries) => {
                        if entries.is_empty() {
                            out.push_str("{}");
                        } else {
                            out.push('{');
                            stack.push(Frame::Lit("}"));
                            for (i, (k, v)) in entries.iter().enumerate().rev() {
                                stack.push(Frame::Val(v));
                                stack.push(Frame::Lit(":"));
                                stack.push(Frame::Key(k.as_str()));
                                if i > 0 {
                                    stack.push(Frame::Lit(","));
                                }
                            }
                        }
                    }
                },
            }
        }
    }
}

pub fn write_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// ============================================================================
// RFC 8259 Recursive Descent JSON Parser (UTF-8 + Surrogate Pair Support)
// ============================================================================

pub fn parse_json(input: &str) -> Result<Value, String> {
    let mut p = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    p.skip_ws();
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos < p.bytes.len() {
        return Err(format!("Unexpected trailing token at byte {}", p.pos));
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<Value, String> {
        if self.depth > MAX_JSON_DEPTH {
            return Err(format!(
                "JSON nesting depth exceeded (max {})",
                MAX_JSON_DEPTH
            ));
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| "Unexpected end of JSON".to_string())?;
        match b {
            b'n' => self.expect_kw(b"null", Value::Null),
            b't' => self.expect_kw(b"true", Value::Bool(true)),
            b'f' => self.expect_kw(b"false", Value::Bool(false)),
            b'"' => self.parse_string().map(Value::Str),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!(
                "Unexpected character '{}' at byte {}",
                b as char, self.pos
            )),
        }
    }

    fn expect_kw(&mut self, kw: &[u8], val: Value) -> Result<Value, String> {
        if self.bytes.get(self.pos..self.pos + kw.len()) == Some(kw) {
            self.pos += kw.len();
            Ok(val)
        } else {
            Err(format!("Invalid token at byte {}", self.pos))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("Incomplete \\uXXXX escape".to_string());
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "Invalid hex digits in \\u escape".to_string())?;
        let code = u16::from_str_radix(slice, 16)
            .map_err(|_| "Invalid hex digits in \\u escape".to_string())?;
        self.pos += 4;
        Ok(code)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // skip '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "Unterminated escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let u1 = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&u1) {
                            if self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u") {
                                self.pos += 2;
                                let u2 = self.parse_hex4()?;
                                if (0xDC00..=0xDFFF).contains(&u2) {
                                    let cp = 0x10000
                                        + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                                    if let Some(ch) = char::from_u32(cp) {
                                        out.push(ch);
                                        continue;
                                    }
                                }
                            }
                            out.push('\u{FFFD}');
                        } else if let Some(ch) = char::from_u32(u1 as u32) {
                            out.push(ch);
                        } else {
                            out.push('\u{FFFD}');
                        }
                    }
                    _ => return Err(format!("Invalid escape '\\{}'", esc as char)),
                }
            } else {
                // Fast scan contiguous UTF-8 chunk until '"' or '\\'
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] != b'"'
                    && self.bytes[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                let chunk = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "Invalid UTF-8 in JSON string".to_string())?;
                out.push_str(chunk);
            }
        }
        Err("Unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<Value, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "Invalid number".to_string())?;
        if !is_float {
            if let Ok(n) = s.parse::<i64>() {
                return Ok(Value::Int(n));
            }
        }
        let f = s
            .parse::<f64>()
            .map_err(|_| format!("Invalid number '{}'", s))?;
        Ok(Value::Float(f))
    }

    fn parse_array(&mut self) -> Result<Value, String> {
        self.pos += 1; // '['
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(format!(
                "JSON nesting depth exceeded (max {})",
                MAX_JSON_DEPTH
            ));
        }
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(format!("Expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Value, String> {
        self.pos += 1; // '{'
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(format!(
                "JSON nesting depth exceeded (max {})",
                MAX_JSON_DEPTH
            ));
        }
        let mut entries: Vec<(String, Value)> = Vec::new();
        let mut key_idx: Option<HashMap<String, usize>> = None;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Value::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("Expected string key at byte {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "Expected ':' after key '{}' at byte {}",
                    key, self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if let Some(map) = key_idx.as_mut() {
                if let Some(&idx) = map.get(&key) {
                    entries[idx].1 = val;
                } else {
                    let idx = entries.len();
                    map.insert(key.clone(), idx);
                    entries.push((key, val));
                }
            } else if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == &key) {
                *existing = val;
            } else {
                entries.push((key, val));
                if entries.len() == 16 {
                    let mut map = HashMap::with_capacity(32);
                    for (idx, (k, _)) in entries.iter().enumerate() {
                        map.insert(k.clone(), idx);
                    }
                    key_idx = Some(map);
                }
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Value::Object(entries));
                }
                _ => return Err(format!("Expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested_obj(levels: usize, leaf: Value) -> Value {
        let mut v = leaf;
        for _ in 0..levels {
            v = Value::Object(vec![("a".to_string(), v)]);
        }
        v
    }

    #[test]
    fn depth_helpers_and_parser_symmetry() {
        assert_eq!(Value::Null.nesting_depth(), 0);
        assert_eq!(Value::Bool(true).nesting_depth(), 0);
        assert_eq!(Value::Int(42).nesting_depth(), 0);
        assert_eq!(Value::Float(1.5).nesting_depth(), 0);
        assert_eq!(Value::Str("x".into()).nesting_depth(), 0);

        assert_eq!(Value::Array(vec![]).nesting_depth(), 1);
        assert_eq!(Value::Object(vec![]).nesting_depth(), 1);
        assert_eq!(parse_json(r#"{"a":1}"#).unwrap().nesting_depth(), 1);
        assert_eq!(parse_json(r#"{"a":{"b":1}}"#).unwrap().nesting_depth(), 2);

        let d64_scalar = nested_obj(64, Value::Int(1));
        assert_eq!(d64_scalar.nesting_depth(), 64);
        assert!(d64_scalar.validate_depth(MAX_JSON_DEPTH).is_ok());

        let d65_scalar = nested_obj(65, Value::Int(1));
        assert_eq!(d65_scalar.nesting_depth(), 65);
        assert_eq!(
            d65_scalar.validate_depth(MAX_JSON_DEPTH),
            Err("JSON nesting depth exceeded (max 64)".to_string())
        );

        // Parser symmetry: empty and populated containers at 64 vs 65
        let ok_empty_arr = "[".repeat(64) + &"]".repeat(64);
        assert_eq!(parse_json(&ok_empty_arr).unwrap().nesting_depth(), 64);
        let bad_empty_arr = "[".repeat(65) + &"]".repeat(65);
        assert_eq!(
            parse_json(&bad_empty_arr),
            Err("JSON nesting depth exceeded (max 64)".to_string())
        );
        let bad_70_arr = "[".repeat(70) + &"]".repeat(70);
        assert!(parse_json(&bad_70_arr).is_err());

        let ok_empty_obj = "{\"a\":".repeat(63) + "{}" + &"}".repeat(63);
        assert_eq!(parse_json(&ok_empty_obj).unwrap().nesting_depth(), 64);
        let ok_scalar_obj = "{\"a\":".repeat(63) + "{\"a\":1}" + &"}".repeat(63);
        assert_eq!(parse_json(&ok_scalar_obj).unwrap().nesting_depth(), 64);
        let bad_empty_obj = "{\"a\":".repeat(64) + "{}" + &"}".repeat(64);
        assert_eq!(
            parse_json(&bad_empty_obj),
            Err("JSON nesting depth exceeded (max 64)".to_string())
        );
    }

    #[test]
    fn iterative_write_json_into_formatting_and_deep_value() {
        let val = Value::Object(vec![
            ("n".into(), Value::Null),
            ("b".into(), Value::Bool(false)),
            ("i".into(), Value::Int(-99)),
            ("f_whole".into(), Value::Float(42.0)),
            ("f_neg_zero".into(), Value::Float(-0.0)),
            ("f_big".into(), Value::Float(1e20)),
            ("f_nan".into(), Value::Float(f64::NAN)),
            ("f_inf".into(), Value::Float(f64::INFINITY)),
            (
                "s".into(),
                Value::Str("a\"b\\c\n\r\t\u{08}\u{0C}\u{01}".into()),
            ),
            ("empty_arr".into(), Value::Array(vec![])),
            ("empty_obj".into(), Value::Object(vec![])),
            (
                "nested".into(),
                Value::Array(vec![
                    Value::Int(1),
                    Value::Object(vec![("k".into(), Value::Str("v".into()))]),
                ]),
            ),
        ]);
        let mut buf = String::new();
        val.write_json_into(&mut buf);
        assert_eq!(buf, val.to_json());
        assert_eq!(
            buf,
            r#"{"n":null,"b":false,"i":-99,"f_whole":42.0,"f_neg_zero":-0.0,"f_big":100000000000000000000,"f_nan":null,"f_inf":null,"s":"a\"b\\c\n\r\t\b\f\u0001","empty_arr":[],"empty_obj":{},"nested":[1,{"k":"v"}]}"#
        );

        // Deeply nested iterative serialization without stack overflow
        let deep = nested_obj(500, Value::Int(7));
        assert_eq!(deep.nesting_depth(), 500);
        let s = deep.to_json();
        assert_eq!(s, format!("{}7{}", "{\"a\":".repeat(500), "}".repeat(500)));
    }

    #[test]
    fn parse_object_large_duplicate_keys() {
        let mut parts = Vec::new();
        for i in 0..30 {
            parts.push(format!("\"k{}\":{}", i, i));
        }
        // Overwrite early (<16) and late (>=16) keys
        parts.push("\"k2\":200".to_string());
        parts.push("\"k20\":2000".to_string());
        parts.push("\"k30\":30".to_string());
        let json_str = format!("{{{}}}", parts.join(","));
        let parsed = parse_json(&json_str).unwrap();
        let entries = parsed.as_object().unwrap();
        assert_eq!(entries.len(), 31);
        assert_eq!(entries[2], ("k2".to_string(), Value::Int(200)));
        assert_eq!(entries[20], ("k20".to_string(), Value::Int(2000)));
        assert_eq!(entries[30], ("k30".to_string(), Value::Int(30)));
    }

    #[test]
    fn try_set_and_unset_path_validation_and_mutation() {
        let mut doc = parse_json(r#"{"a":{"b":1},"c":5}"#).unwrap();

        assert_eq!(
            doc.try_set_path("", Value::Int(1)),
            Err("Invalid empty field path segment".to_string())
        );
        assert_eq!(
            doc.try_set_path(".a", Value::Int(1)),
            Err("Invalid empty field path segment".to_string())
        );
        assert_eq!(
            doc.try_set_path("a.", Value::Int(1)),
            Err("Invalid empty field path segment".to_string())
        );
        assert_eq!(
            doc.try_set_path("a..b", Value::Int(1)),
            Err("Invalid empty field path segment".to_string())
        );

        assert_eq!(doc.try_set_path("a.b", Value::Int(1)), Ok(false));
        assert_eq!(doc.try_set_path("a.b", Value::Int(2)), Ok(true));
        assert_eq!(doc.get_path("a.b"), Some(&Value::Int(2)));

        // Replace scalar parent with object
        assert_eq!(doc.try_set_path("c.d", Value::Int(9)), Ok(true));
        assert_eq!(doc.get_path("c.d"), Some(&Value::Int(9)));

        // Depth limit check: 64 segments + depth 0 scalar == 64 (ok), depth 1 obj == 65 (err)
        let path64 = (0..64).map(|_| "k").collect::<Vec<_>>().join(".");
        let mut d_ok = Value::Object(Vec::new());
        assert_eq!(d_ok.try_set_path(&path64, Value::Int(1)), Ok(true));
        assert_eq!(d_ok.nesting_depth(), 64);

        let mut d_err = Value::Object(Vec::new());
        assert_eq!(
            d_err.try_set_path(&path64, Value::Object(Vec::new())),
            Err("JSON nesting depth exceeded (max 64)".to_string())
        );

        assert_eq!(
            doc.try_unset_path(""),
            Err("Invalid empty field path segment".to_string())
        );
        assert_eq!(
            doc.try_unset_path("a..b"),
            Err("Invalid empty field path segment".to_string())
        );
        assert_eq!(doc.try_unset_path("missing.x"), Ok(false));
        assert_eq!(doc.try_unset_path("a.b"), Ok(true));
        assert_eq!(doc.try_unset_path("a.b"), Ok(false));
    }

    #[test]
    fn exact_numeric_comparison_and_ordered_keys() {
        assert_eq!(
            Value::Int(42).mongo_cmp(&Value::Float(42.0)),
            Ordering::Equal
        );
        assert!(Value::Int(42).mongo_eq(&Value::Float(42.0)));
        assert_eq!(
            Value::Int(0).mongo_cmp(&Value::Float(-0.0)),
            Ordering::Equal
        );
        assert!(Value::Int(0).mongo_eq(&Value::Float(-0.0)));
        assert!(Value::Float(-0.0).mongo_eq(&Value::Float(0.0)));
        assert_eq!(
            Value::Int(9_007_199_254_740_993).mongo_cmp(&Value::Float(9_007_199_254_740_992.0)),
            Ordering::Greater
        );
        assert!(!Value::Int(9_007_199_254_740_993).mongo_eq(&Value::Float(9_007_199_254_740_992.0)));
        assert_eq!(
            Value::Int(i64::MAX).mongo_cmp(&Value::Float(9_223_372_036_854_775_808.0)),
            Ordering::Less
        );
        assert_eq!(
            Value::Int(i64::MIN).mongo_cmp(&Value::Float(-9_223_372_036_854_775_808.0)),
            Ordering::Equal
        );
        assert!(Value::Int(i64::MIN).mongo_eq(&Value::Float(-9_223_372_036_854_775_808.0)));
        assert_ne!(
            Value::Int(i64::MAX).to_index_key(),
            Value::Float(9_223_372_036_854_775_808.0).to_index_key()
        );
        assert_eq!(
            Value::Int(0).to_index_key(),
            Value::Float(-0.0).to_index_key()
        );

        let ordered_samples = vec![
            Value::Null,
            Value::Float(f64::NEG_INFINITY),
            Value::Int(i64::MIN),
            Value::Int(i64::MIN + 1),
            Value::Int(-9_007_199_254_740_993),
            Value::Float(-9_007_199_254_740_992.0),
            Value::Int(-9_007_199_254_740_991),
            Value::Float(-1.5),
            Value::Int(-1),
            Value::Float(-0.5),
            Value::Int(0),
            Value::Float(0.5),
            Value::Int(1),
            Value::Int(9_007_199_254_740_991),
            Value::Float(9_007_199_254_740_992.0),
            Value::Int(9_007_199_254_740_993),
            Value::Int(i64::MAX - 1),
            Value::Int(i64::MAX),
            Value::Float(9_223_372_036_854_775_808.0),
            Value::Float(f64::INFINITY),
            Value::Float(f64::NAN),
            Value::Str(String::new()),
            Value::Str("a".into()),
            Value::Str("b".into()),
            Value::Object(vec![]),
            Value::Object(vec![("a".into(), Value::Int(1))]),
            Value::Array(vec![]),
            Value::Array(vec![Value::Int(1)]),
            Value::Bool(false),
            Value::Bool(true),
        ];

        for i in 0..ordered_samples.len() {
            for j in 0..ordered_samples.len() {
                let a = &ordered_samples[i];
                let b = &ordered_samples[j];
                assert_eq!(a.mongo_cmp(b), i.cmp(&j), "mongo_cmp mismatch at {i}, {j}");
                let same_composite = matches!(
                    (a, b),
                    (Value::Object(_), Value::Object(_)) | (Value::Array(_), Value::Array(_))
                );
                if !same_composite || i == j {
                    assert_eq!(
                        a.to_ordered_index_key().cmp(&b.to_ordered_index_key()),
                        i.cmp(&j),
                        "ordered key cmp mismatch at {i}, {j}"
                    );
                }
            }
        }
        assert_eq!(
            Value::Int(0).to_ordered_index_key(),
            Value::Float(-0.0).to_ordered_index_key()
        );
        assert_eq!(
            Value::Int(42).to_ordered_index_key(),
            Value::Float(42.0).to_ordered_index_key()
        );

        assert_eq!(ordered_key_prefix_upper_bound(&[]), None);
        assert_eq!(ordered_key_prefix_upper_bound(&[0xFF, 0xFF]), None);
        assert_eq!(
            ordered_key_prefix_upper_bound(&[0x02, b'a', 0xFF]),
            Some(vec![0x02, b'b'])
        );
        assert_eq!(
            ordered_key_prefix_upper_bound(&[0x02, b'a']),
            Some(vec![0x02, b'b'])
        );
    }
}
