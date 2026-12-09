use std::env;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::Instant;

use rustdoc_core::auth::AuthConfig;
use rustdoc_core::command::execute_authenticated_request;
use rustdoc_core::json::{parse_json, Value};
use rustdoc_core::storage::DbEngine;

fn resolve_data_dir() -> PathBuf {
    if let Ok(custom) = env::var("RUSTDB_DATA_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            let dir_name = parent
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if dir_name == "api" || dir_name == "bin" || dir_name.starts_with("cgi") {
                if let Some(root) = parent.parent() {
                    return root.join("db_data");
                }
            }
            return parent.join("db_data");
        }
    }
    PathBuf::from("db_data")
}

fn extract_supplied_key(req: &Value) -> String {
    if let Ok(k) = env::var("HTTP_X_API_KEY") {
        if !k.trim().is_empty() {
            return k.trim().to_string();
        }
    }
    if let Ok(auth) = env::var("HTTP_AUTHORIZATION") {
        let trimmed = auth.trim();
        if let Some(tok) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            if !tok.trim().is_empty() {
                return tok.trim().to_string();
            }
        }
    }
    if let Some(k) = req.get("api_key").and_then(|v| v.as_str()) {
        return k.trim().to_string();
    }
    String::new()
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn emit_response(is_cgi: bool, status_code: u16, cors_origin: &str, body_val: &Value) {
    let json_str = body_val.to_json();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    if is_cgi {
        let status_text = match status_code {
            200 => "200 OK",
            400 => "400 Bad Request",
            401 => "401 Unauthorized",
            403 => "403 Forbidden",
            _ => "500 Internal Server Error",
        };
        if status_code != 200 {
            let _ = write!(out, "Status: {}\r\n", status_text);
        }
        if !cors_origin.is_empty() {
            let _ = write!(
                out,
                "Access-Control-Allow-Origin: {}\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, X-API-Key, Authorization\r\n",
                cors_origin
            );
        }
        let _ = write!(
            out,
            "Content-Type: application/json; charset=utf-8\r\nCache-Control: no-store, no-cache\r\n\r\n{}",
            json_str
        );
    } else {
        let _ = writeln!(out, "{}", json_str);
    }
}

fn main() {
    let is_cgi = env::var("GATEWAY_INTERFACE").is_ok() || env::var("REQUEST_METHOD").is_ok();
    let req_method = env::var("REQUEST_METHOD")
        .unwrap_or_default()
        .to_uppercase();
    let data_dir = resolve_data_dir();

    let auth = match AuthConfig::load_from_dir(&data_dir) {
        Ok(a) => a,
        Err(err) => {
            let body = Value::Object(vec![
                ("ok".to_string(), Value::Bool(false)),
                ("code".to_string(), Value::Str(err.code().to_string())),
                ("error".to_string(), Value::Str(err.to_string())),
            ]);
            emit_response(is_cgi, err.http_status(), "*", &body);
            return;
        }
    };

    if is_cgi && req_method == "OPTIONS" {
        let empty = Value::Object(vec![("ok".to_string(), Value::Bool(true))]);
        emit_response(true, 200, &auth.cors_origin, &empty);
        return;
    }

    let mut raw_input = String::new();
    if is_cgi {
        if let Ok(cl) = env::var("CONTENT_LENGTH") {
            if let Ok(n) = cl.parse::<usize>() {
                if n > 1_048_576 {
                    let err = Value::Object(vec![
                        ("ok".to_string(), Value::Bool(false)),
                        ("code".to_string(), Value::Str("BAD_REQUEST".to_string())),
                        (
                            "error".to_string(),
                            Value::Str("Payload exceeds 1 MB limit".to_string()),
                        ),
                    ]);
                    emit_response(true, 400, &auth.cors_origin, &err);
                    return;
                }
                if n > 0 {
                    let mut buf = vec![0u8; n];
                    if io::stdin().read_exact(&mut buf).is_ok() {
                        raw_input = String::from_utf8_lossy(&buf).into_owned();
                    }
                }
            }
        }
        if raw_input.trim().is_empty() {
            if let Ok(qs) = env::var("QUERY_STRING") {
                for pair in qs.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k == "json" {
                            raw_input = url_decode(v);
                            break;
                        }
                    }
                }
            }
        }
    } else if let Some(arg1) = env::args().nth(1) {
        raw_input = arg1;
    } else {
        let _ = io::stdin().read_to_string(&mut raw_input);
    }

    if raw_input.trim().is_empty() {
        raw_input = "{\"action\":\"ping\"}".to_string();
    }

    let req = match parse_json(&raw_input) {
        Ok(v) => v,
        Err(e) => {
            let err = Value::Object(vec![
                ("ok".to_string(), Value::Bool(false)),
                ("code".to_string(), Value::Str("BAD_REQUEST".to_string())),
                (
                    "error".to_string(),
                    Value::Str(format!("JSON parse error: {}", e)),
                ),
            ]);
            emit_response(is_cgi, 400, &auth.cors_origin, &err);
            return;
        }
    };

    let engine = match DbEngine::open(&data_dir) {
        Ok(e) => e,
        Err(err) => {
            let body = Value::Object(vec![
                ("ok".to_string(), Value::Bool(false)),
                ("code".to_string(), Value::Str(err.code().to_string())),
                ("error".to_string(), Value::Str(err.to_string())),
            ]);
            emit_response(is_cgi, err.http_status(), &auth.cors_origin, &body);
            return;
        }
    };

    let supplied_key = extract_supplied_key(&req);
    let t0 = Instant::now();
    match execute_authenticated_request(&engine, &auth, &supplied_key, &req) {
        Ok(out) => {
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let resp = Value::Object(vec![
                ("ok".to_string(), Value::Bool(true)),
                (
                    "action".to_string(),
                    Value::Str(out.action.as_str().to_string()),
                ),
                ("plan".to_string(), Value::Str(out.plan)),
                (
                    "docs_examined".to_string(),
                    Value::Int(out.docs_examined as i64),
                ),
                (
                    "compute_ms".to_string(),
                    Value::Float((elapsed_ms * 10000.0).round() / 10000.0),
                ),
                ("result".to_string(), out.result),
            ]);
            emit_response(is_cgi, 200, &auth.cors_origin, &resp);
        }
        Err(err) => {
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let resp = Value::Object(vec![
                ("ok".to_string(), Value::Bool(false)),
                ("code".to_string(), Value::Str(err.code().to_string())),
                (
                    "compute_ms".to_string(),
                    Value::Float((elapsed_ms * 10000.0).round() / 10000.0),
                ),
                ("error".to_string(), Value::Str(err.to_string())),
            ]);
            emit_response(is_cgi, err.http_status(), &auth.cors_origin, &resp);
        }
    }
}
