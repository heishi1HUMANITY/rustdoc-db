use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::Instant;

use rustdoc_core::auth::AuthConfig;
use rustdoc_core::command::process_request;
use rustdoc_core::json::{parse_json, Value};
use rustdoc_core::storage::DbEngine;

extern "C" {
    fn geteuid() -> u32;
    fn getegid() -> u32;
}

fn resolve_data_dir() -> PathBuf {
    if let Ok(custom) = env::var("RUSTDB_DATA_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    // Prefer Apache/Nginx CGI SCRIPT_FILENAME when present (avoids /proc/self/exe symlink surprises)
    let script_or_exe = env::var("SCRIPT_FILENAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| env::current_exe().ok());

    if let Some(bin_path) = script_or_exe {
        if let Some(parent) = bin_path.parent() {
            let dir_name = parent
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if dir_name == "api" || dir_name == "bin" || dir_name.starts_with("cgi") {
                if let Some(root) = parent.parent() {
                    let candidate = root.join("db_data");
                    // Use ../db_data if it exists or root is writable; else fall back to ./api/db_data
                    if candidate.exists() || is_dir_writable(root) {
                        return candidate;
                    }
                    if is_dir_writable(parent) {
                        return parent.join("db_data");
                    }
                    return candidate;
                }
            }
            return parent.join("db_data");
        }
    }
    PathBuf::from("db_data")
}

fn is_dir_writable(dir: &std::path::Path) -> bool {
    let probe = dir.join(format!(".rustdb_write_probe_{}", std::process::id()));
    match OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn extract_supplied_credential(req: &Value) -> String {
    if let Ok(k) = env::var("HTTP_X_API_KEY") {
        if !k.trim().is_empty() {
            return k.trim().to_string();
        }
    }
    if let Ok(sess) = env::var("HTTP_X_STUDIO_SESSION") {
        if !sess.trim().is_empty() {
            return sess.trim().to_string();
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
        if !k.trim().is_empty() {
            return k.trim().to_string();
        }
    }
    if let Some(s) = req.get("session_token").and_then(|v| v.as_str()) {
        if !s.trim().is_empty() {
            return s.trim().to_string();
        }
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
    let body_bytes = json_str.as_bytes();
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
        let _ = write!(
            out,
            "Status: {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store, no-cache\r\n",
            status_text,
            body_bytes.len()
        );
        if !cors_origin.is_empty() {
            let _ = write!(
                out,
                "Access-Control-Allow-Origin: {}\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, X-API-Key, X-Studio-Session, Authorization\r\n",
                cors_origin
            );
        }
        let _ = write!(out, "\r\n");
        let _ = out.write_all(body_bytes);
        let _ = out.flush();
    } else {
        let _ = writeln!(out, "{}", json_str);
        let _ = out.flush();
    }
}

fn main() {
    let is_cgi = env::var("GATEWAY_INTERFACE").is_ok() || env::var("REQUEST_METHOD").is_ok();
    let req_method = env::var("REQUEST_METHOD")
        .unwrap_or_default()
        .to_uppercase();
    let query_string = env::var("QUERY_STRING").unwrap_or_default();

    // 1. ALWAYS drain stdin FIRST on CGI POST requests so Nginx / Apache HTTP/2
    //    never aborts the stream with ERR_HTTP2_PROTOCOL_ERROR / 502 on early return.
    let mut raw_input = String::new();
    let mut payload_too_large = false;
    if is_cgi {
        if let Ok(cl) = env::var("CONTENT_LENGTH") {
            if let Ok(n) = cl.trim().parse::<usize>() {
                if n > 1_048_576 {
                    payload_too_large = true;
                    let mut sink = io::stdin().take(1_048_576);
                    let mut discard = Vec::new();
                    let _ = sink.read_to_end(&mut discard);
                } else if n > 0 {
                    let mut buf = vec![0u8; n];
                    if io::stdin().read_exact(&mut buf).is_ok() {
                        raw_input = String::from_utf8_lossy(&buf).into_owned();
                    }
                }
            }
        } else if req_method == "POST" {
            // Chunked / unbuffered proxy fallback without CONTENT_LENGTH
            let mut buf = Vec::new();
            let _ = io::stdin().take(1_048_577).read_to_end(&mut buf);
            if buf.len() > 1_048_576 {
                payload_too_large = true;
            } else if !buf.is_empty() {
                raw_input = String::from_utf8_lossy(&buf).into_owned();
            }
        }

        if raw_input.trim().is_empty() && !query_string.is_empty() {
            for pair in query_string.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "json" {
                        raw_input = url_decode(v);
                        break;
                    }
                }
            }
        }
    } else if let Some(arg1) = env::args().nth(1) {
        raw_input = arg1;
    } else {
        let _ = io::stdin().read_to_string(&mut raw_input);
    }

    let data_dir = resolve_data_dir();

    // Zero-touch CGI diagnostic probe (?diag=1)
    if is_cgi && query_string.split('&').any(|p| p == "diag=1") {
        let euid = unsafe { geteuid() };
        let egid = unsafe { getegid() };
        let cwd = env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let diag = Value::Object(vec![
            ("ok".to_string(), Value::Bool(true)),
            ("diag".to_string(), Value::Bool(true)),
            ("euid".to_string(), Value::Int(euid as i64)),
            ("egid".to_string(), Value::Int(egid as i64)),
            ("cwd".to_string(), Value::Str(cwd)),
            (
                "resolved_data_dir".to_string(),
                Value::Str(data_dir.to_string_lossy().into_owned()),
            ),
            (
                "data_dir_exists".to_string(),
                Value::Bool(data_dir.exists()),
            ),
            (
                "data_dir_writable".to_string(),
                Value::Bool(is_dir_writable(&data_dir)),
            ),
        ]);
        emit_response(true, 200, "*", &diag);
        return;
    }

    let fallback_cors = AuthConfig::load_optional(&data_dir)
        .ok()
        .flatten()
        .map(|a| a.cors_origin)
        .unwrap_or_else(|| "*".to_string());

    if is_cgi && req_method == "OPTIONS" {
        let empty = Value::Object(vec![("ok".to_string(), Value::Bool(true))]);
        emit_response(true, 200, &fallback_cors, &empty);
        return;
    }

    if payload_too_large {
        let err = Value::Object(vec![
            ("ok".to_string(), Value::Bool(false)),
            ("code".to_string(), Value::Str("BAD_REQUEST".to_string())),
            (
                "error".to_string(),
                Value::Str("Payload exceeds 1 MB limit".to_string()),
            ),
        ]);
        emit_response(is_cgi, 400, &fallback_cors, &err);
        return;
    }

    let engine = match DbEngine::open(&data_dir) {
        Ok(e) => e,
        Err(err) => {
            let euid = unsafe { geteuid() };
            let body = Value::Object(vec![
                ("ok".to_string(), Value::Bool(false)),
                ("code".to_string(), Value::Str(err.code().to_string())),
                (
                    "error".to_string(),
                    Value::Str(format!(
                        "{} (target: {}, cgi_euid: {})",
                        err,
                        data_dir.to_string_lossy(),
                        euid
                    )),
                ),
            ]);
            emit_response(is_cgi, err.http_status(), &fallback_cors, &body);
            return;
        }
    };

    if raw_input.trim().is_empty() {
        raw_input = "{\"action\":\"studioStatus\"}".to_string();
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
            emit_response(is_cgi, 400, &fallback_cors, &err);
            return;
        }
    };

    let supplied = extract_supplied_credential(&req);
    let t0 = Instant::now();
    match process_request(&engine, &supplied, &req) {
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
            emit_response(is_cgi, 200, &out.cors_origin, &resp);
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
            emit_response(is_cgi, err.http_status(), &fallback_cors, &resp);
        }
    }
}
