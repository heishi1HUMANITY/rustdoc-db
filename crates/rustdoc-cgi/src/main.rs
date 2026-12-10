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

fn is_json_content_type(ct: &str) -> bool {
    ct.split(';')
        .next()
        .map(|m| m.trim().eq_ignore_ascii_case("application/json"))
        .unwrap_or(false)
}

fn is_studio_management_action(action: &str) -> bool {
    matches!(
        action,
        "studioSetup" | "studioLogin" | "studioLogout" | "studioUpdateSecurity"
    )
}

fn is_valid_authority(auth: &str) -> bool {
    if auth.is_empty()
        || auth.contains(['/', '?', '#', '@', '\\'])
        || auth.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    if let Some(rest) = auth.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr.is_empty() || addr.contains('[') {
            return false;
        }
        if after.is_empty() {
            return true;
        }
        if let Some(port) = after.strip_prefix(':') {
            return !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
        }
        return false;
    }
    if auth.contains(['[', ']']) {
        return false;
    }
    if let Some((host_part, port_part)) = auth.rsplit_once(':') {
        return !host_part.is_empty()
            && !host_part.contains(':')
            && !port_part.is_empty()
            && port_part.bytes().all(|b| b.is_ascii_digit());
    }
    true
}

fn normalize_host_port(authority: &str, scheme: &str) -> String {
    let default_port = match scheme {
        "http" => "80",
        "https" => "443",
        _ => return authority.to_ascii_lowercase(),
    };
    let lower = authority.to_ascii_lowercase();
    if lower.starts_with('[') {
        if let Some(bracket_end) = lower.find(']') {
            let after = &lower[bracket_end + 1..];
            if let Some(port) = after.strip_prefix(':') {
                if port == default_port {
                    return lower[..=bracket_end].to_string();
                }
            }
        }
        return lower;
    }
    if let Some((host_part, port_part)) = lower.rsplit_once(':') {
        if !host_part.contains(':') && port_part == default_port {
            return host_part.to_string();
        }
    }
    lower
}

#[allow(clippy::too_many_arguments)]
fn verify_studio_same_origin(
    sec_fetch_site: Option<&str>,
    origin: Option<&str>,
    host: Option<&str>,
    forwarded_host: Option<&str>,
    forwarded_proto: Option<&str>,
    https_env: Option<&str>,
    request_scheme: Option<&str>,
    forwarded_ssl: Option<&str>,
    server_port: Option<&str>,
) -> Result<(), String> {
    if let Some(sfs) = sec_fetch_site {
        if sfs.contains(['\r', '\n', '\0']) {
            return Err("Invalid Sec-Fetch-Site header".to_string());
        }
        let trimmed = sfs.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("same-origin") {
            return Err(format!(
                "Cross-origin studio request blocked (Sec-Fetch-Site: {})",
                trimmed
            ));
        }
    }

    if let Some(orig_raw) = origin {
        if orig_raw.contains(['\r', '\n', '\0']) {
            return Err("Invalid Origin header".to_string());
        }
        let orig = orig_raw.trim();
        if !orig.is_empty() {
            if orig.eq_ignore_ascii_case("null") {
                return Err("Null Origin is not allowed for studio management actions".to_string());
            }
            let Some((scheme_raw, authority_raw)) = orig.split_once("://") else {
                return Err("Malformed Origin header".to_string());
            };
            let scheme = scheme_raw.to_ascii_lowercase();
            if scheme != "http" && scheme != "https" {
                return Err("Origin scheme must be http or https".to_string());
            }
            if !is_valid_authority(authority_raw) {
                return Err("Invalid Origin authority".to_string());
            }

            if forwarded_host.is_some_and(|fh| fh.contains(['\r', '\n', '\0'])) {
                return Err("Invalid X-Forwarded-Host header".to_string());
            }
            if host.is_some_and(|h| h.contains(['\r', '\n', '\0'])) {
                return Err("Invalid Host header".to_string());
            }

            let fwd_host_first = forwarded_host
                .and_then(|fh| fh.split(',').next())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());

            let expected_host_raw = fwd_host_first
                .or_else(|| host.map(|h| h.trim()).filter(|h| !h.is_empty()))
                .ok_or_else(|| {
                    "Missing Host header for studio same-origin validation".to_string()
                })?;

            if !is_valid_authority(expected_host_raw) {
                return Err("Invalid Host header".to_string());
            }

            let norm_origin = normalize_host_port(authority_raw, &scheme);
            let norm_host = normalize_host_port(expected_host_raw, &scheme);
            if norm_origin != norm_host {
                return Err(format!(
                    "Origin host mismatch: '{}' does not match '{}'",
                    authority_raw, expected_host_raw
                ));
            }

            let proto_first = forwarded_proto
                .and_then(|fp| fp.split(',').next())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());

            let is_https_true = https_env
                .map(|s| s.trim())
                .is_some_and(|s| s.eq_ignore_ascii_case("on") || s == "1")
                || request_scheme
                    .map(|s| s.trim())
                    .is_some_and(|s| s.eq_ignore_ascii_case("https"))
                || proto_first.is_some_and(|s| s.eq_ignore_ascii_case("https"))
                || forwarded_ssl
                    .map(|s| s.trim())
                    .is_some_and(|s| s.eq_ignore_ascii_case("on"))
                || server_port.map(|s| s.trim()) == Some("443");

            let detected_https = if is_https_true {
                Some(true)
            } else if proto_first.is_some_and(|s| s.eq_ignore_ascii_case("http"))
                || request_scheme
                    .map(|s| s.trim())
                    .is_some_and(|s| s.eq_ignore_ascii_case("http"))
            {
                Some(false)
            } else {
                None
            };

            if detected_https == Some(true) && scheme != "https" {
                return Err("Origin scheme mismatch: HTTPS required".to_string());
            }
            if detected_https == Some(false) && scheme != "http" {
                return Err("Origin scheme mismatch: HTTP expected".to_string());
            }
        }
    }

    Ok(())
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
            405 => "405 Method Not Allowed",
            415 => "415 Unsupported Media Type",
            _ => "500 Internal Server Error",
        };
        let _ = write!(
            out,
            "Status: {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store, no-cache\r\n",
            status_text,
            body_bytes.len()
        );
        if !cors_origin.is_empty() && !cors_origin.contains(['\r', '\n', '\0']) {
            let _ = write!(
                out,
                "Access-Control-Allow-Origin: {}\r\nAccess-Control-Allow-Methods: POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, X-API-Key, X-Studio-Session, Authorization\r\n",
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
        emit_response(true, 200, "", &diag);
        return;
    }

    let fallback_cors = AuthConfig::load_optional(&data_dir)
        .ok()
        .flatten()
        .map(|a| a.cors_origin)
        .unwrap_or_default();

    if is_cgi && req_method == "OPTIONS" {
        let empty = Value::Object(vec![("ok".to_string(), Value::Bool(true))]);
        emit_response(true, 200, &fallback_cors, &empty);
        return;
    }

    if is_cgi {
        if req_method != "POST" {
            let err = Value::Object(vec![
                ("ok".to_string(), Value::Bool(false)),
                (
                    "code".to_string(),
                    Value::Str("METHOD_NOT_ALLOWED".to_string()),
                ),
                (
                    "error".to_string(),
                    Value::Str(
                        "Only POST with Content-Type: application/json is allowed".to_string(),
                    ),
                ),
            ]);
            emit_response(true, 405, &fallback_cors, &err);
            return;
        }

        let content_type = env::var("CONTENT_TYPE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                env::var("HTTP_CONTENT_TYPE")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_default();
        if !is_json_content_type(&content_type) {
            let err = Value::Object(vec![
                ("ok".to_string(), Value::Bool(false)),
                (
                    "code".to_string(),
                    Value::Str("UNSUPPORTED_MEDIA_TYPE".to_string()),
                ),
                (
                    "error".to_string(),
                    Value::Str("Content-Type must be application/json".to_string()),
                ),
            ]);
            emit_response(true, 415, &fallback_cors, &err);
            return;
        }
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

    if raw_input.trim().is_empty() {
        if is_cgi {
            let err = Value::Object(vec![
                ("ok".to_string(), Value::Bool(false)),
                ("code".to_string(), Value::Str("BAD_REQUEST".to_string())),
                (
                    "error".to_string(),
                    Value::Str("Request body must be a JSON object".to_string()),
                ),
            ]);
            emit_response(true, 400, &fallback_cors, &err);
            return;
        }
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

    let action_str = req.get("action").and_then(|v| v.as_str()).unwrap_or("ping");
    let is_studio_mgmt = is_studio_management_action(action_str);
    let err_cors = if is_studio_mgmt || action_str == "studioStatus" {
        ""
    } else {
        fallback_cors.as_str()
    };

    if is_cgi && is_studio_mgmt {
        let sec_fetch_site = env::var("HTTP_SEC_FETCH_SITE").ok();
        let origin = env::var("HTTP_ORIGIN").ok();
        let host = env::var("HTTP_HOST").ok();
        let forwarded_host = env::var("HTTP_X_FORWARDED_HOST").ok();
        let forwarded_proto = env::var("HTTP_X_FORWARDED_PROTO").ok();
        let https_env = env::var("HTTPS").ok();
        let request_scheme = env::var("REQUEST_SCHEME").ok();
        let forwarded_ssl = env::var("HTTP_X_FORWARDED_SSL").ok();
        let server_port = env::var("SERVER_PORT").ok();

        if let Err(msg) = verify_studio_same_origin(
            sec_fetch_site.as_deref(),
            origin.as_deref(),
            host.as_deref(),
            forwarded_host.as_deref(),
            forwarded_proto.as_deref(),
            https_env.as_deref(),
            request_scheme.as_deref(),
            forwarded_ssl.as_deref(),
            server_port.as_deref(),
        ) {
            let err = Value::Object(vec![
                ("ok".to_string(), Value::Bool(false)),
                ("code".to_string(), Value::Str("FORBIDDEN".to_string())),
                ("error".to_string(), Value::Str(msg)),
            ]);
            emit_response(true, 403, "", &err);
            return;
        }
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
            emit_response(is_cgi, err.http_status(), err_cors, &body);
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
            emit_response(is_cgi, err.http_status(), err_cors, &resp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_type_validation() {
        assert!(is_json_content_type("application/json"));
        assert!(is_json_content_type("Application/JSON; charset=utf-8"));
        assert!(is_json_content_type("  application/json ; charset=UTF-8 "));
        assert!(!is_json_content_type(""));
        assert!(!is_json_content_type("text/plain"));
        assert!(!is_json_content_type("application/x-www-form-urlencoded"));
        assert!(!is_json_content_type("application/problem+json"));
    }

    #[test]
    fn studio_same_origin_allows_absent_headers_for_cli_and_php() {
        assert!(verify_studio_same_origin(
            None,
            None,
            Some("db.example.com"),
            None,
            None,
            None,
            None,
            None,
            None
        )
        .is_ok());

        assert!(verify_studio_same_origin(
            Some(""),
            Some("  "),
            Some("db.example.com"),
            None,
            None,
            None,
            None,
            None,
            None
        )
        .is_ok());
    }

    #[test]
    fn studio_same_origin_tls_proxy_and_port_normalization() {
        // TLS-terminating reverse proxy: backend sees HTTP/80, edge is HTTPS
        assert!(verify_studio_same_origin(
            Some("same-origin"),
            Some("https://studio.example.com"),
            Some("internal-backend:8080"),
            Some("studio.example.com, internal-lb"),
            Some("https, http"),
            Some("off"),
            Some("http"),
            None,
            Some("80"),
        )
        .is_ok());

        // Default HTTPS port normalization on host and IPv6
        assert!(verify_studio_same_origin(
            Some("same-origin"),
            Some("https://studio.example.com:443"),
            Some("studio.example.com"),
            None,
            None,
            Some("on"),
            None,
            None,
            Some("443"),
        )
        .is_ok());

        assert!(verify_studio_same_origin(
            Some("same-origin"),
            Some("https://[::1]:443"),
            Some("[::1]"),
            None,
            None,
            Some("1"),
            None,
            None,
            None,
        )
        .is_ok());

        assert!(verify_studio_same_origin(
            Some("same-origin"),
            Some("http://localhost:80"),
            Some("localhost"),
            None,
            Some("http"),
            None,
            None,
            None,
            Some("80"),
        )
        .is_ok());
    }

    #[test]
    fn studio_same_origin_rejects_cross_site_null_host_and_scheme_mismatch() {
        // Cross-site / same-site / none Sec-Fetch-Site
        assert!(verify_studio_same_origin(
            Some("cross-site"),
            Some("https://evil.example"),
            Some("studio.example.com"),
            None,
            Some("https"),
            None,
            None,
            None,
            None,
        )
        .is_err());

        assert!(verify_studio_same_origin(
            Some("same-site"),
            None,
            Some("studio.example.com"),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .is_err());

        // Null origin
        assert!(verify_studio_same_origin(
            Some("same-origin"),
            Some("null"),
            Some("studio.example.com"),
            None,
            Some("https"),
            None,
            None,
            None,
            None,
        )
        .is_err());

        // Host mismatch
        assert!(verify_studio_same_origin(
            Some("same-origin"),
            Some("https://evil.example"),
            Some("studio.example.com"),
            None,
            Some("https"),
            None,
            None,
            None,
            None,
        )
        .is_err());

        // Non-default port mismatch
        assert!(verify_studio_same_origin(
            Some("same-origin"),
            Some("https://studio.example.com:8443"),
            Some("studio.example.com"),
            None,
            Some("https"),
            None,
            None,
            None,
            None,
        )
        .is_err());

        // Scheme mismatch: HTTPS required, HTTP Origin supplied
        assert!(verify_studio_same_origin(
            Some("same-origin"),
            Some("http://studio.example.com"),
            Some("studio.example.com"),
            None,
            Some("https"),
            None,
            None,
            None,
            None,
        )
        .is_err());

        // Scheme mismatch: HTTP expected, HTTPS Origin supplied
        assert!(verify_studio_same_origin(
            Some("same-origin"),
            Some("https://studio.example.com"),
            Some("studio.example.com"),
            None,
            Some("http"),
            None,
            None,
            None,
            None,
        )
        .is_err());

        // Header injection / path in Origin
        assert!(verify_studio_same_origin(
            None,
            Some("https://studio.example.com/path"),
            Some("studio.example.com"),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .is_err());
        assert!(verify_studio_same_origin(
            None,
            Some("https://studio.example.com\r\nX-Evil: 1"),
            Some("studio.example.com"),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .is_err());
    }
}
