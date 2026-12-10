use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use rustdoc_core::json::{parse_json, Value};

static CGI_TMP_SEQ: AtomicUsize = AtomicUsize::new(1);

fn temp_cgi_dir(label: &str) -> PathBuf {
    let n = CGI_TMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "rustdoc_cgi_sec_{}_{}_{}",
        label,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct CgiResponse {
    status_code: u16,
    status_line: String,
    headers: BTreeMap<String, String>,
    body: Value,
}

fn run_cgi(
    data_dir: &Path,
    method: &str,
    query_string: &str,
    extra_env: &[(&str, &str)],
    body: Option<&str>,
) -> CgiResponse {
    let bin = env!("CARGO_BIN_EXE_rustdb");
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("GATEWAY_INTERFACE", "CGI/1.1")
        .env("RUSTDB_DATA_DIR", data_dir)
        .env("REQUEST_METHOD", method)
        .env("QUERY_STRING", query_string)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(payload) = body {
        cmd.env("CONTENT_LENGTH", payload.len().to_string());
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().expect("failed to spawn rustdb binary");
    if let Some(payload) = body {
        let mut stdin = child.stdin.take().expect("stdin piped");
        stdin.write_all(payload.as_bytes()).unwrap();
    } else {
        drop(child.stdin.take());
    }

    let output = child.wait_with_output().expect("wait_with_output failed");
    assert!(
        output.status.success(),
        "rustdb exited with non-zero status {:?}: stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let raw = String::from_utf8(output.stdout).expect("CGI output must be valid UTF-8");
    let (hdr_block, body_str) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("Missing CGI header/body separator in:\n{}", raw));

    let mut headers = BTreeMap::new();
    for line in hdr_block.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once(':')
            .unwrap_or_else(|| panic!("Malformed CGI header line: {:?}", line));
        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
    }

    let status_line = headers
        .get("status")
        .cloned()
        .expect("CGI response must contain Status header");
    let status_code: u16 = status_line
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();

    let content_len: usize = headers
        .get("content-length")
        .expect("CGI response must contain Content-Length")
        .parse()
        .unwrap();
    assert_eq!(content_len, body_str.len());

    let parsed_body =
        parse_json(body_str).unwrap_or_else(|e| panic!("Invalid JSON body '{}': {}", body_str, e));

    CgiResponse {
        status_code,
        status_line,
        headers,
        body: parsed_body,
    }
}

fn assert_uninitialized(data_dir: &Path) {
    assert!(!data_dir.join("auth.json").exists());
    let st = run_cgi(
        data_dir,
        "POST",
        "",
        &[("CONTENT_TYPE", "application/json")],
        Some(r#"{"action":"studioStatus"}"#),
    );
    assert_eq!(st.status_code, 200);
    assert!(!st.headers.contains_key("access-control-allow-origin"));
    assert_eq!(
        st.body
            .get("result")
            .and_then(|r| r.get("initialized"))
            .and_then(|v| v.as_bool()),
        Some(false)
    );
}

#[test]
fn cgi_rejects_get_non_json_content_type_and_cross_origin_studio_bootstrap() {
    let dir = temp_cgi_dir("rejections");

    // 1. Rejects GET ?json=... with HTTP 405 and keeps DB uninitialized
    let get_ping = run_cgi(
        &dir,
        "GET",
        "json=%7B%22action%22%3A%22ping%22%7D",
        &[],
        None,
    );
    assert_eq!(get_ping.status_code, 405);
    assert!(get_ping.status_line.starts_with("405"));
    assert_eq!(
        get_ping.body.get("ok").and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        get_ping.body.get("code").and_then(|v| v.as_str()),
        Some("METHOD_NOT_ALLOWED")
    );
    assert!(!get_ping.headers.contains_key("access-control-allow-origin"));
    assert_uninitialized(&dir);

    let get_setup = run_cgi(
        &dir,
        "GET",
        "json=%7B%22action%22%3A%22studioSetup%22%2C%22password%22%3A%22StrongPassword!2026%22%7D",
        &[],
        None,
    );
    assert_eq!(get_setup.status_code, 405);
    assert_uninitialized(&dir);

    // 2. Rejects POST with Content-Type: text/plain (and missing Content-Type) with HTTP 415
    let text_post = run_cgi(
        &dir,
        "POST",
        "",
        &[("CONTENT_TYPE", "text/plain")],
        Some(r#"{"action":"studioSetup","password":"StrongPassword!2026"}"#),
    );
    assert_eq!(text_post.status_code, 415);
    assert!(text_post.status_line.starts_with("415"));
    assert_eq!(
        text_post.body.get("code").and_then(|v| v.as_str()),
        Some("UNSUPPORTED_MEDIA_TYPE")
    );
    assert!(!text_post
        .headers
        .contains_key("access-control-allow-origin"));
    assert_uninitialized(&dir);

    let missing_ct = run_cgi(
        &dir,
        "POST",
        "",
        &[],
        Some(r#"{"action":"studioSetup","password":"StrongPassword!2026"}"#),
    );
    assert_eq!(missing_ct.status_code, 415);
    assert_uninitialized(&dir);

    // 3. Uninitialized OPTIONS and POST studioStatus omit Access-Control-Allow-Origin (no '*')
    let opt = run_cgi(&dir, "OPTIONS", "", &[], None);
    assert_eq!(opt.status_code, 200);
    assert!(!opt.headers.contains_key("access-control-allow-origin"));

    let status_res = run_cgi(
        &dir,
        "POST",
        "",
        &[("CONTENT_TYPE", "application/json; charset=utf-8")],
        Some(r#"{"action":"studioStatus"}"#),
    );
    assert_eq!(status_res.status_code, 200);
    assert!(!status_res
        .headers
        .contains_key("access-control-allow-origin"));
    assert_eq!(
        status_res
            .body
            .get("result")
            .and_then(|r| r.get("initialized"))
            .and_then(|v| v.as_bool()),
        Some(false)
    );

    // 4. Rejects studioSetup with evil Origin, null Origin, or cross-site Sec-Fetch-Site with 403
    let setup_body =
        r#"{"action":"studioSetup","password":"StrongPassword!2026","cors_origin":"*"}"#;

    let evil_origin = run_cgi(
        &dir,
        "POST",
        "",
        &[
            ("CONTENT_TYPE", "application/json"),
            ("HTTP_ORIGIN", "https://evil.example"),
            ("HTTP_HOST", "db.example.com"),
            ("HTTP_X_FORWARDED_PROTO", "https"),
        ],
        Some(setup_body),
    );
    assert_eq!(evil_origin.status_code, 403);
    assert_eq!(
        evil_origin.body.get("code").and_then(|v| v.as_str()),
        Some("FORBIDDEN")
    );
    assert!(!evil_origin
        .headers
        .contains_key("access-control-allow-origin"));
    assert_uninitialized(&dir);

    let null_origin = run_cgi(
        &dir,
        "POST",
        "",
        &[
            ("CONTENT_TYPE", "application/json"),
            ("HTTP_ORIGIN", "null"),
            ("HTTP_HOST", "db.example.com"),
            ("HTTP_X_FORWARDED_PROTO", "https"),
        ],
        Some(setup_body),
    );
    assert_eq!(null_origin.status_code, 403);
    assert_eq!(
        null_origin.body.get("code").and_then(|v| v.as_str()),
        Some("FORBIDDEN")
    );
    assert!(!null_origin
        .headers
        .contains_key("access-control-allow-origin"));
    assert_uninitialized(&dir);

    let cross_site = run_cgi(
        &dir,
        "POST",
        "",
        &[
            ("CONTENT_TYPE", "application/json"),
            ("HTTP_SEC_FETCH_SITE", "cross-site"),
            ("HTTP_ORIGIN", "https://db.example.com"),
            ("HTTP_HOST", "db.example.com"),
            ("HTTP_X_FORWARDED_PROTO", "https"),
        ],
        Some(setup_body),
    );
    assert_eq!(cross_site.status_code, 403);
    assert_eq!(
        cross_site.body.get("code").and_then(|v| v.as_str()),
        Some("FORBIDDEN")
    );
    assert!(!cross_site
        .headers
        .contains_key("access-control-allow-origin"));
    assert_uninitialized(&dir);

    // 5. Allows studioSetup behind TLS-terminating proxy with HTTP 200 and NO Access-Control-Allow-Origin
    let proxy_setup = run_cgi(
        &dir,
        "POST",
        "",
        &[
            ("CONTENT_TYPE", "application/json"),
            ("HTTP_ORIGIN", "https://db.example.com"),
            ("HTTP_HOST", "db.example.com"),
            ("HTTP_X_FORWARDED_PROTO", "https"),
            ("HTTP_SEC_FETCH_SITE", "same-origin"),
        ],
        Some(setup_body),
    );
    assert_eq!(proxy_setup.status_code, 200);
    assert_eq!(
        proxy_setup.body.get("ok").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert!(!proxy_setup
        .headers
        .contains_key("access-control-allow-origin"));

    let setup_res = proxy_setup.body.get("result").unwrap();
    assert_eq!(
        setup_res.get("initialized").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        setup_res.get("cors_origin").and_then(|v| v.as_str()),
        Some("*")
    );
    let admin_key = setup_res
        .get("admin_key")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();

    // 6. studioLogin, studioUpdateSecurity, studioLogout omit Access-Control-Allow-Origin even when cors_origin is "*"
    let bad_login = run_cgi(
        &dir,
        "POST",
        "",
        &[
            ("CONTENT_TYPE", "application/json"),
            ("HTTP_ORIGIN", "https://db.example.com"),
            ("HTTP_HOST", "db.example.com"),
            ("HTTP_X_FORWARDED_PROTO", "https"),
            ("HTTP_SEC_FETCH_SITE", "same-origin"),
        ],
        Some(r#"{"action":"studioLogin","password":"WrongPassword"}"#),
    );
    assert_eq!(bad_login.status_code, 401);
    assert!(!bad_login
        .headers
        .contains_key("access-control-allow-origin"));

    let good_login = run_cgi(
        &dir,
        "POST",
        "",
        &[
            ("CONTENT_TYPE", "application/json"),
            ("HTTP_ORIGIN", "https://db.example.com"),
            ("HTTP_HOST", "db.example.com"),
            ("HTTP_X_FORWARDED_PROTO", "https"),
            ("HTTP_SEC_FETCH_SITE", "same-origin"),
        ],
        Some(r#"{"action":"studioLogin","password":"StrongPassword!2026"}"#),
    );
    assert_eq!(good_login.status_code, 200);
    assert!(!good_login
        .headers
        .contains_key("access-control-allow-origin"));
    let sess_tok = good_login
        .body
        .get("result")
        .unwrap()
        .get("session_token")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();

    let upd_sec = run_cgi(
        &dir,
        "POST",
        "",
        &[
            ("CONTENT_TYPE", "application/json"),
            ("HTTP_X_STUDIO_SESSION", sess_tok.as_str()),
            ("HTTP_ORIGIN", "https://db.example.com"),
            ("HTTP_HOST", "db.example.com"),
            ("HTTP_X_FORWARDED_PROTO", "https"),
            ("HTTP_SEC_FETCH_SITE", "same-origin"),
        ],
        Some(r#"{"action":"studioUpdateSecurity","allow_public_read":false,"cors_origin":"*"}"#),
    );
    assert_eq!(upd_sec.status_code, 200);
    assert!(!upd_sec.headers.contains_key("access-control-allow-origin"));

    let bad_upd_origin = run_cgi(
        &dir,
        "POST",
        "",
        &[
            ("CONTENT_TYPE", "application/json"),
            ("HTTP_X_STUDIO_SESSION", sess_tok.as_str()),
            ("HTTP_ORIGIN", "https://evil.example"),
            ("HTTP_HOST", "db.example.com"),
            ("HTTP_X_FORWARDED_PROTO", "https"),
        ],
        Some(r#"{"action":"studioUpdateSecurity","allow_public_read":true}"#),
    );
    assert_eq!(bad_upd_origin.status_code, 403);
    assert!(!bad_upd_origin
        .headers
        .contains_key("access-control-allow-origin"));

    let logout_cross = run_cgi(
        &dir,
        "POST",
        "",
        &[
            ("CONTENT_TYPE", "application/json"),
            ("HTTP_X_STUDIO_SESSION", sess_tok.as_str()),
            ("HTTP_SEC_FETCH_SITE", "cross-site"),
        ],
        Some(r#"{"action":"studioLogout"}"#),
    );
    assert_eq!(logout_cross.status_code, 403);
    assert!(!logout_cross
        .headers
        .contains_key("access-control-allow-origin"));

    let logout = run_cgi(
        &dir,
        "POST",
        "",
        &[
            ("CONTENT_TYPE", "application/json"),
            ("HTTP_X_STUDIO_SESSION", sess_tok.as_str()),
            ("HTTP_ORIGIN", "https://db.example.com"),
            ("HTTP_HOST", "db.example.com"),
            ("HTTP_X_FORWARDED_PROTO", "https"),
            ("HTTP_SEC_FETCH_SITE", "same-origin"),
        ],
        Some(r#"{"action":"studioLogout"}"#),
    );
    assert_eq!(logout.status_code, 200);
    assert_eq!(
        logout
            .body
            .get("result")
            .and_then(|r| r.get("logged_out"))
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert!(!logout.headers.contains_key("access-control-allow-origin"));

    // Sanity check: regular API action after setup with cors_origin="*" DOES emit "*"
    let ping_star = run_cgi(
        &dir,
        "POST",
        "",
        &[
            ("CONTENT_TYPE", "application/json"),
            ("HTTP_X_API_KEY", admin_key.as_str()),
        ],
        Some(r#"{"action":"ping"}"#),
    );
    assert_eq!(ping_star.status_code, 200);
    assert_eq!(
        ping_star
            .headers
            .get("access-control-allow-origin")
            .map(|s| s.as_str()),
        Some("*")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cgi_cli_style_post_and_configured_cors_for_api_actions() {
    let dir = temp_cgi_dir("cli_cors");

    // 7. CLI-style CGI POST (no Origin, no Sec-Fetch-Site, Content-Type: application/json) succeeds
    let setup = run_cgi(
        &dir,
        "POST",
        "",
        &[("CONTENT_TYPE", "application/json")],
        Some(
            r#"{"action":"studioSetup","password":"StrongPassword!2026","cors_origin":"https://client.example.com"}"#,
        ),
    );
    assert_eq!(setup.status_code, 200);
    assert!(!setup.headers.contains_key("access-control-allow-origin"));
    let res = setup.body.get("result").unwrap();
    let admin_key = res.get("admin_key").unwrap().as_str().unwrap().to_string();
    let ro_key = res
        .get("readonly_key")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();

    // CLI-style CGI POST for insertOne succeeds and emits configured Access-Control-Allow-Origin
    let ins = run_cgi(
        &dir,
        "POST",
        "",
        &[
            ("CONTENT_TYPE", "application/json"),
            ("HTTP_X_API_KEY", admin_key.as_str()),
        ],
        Some(
            r#"{"action":"insertOne","collection":"notes","document":{"_id":"n1","msg":"hello"}}"#,
        ),
    );
    assert_eq!(ins.status_code, 200);
    assert_eq!(
        ins.headers
            .get("access-control-allow-origin")
            .map(|s| s.as_str()),
        Some("https://client.example.com")
    );

    // Normal API actions (ping / find) emit configured Access-Control-Allow-Origin
    let bearer_hdr = format!("Bearer {}", admin_key);
    let ping = run_cgi(
        &dir,
        "POST",
        "",
        &[
            ("CONTENT_TYPE", "application/json"),
            ("HTTP_AUTHORIZATION", bearer_hdr.as_str()),
        ],
        Some(r#"{"action":"ping"}"#),
    );
    assert_eq!(ping.status_code, 200);
    assert_eq!(
        ping.body
            .get("result")
            .and_then(|r| r.get("pong"))
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        ping.headers
            .get("access-control-allow-origin")
            .map(|s| s.as_str()),
        Some("https://client.example.com")
    );

    let find = run_cgi(
        &dir,
        "POST",
        "",
        &[
            ("CONTENT_TYPE", "application/json"),
            ("HTTP_X_API_KEY", ro_key.as_str()),
        ],
        Some(r#"{"action":"find","collection":"notes","filter":{"_id":"n1"}}"#),
    );
    assert_eq!(find.status_code, 200);
    assert_eq!(
        find.headers
            .get("access-control-allow-origin")
            .map(|s| s.as_str()),
        Some("https://client.example.com")
    );
    assert_eq!(
        find.body
            .get("result")
            .and_then(|r| r.get("returned_count"))
            .and_then(|v| v.as_i64()),
        Some(1)
    );

    // Initialized OPTIONS emits configured Access-Control-Allow-Origin and POST, OPTIONS methods
    let opt = run_cgi(&dir, "OPTIONS", "", &[], None);
    assert_eq!(opt.status_code, 200);
    assert_eq!(
        opt.headers
            .get("access-control-allow-origin")
            .map(|s| s.as_str()),
        Some("https://client.example.com")
    );
    assert_eq!(
        opt.headers
            .get("access-control-allow-methods")
            .map(|s| s.as_str()),
        Some("POST, OPTIONS")
    );

    let _ = fs::remove_dir_all(&dir);
}
