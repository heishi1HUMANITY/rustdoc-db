#!/usr/bin/env python3
"""
Zero-dependency CLI helper for AI agents and automation scripts operating RustDocDB
over HTTP CGI (`api/rustdb.cgi`) or local CLI execution.
"""

import argparse
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request

USER_AGENT = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)


def send_request(url: str, payload: dict, api_key: str = "") -> tuple[int, dict]:
    body_obj = dict(payload)
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    if api_key:
        headers["X-API-Key"] = api_key
        body_obj.setdefault("api_key", api_key)

    data = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, {"ok": False, "error": f"HTTP {e.code}: {raw[:240]}"}


def cmd_status(args: argparse.Namespace) -> int:
    status, data = send_request(args.url, {"action": "studioStatus"})
    print(json.dumps(data, indent=2, ensure_ascii=False))
    return 0 if status == 200 and data.get("ok") else 1


def cmd_init(args: argparse.Namespace) -> int:
    payload = {
        "action": "studioSetup",
        "password": args.password,
        "cors_origin": args.cors,
    }
    status, data = send_request(args.url, payload)
    if status != 200 or not data.get("ok"):
        print(json.dumps(data, indent=2, ensure_ascii=False), file=sys.stderr)
        return 1

    res = data["result"]
    if args.env_out:
        env_path = pathlib.Path(args.env_out)
        lines = [
            f'RUSTDOC_URL="{args.url}"',
            f'RUSTDOC_ADMIN_KEY="{res["admin_key"]}"',
            f'RUSTDOC_READONLY_KEY="{res["readonly_key"]}"',
        ]
        env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            os.chmod(env_path, 0o600)
        except OSError:
            pass
        print(
            json.dumps(
                {
                    "ok": True,
                    "initialized": True,
                    "env_file": str(env_path),
                    "cors_origin": res["cors_origin"],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    return 0


def cmd_index(args: argparse.Namespace) -> int:
    payload = {
        "action": "createIndex",
        "collection": args.collection,
        "field": args.field,
        "unique": bool(args.unique),
    }
    status, data = send_request(args.url, payload, api_key=args.key)
    print(json.dumps(data, indent=2, ensure_ascii=False))
    return 0 if status == 200 and data.get("ok") else 1


def cmd_security(args: argparse.Namespace) -> int:
    payload: dict = {"action": "studioUpdateSecurity"}
    if args.rotate_admin:
        payload["rotate_admin"] = True
    if args.rotate_readonly:
        payload["rotate_readonly"] = True
    if args.public_read is not None:
        payload["allow_public_read"] = args.public_read.lower() in ("1", "true", "yes", "on")
    if args.cors is not None:
        payload["cors_origin"] = args.cors

    status, data = send_request(args.url, payload, api_key=args.key)
    print(json.dumps(data, indent=2, ensure_ascii=False))
    return 0 if status == 200 and data.get("ok") else 1


def cmd_query(args: argparse.Namespace) -> int:
    try:
        payload = json.loads(args.json)
    except json.JSONDecodeError as e:
        print(f"Invalid --json payload: {e}", file=sys.stderr)
        return 2

    status, data = send_request(args.url, payload, api_key=args.key)
    print(json.dumps(data, indent=2, ensure_ascii=False))
    return 0 if status == 200 and data.get("ok") else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="RustDocDB Pure-CGI Setup & Query CLI")
    sub = parser.add_subparsers(dest="subcmd", required=True)

    p_st = sub.add_parser("status", help="Check studioStatus (initialized state)")
    p_st.add_argument("--url", required=True, help="URL to api/rustdb.cgi")
    p_st.set_defaults(func=cmd_status)

    p_in = sub.add_parser("init", help="First-touch studioSetup initialization")
    p_in.add_argument("--url", required=True, help="URL to api/rustdb.cgi")
    p_in.add_argument("--password", required=True, help="Admin password (>= 8 chars)")
    p_in.add_argument("--cors", default="*", help="CORS Access-Control-Allow-Origin")
    p_in.add_argument("--env-out", help="Optional path to save 0600 .env file with keys")
    p_in.set_defaults(func=cmd_init)

    p_ix = sub.add_parser("index", help="Create a secondary or unique index")
    p_ix.add_argument("--url", required=True, help="URL to api/rustdb.cgi")
    p_ix.add_argument("--key", default=os.environ.get("RUSTDOC_ADMIN_KEY", ""), help="Admin API key")
    p_ix.add_argument("--collection", required=True, help="Collection name")
    p_ix.add_argument("--field", required=True, help="Dot-notation field path")
    p_ix.add_argument("--unique", action="store_true", help="Enforce unique constraint")
    p_ix.set_defaults(func=cmd_index)

    p_sec = sub.add_parser("security", help="Rotate keys or update CORS / public-read mode")
    p_sec.add_argument("--url", required=True, help="URL to api/rustdb.cgi")
    p_sec.add_argument("--key", default=os.environ.get("RUSTDOC_ADMIN_KEY", ""), help="Admin API key")
    p_sec.add_argument("--rotate-admin", action="store_true")
    p_sec.add_argument("--rotate-readonly", action="store_true")
    p_sec.add_argument("--public-read", choices=["true", "false"])
    p_sec.add_argument("--cors")
    p_sec.set_defaults(func=cmd_security)

    p_q = sub.add_parser("query", help="Execute any MQL JSON command")
    p_q.add_argument("--url", required=True, help="URL to api/rustdb.cgi")
    p_q.add_argument("--key", default=os.environ.get("RUSTDOC_ADMIN_KEY", ""), help="API key")
    p_q.add_argument("--json", required=True, help="JSON command object")
    p_q.set_defaults(func=cmd_query)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
