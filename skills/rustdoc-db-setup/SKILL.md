---
name: rustdoc-db-setup
description: Deploy, bootstrap, configure, and query RustDocDB (the zero-dependency static Rust Mongo-like CGI NoSQL DBMS, heishi1HUMANITY/rustdoc-db) without PHP. Use whenever asked to set up or initialize a RustDocDB instance, build or deploy rustdb.cgi and index.html to a shared server, issue or rotate RustDocDB Admin and Read-Only API keys, provision collections and secondary or unique indexes, wire an application backend or frontend to RustDocDB, or run MQL CRUD and aggregation queries against a rustdb.cgi endpoint.
---

# rustdoc-db-setup

Set up, secure, and operate a zero-PHP RustDocDB instance (`api/rustdb.cgi` + static `index.html`) over HTTP JSON CGI from local builds through schema indexing and application integration.

## When to Use

- Deploying a new RustDocDB instance to a Linux shared hosting server or local CGI environment
- Initializing an unconfigured `rustdb.cgi` endpoint (`studioSetup`) and storing `RUSTDOC_ADMIN_KEY` and `RUSTDOC_READONLY_KEY`
- Designing collections, provisioning secondary or unique indexes (`createIndex`), and seeding initial documents
- Connecting a web frontend, backend service, or AI workflow to query or mutate documents via MQL (`find`, `insertOne`, `updateOne`, `aggregate`)
- Rotating API keys, restricting `cors_origin`, or toggling `allow_public_read` via `studioUpdateSecurity`

## Steps

### 1. Build or Obtain the Pure-CGI Bundle

From a checkout of `heishi1HUMANITY/rustdoc-db`, build the static Linux `x86_64` deployment archive (`index.html` + `api/rustdb.cgi`, zero PHP files):

```bash
./scripts/build-cgi-bundle.sh
```

Verify that `dist/rustdoc-db-cgi-bundle.zip` contains `index.html` (`0644`), `api/` (`0755`), and `api/rustdb.cgi` (`0755`) with zero dynamic library dependencies (`readelf -d` shows no `NEEDED` entries). For `musl` toolchains on Ubuntu CI, pass `x86_64-unknown-linux-musl`. For FreeBSD shared servers (such as Sakura Rental Server), cross-compile `rustdoc-cgi` for `x86_64-unknown-freebsd`.

### 2. Deploy and Confirm CGI Reachability

Extract the bundle into the target public web directory (for example `public_html/rustdb/`). Ensure both `api/` and `api/rustdb.cgi` retain `0755` permissions (`0705` on strict group-write suEXEC hosts). Never place `Options +ExecCGI` in `.htaccess` unless the host explicitly requires it, because hosts that enable `.cgi` globally often reject `Options` overrides with HTTP 500.

Check reachability and initialization state using the bundled zero-dependency CLI (`scripts/rustdoc_cli.py`):

```bash
python3 skills/rustdoc-db-setup/scripts/rustdoc_cli.py status \
  --url "https://example.com/rustdb/api/rustdb.cgi"
```

Expected output is JSON containing `"ok": true` and `"initialized": false` (fresh deployment) or `"initialized": true`.

### 3. Bootstrap Credentials (`studioSetup`)

When `"initialized": false`, claim and lock the instance atomically (`flock LOCK_EX`, PBKDF2-HMAC-SHA256 100,000 iterations, automatic `db_data/` `0700` + `.htaccess` lockdown) and write the issued keys directly to an ignored `.env` file (`0600`):

```bash
python3 skills/rustdoc-db-setup/scripts/rustdoc_cli.py init \
  --url "https://example.com/rustdb/api/rustdb.cgi" \
  --password "<STRONG_ADMIN_PASSWORD_MIN_8_CHARS>" \
  --cors "https://app.example.com" \
  --env-out ".env.rustdoc"
```

`studioSetup` is strictly first-touch: once initialized, any subsequent `studioSetup` call returns HTTP 403 (`ALREADY_INITIALIZED`). Keep `RUSTDOC_ADMIN_KEY` (`rk_admin_...`) strictly in server-side secrets or local agent `.env` files; expose only `RUSTDOC_READONLY_KEY` (`rk_ro_...`) to browser frontends.

### 4. Provision Indexes Before Data Ingestion

Create secondary and unique indexes before inserting application records so `E11000_DUPLICATE_KEY` constraints and `IXSCAN` query plans apply immediately:

```bash
python3 skills/rustdoc-db-setup/scripts/rustdoc_cli.py index \
  --url "$RUSTDOC_URL" \
  --key "$RUSTDOC_ADMIN_KEY" \
  --collection "users" \
  --field "email" \
  --unique
```

### 5. Execute and Verify MQL Queries

Send CRUD or aggregation payloads via `rustdoc_cli.py query` (or direct HTTP `POST` with `Content-Type: application/json` and `X-API-Key: <KEY>`). See `references/mql-protocol.md` for the complete 21-action wire schema and MQL operator list.

```bash
python3 skills/rustdoc-db-setup/scripts/rustdoc_cli.py query \
  --url "$RUSTDOC_URL" \
  --key "$RUSTDOC_READONLY_KEY" \
  --json '{"action":"find","collection":"users","filter":{"email":"alice@example.com"}}'
```

Verify that queries on indexed equality or `$in` predicates report `"plan": "IXSCAN(<field>)"` in the response envelope.

## Gotchas

- **suEXEC permission rules**: Apache suEXEC refuses to execute symlinks or group/world-writable binaries (`0775` or `0777`). Keep `api/` and `api/rustdb.cgi` as real regular files with `0755` (or `0705`).
- **Proxy header stripping**: If a reverse proxy strips custom `X-API-Key` headers, pass `"api_key": "<KEY>"` inside the JSON request body (`rustdoc_cli.py` supplies both automatically).
- **Non-empty invalid keys under public read**: Even when `allow_public_read` is enabled via `studioUpdateSecurity`, passing a non-empty invalid key still returns HTTP 401 by formal specification (`InvalidNonEmptyCredNeverDowngradesToPublicRead`). Omit the key entirely for anonymous public reads, or pass a valid `readonly_key`.
- **CGI workload envelope**: Each HTTP request spawns a short-lived static binary coordinated by kernel `flock`. Batch bulk inserts with `insertMany` (up to 1 MB JSON payload per request) instead of issuing thousands of sequential single-document `insertOne` HTTP requests.
