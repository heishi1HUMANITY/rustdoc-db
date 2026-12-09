# RustDocDB

Zero-dependency, **100% PHP-free** statically linked **MongoDB-like Document NoSQL DBMS** in Rust designed to run natively as an **Apache CGI HTTP/JSON endpoint (`api/rustdb.cgi`)** paired with a static HTML/JS management console (**`index.html` — RustDoc Studio**) on constrained Linux shared hosting servers.

Every concurrency, crash-consistency, secondary-index equivalence, first-touch bootstrap, and RBAC authorization invariant is formally specified in **TLA+** (`formal/*.tla`), exhaustively model-checked with **TLC v1.7.4**, and continuously verified against the Rust implementation via **bidirectional conformance testing**.

## Architecture

```text
rustdoc-db/
├── crates/
│   ├── rustdoc-core/       # Pure zero-dependency DB engine (SHA-256/PBKDF2 Auth, JSON AST, MQL, Index, flock Storage)
│   └── rustdoc-cgi/        # Self-bootstrapping RFC 3875 HTTP CGI & CLI binary (`rustdb.cgi`)
├── web/
│   └── index.html          # Pure static HTML/CSS/JS RustDoc Studio console (zero PHP dependency!)
├── skills/
│   └── rustdoc-db-setup/   # Portable AI Agent Skill (SKILL.md + rustdoc_cli.py + MQL wire reference)
├── formal/                 # TLA+ formal specifications & bidirectional conformance harness
│   ├── RustDocStorage.tla          # Multi-process flock(SH/EX) + tmp + fsync + atomic rename + crash faults
│   ├── RustDocIndexEquivalence.tla # Secondary & multikey index IXSCAN == COLLSCAN observational equivalence
│   ├── RustDocAuth.tla             # 21-action Pure-CGI bootstrap, session, key rotation & lock discipline
│   └── conformance/                # Structural drift guard, TLC trace validator & TLA+ scenario bundles
├── clients/
│   └── php/RustDocClient.php       # Optional fluent PHP 8.x client SDK for external PHP consumers
└── scripts/
    ├── verify-all.sh       # Full 7-stage gate: rustfmt + clippy + tests + 3 TLA+ models + TLC traces + AI skill E2E
    └── build-cgi-bundle.sh # Packages zero-PHP deployment archive (`index.html` + `api/rustdb.cgi`)
```

## Pure-CGI Zero-PHP Deployment

Build the static `x86_64` Linux deployment bundle:

```bash
./scripts/build-cgi-bundle.sh
```

`dist/rustdoc-db-cgi-bundle.zip` contains **only** static `index.html` (`0644`) and `api/rustdb.cgi` (`0755`) — zero `.php` files. Extract into any Apache CGI directory on a Linux `x86_64` shared server and open `index.html` (or run `skills/rustdoc-db-setup/scripts/rustdoc_cli.py init`):

1. `api/rustdb.cgi` automatically creates `db_data/` (`0700`) and writes `db_data/.htaccess` (`Require all denied`) on first execution.
2. First-touch `studioSetup` hashes your admin password using **PBKDF2-HMAC-SHA256 (100,000 iterations + `/dev/urandom` salt)**, mints `rk_admin_...` and `rk_ro_...` API keys, and permanently locks `studioSetup` against re-initialization (`403 ALREADY_INITIALIZED`).

## AI Agent Skill (`skills/rustdoc-db-setup`)

An agent-ready skill (`SKILL.md`, `scripts/rustdoc_cli.py`, and `references/mql-protocol.md`) is bundled under `skills/rustdoc-db-setup/` so AI coding agents can autonomously deploy, bootstrap, index, secure, and query RustDocDB instances.

## Verification & Formal Methods

```bash
./scripts/verify-all.sh
```

See [`formal/README.md`](formal/README.md) for TLA+ state-space metrics and bidirectional conformance details.
