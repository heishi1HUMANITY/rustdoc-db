# RustDocDB

Zero-dependency, statically linked **MongoDB-like Document NoSQL DBMS** in Rust designed to run natively as an **Apache CGI HTTP/JSON endpoint (`rustdb.cgi`)** on constrained Linux shared hosting servers where background daemons and PHP `proc_open`/`exec` are prohibited.

Every concurrency, crash-consistency, secondary-index equivalence, and RBAC authorization invariant is formally specified in **TLA+** (`formal/*.tla`), exhaustively model-checked with **TLC v1.7.4**, and continuously verified against the Rust implementation via **bidirectional conformance testing**.

## Architecture

```text
rustdoc-db/
├── crates/
│   ├── rustdoc-core/       # Pure zero-dependency DB engine (JSON AST, MQL, Index Planner, flock Storage, RBAC)
│   └── rustdoc-cgi/        # RFC 3875 HTTP CGI & CLI binary adapter (`rustdb.cgi`)
├── formal/                 # TLA+ formal specifications & bidirectional conformance harness
│   ├── RustDocStorage.tla          # Multi-process flock(SH/EX) + tmp + fsync + atomic rename + crash faults
│   ├── RustDocIndexEquivalence.tla # Secondary & multikey index IXSCAN == COLLSCAN observational equivalence
│   ├── RustDocAuth.tla             # 16-action RBAC, key rotation revocation & lock-mode discipline
│   └── conformance/                # Structural drift guard, TLC trace validator & TLA+ scenario bundles
├── web/
│   ├── index.php           # RustDoc Studio (bcrypt + CSRF web console, MQL runner & API key manager)
│   └── RustDocClient.php   # Fluent MongoDB-style PHP 8.x client SDK
└── scripts/
    ├── verify-all.sh       # Full gate: rustfmt + clippy + cargo test + 3 TLA+ models + TLC trace check + PHP lint
    └── build-cgi-bundle.sh # Builds zero-dependency static x86_64 CGI deployment ZIP
```

## Key Features

- **Zero External Crate Dependencies**: Built purely on Rust `std` + POSIX `flock` for minimal attack surface, deterministic builds, and sub-millisecond CGI cold start.
- **MongoDB-Style Query Language (MQL)**:
  - Nested dot-notation paths (`"stats.level"`), implicit array-element matching, `$eq`, `$ne`, `$gt`, `$gte`, `$lt`, `$lte`, `$in`, `$nin`, `$exists`, `$type`, `$not`, `$and`, `$or`, `$nor`, `$regex` / `$contains`, `$all`, `$size`, `$elemMatch`.
  - Multi-key `sort`, inclusion/exclusion `projection`, `skip`, and `limit`.
- **Atomic Update Operators & Upserts**:
  - `$set`, `$unset`, `$inc`, `$mul`, `$min`, `$max`, `$push` (`$each`), `$addToSet`, `$pull`, `$pop`, `$rename`, `$currentDate`, plus `upsert: true`.
- **Secondary & Unique Multikey Indexes (`IXSCAN`)**:
  - Persistent index metadata (`createIndex` / `dropIndex`) with `E11000` unique constraint enforcement and formally proved `IXSCAN == COLLSCAN` equivalence across missing fields, `null`, scalars, and arrays.
- **Aggregation Pipeline**:
  - `$match` → `$unwind` → `$project` → `$group` (`$count`, `$sum`, `$avg`, `$min`, `$max`, `$push`, `$addToSet`, `$first`, `$last`) → `$sort` → `$skip` → `$limit` → `$count`.
- **Crash-Safe Multi-Process Storage**:
  - `flock(LOCK_SH)` for parallel reads and `flock(LOCK_EX)` + in-memory unique check + staging `.tmp` write + `fsync` + atomic POSIX `rename` for writes, with automatic orphan `.tmp` cleanup after crashes.
- **Built-In Constant-Time RBAC**:
  - Enforced inside the Rust CGI binary itself (`X-API-Key`, `Authorization: Bearer`, or JSON `api_key`), separating full **Admin** keys from **Read-Only** keys and optional public-read mode.

## Verification & Formal Methods

Run the entire verification gate locally (Rust tests, 5,000-transition state-machine refinement fuzzer, static structural drift check, all 3 TLC v1.7.4 formal models, and live trace validation):

```bash
./scripts/verify-all.sh
```

See [`formal/README.md`](formal/README.md) for TLA+ invariant details and bidirectional conformance design.

## Building & Deploying to Shared Hosting

```bash
./scripts/build-cgi-bundle.sh
```

Extract `dist/rustdoc-db-cgi-bundle.zip` into a public directory on any Linux `x86_64` Apache CGI shared server and open `index.php` (**RustDoc Studio**) in your browser to initialize your bcrypt studio password, lock down `db_data/`, and issue your Admin and Read-Only API keys.
