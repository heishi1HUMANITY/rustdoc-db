# Formal Verification & Bidirectional Model-Implementation Conformance (TLA+)

RustDocDB verifies its multi-process CGI storage engine, secondary/multikey index planner, and Pure-CGI bootstrap/session/RBAC gate using **3 TLA+ specifications** checked exhaustively by **TLC v1.7.4**, paired with a **3-layer bidirectional conformance suite** ensuring zero divergence between the formal models and the Rust codebase.

## 1. TLA+ Specifications

- **`RustDocStorage.tla`**: Models concurrent CGI workers acquiring `flock(LOCK_SH / LOCK_EX)`, in-memory unique checks, staging `.tmp` writes, `fsync`, atomic POSIX `rename`, and arbitrary mid-write `WorkerCrash` faults. Verifies `LockMutualExclusion`, `NoTornReads`, `PrimaryIdUniqueInvariant`, `SecondaryUniqueIndexInvariant`, and `CommittedDurabilityInvariant`.
- **`RustDocIndexEquivalence.tla`**: Models missing fields, explicit `null`, scalars, and duplicate-element multikey arrays. Verifies `IxscanEqEqualsCollscan`, `IxscanInEqualsCollscan`, and `UniqueIndexSoundness`.
- **`RustDocAuth.tla`**: Models all **21 `ActionKind` commands** across 7 classes (`PublicMeta`, `Bootstrap`, `StudioAuth`, `StudioAdmin`, `Read`, `Write`, `Ddl`), covering uninitialized-to-initialized first-touch `studioSetup` (`SetupNeverAllowedOnceInitialized`), studio session login/logout revocation, API key rotation, `allow_public_read` isolation, and POSIX lock discipline.

## 2. Bidirectional Conformance & Drift Prevention

1. **Static Structural Bijection Guard (`formal/conformance/check_structural_drift.py`)**:
   - Enforces exact 1-to-1 bijection across all 21 actions, 7 `ActionClass` partitions, lock requirements, atomic commit causal ordering, and the **zero-PHP `web/` directory invariant** (`web/index.html` only).
2. **Direction 1 — Live Rust Execution Traces -> TLC v1.7.4 (`formal/conformance/verify_traces_with_tlc.py`)**:
   - Validates 3 live Rust traces against `tlc2.TLC` (`PASS`) and confirms 5 negative violation fixtures (including `neg_auth_reinitialize_takeover.json`) are rejected by TLC (`FAIL` as expected).
3. **Direction 2 — TLA+ Scenarios & 5,000-Transition State-Machine Refinement (`crates/rustdoc-core/tests/state_machine_conformance.rs`)**:
   - Executes declarative scenarios (`tla_derived_scenarios.json`) plus 5,000 randomized CRUD/DDL/crash-`.tmp`/reopen transitions (50,000 `IXSCAN == COLLSCAN` probes).
