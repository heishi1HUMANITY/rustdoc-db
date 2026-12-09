# Formal Verification & Bidirectional Model-Implementation Conformance (TLA+)

RustDocDB verifies its multi-process CGI storage engine, secondary/multikey index planner, and RBAC authentication gate using **3 TLA+ specifications** checked exhaustively by **TLC v1.7.4**, paired with a **3-layer bidirectional conformance suite** ensuring zero divergence between the formal models and the Rust codebase.

## 1. TLA+ Specifications & Verified State-Space Metrics

| Model | Distinct States | Generated Transitions | Search Depth | Key Verified Invariants |
| :--- | ---: | ---: | ---: | :--- |
| `RustDocStorage.tla` | 43,659 | 156,584 | 21 | `LockMutualExclusion`, `NoTornReads`, `PrimaryIdUniqueInvariant`, `SecondaryUniqueIndexInvariant`, `CommittedDurabilityInvariant` under arbitrary mid-write `WorkerCrash` faults |
| `RustDocIndexEquivalence.tla` | 878 | 47,749 | 5 | `IxscanEqEqualsCollscan`, `IxscanInEqualsCollscan`, `UniqueIndexSoundness` across missing fields, explicit `null`, scalars, and duplicate-element multikey arrays |
| `RustDocAuth.tla` | 1,728 | 171,073 | 8 | `NoWriteOrDdlWithoutActiveAdminKey`, `RotatedKeysImmediatelyRevoked`, `PrivateModeRejectsEmptyAndInvalidKeys`, `InvalidNonEmptyKeyNeverDowngradesToPublicRead`, `ReadOnlyKeyGets403OnMutation`, `LockDisciplineInvariant` |

### Running TLC v1.7.4 Locally

Download and verify pinned TLC v1.7.4 (`SHA-256: 936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`):

```bash
curl --fail --silent --show-error --location --output formal/tla2tools.jar \
  https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar && \
printf '%s  %s\n' '936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88' formal/tla2tools.jar | sha256sum --check
```

Check all 3 models (full deadlock checking enabled on every model):

```bash
cd formal
for model in RustDocStorage RustDocIndexEquivalence RustDocAuth; do
  java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -workers auto -cleanup -config "$model.cfg" "$model.tla"
done
```

## 2. Bidirectional Conformance & Drift Prevention

1. **Static Structural Bijection Guard (`formal/conformance/check_structural_drift.py`)**:
   - Parses `ActionKind`, `action_class()`, and `lock_requirement()` from `crates/rustdoc-core/src/auth.rs` and `save_collection_atomic()` from `crates/rustdoc-core/src/storage.rs`.
   - Enforces exact 1-to-1 bijection with `ReadActions`, `WriteActions`, `DdlActions`, `RequiredLock`, and the `validate_unique -> clean_tmp -> write_tmp -> fsync -> rename` commit order in TLA+.
2. **Direction 1 — Live Rust Execution Traces -> TLC v1.7.4 (`formal/conformance/verify_traces_with_tlc.py`)**:
   - `cargo test -p rustdoc-core --test trace_emission` executes the real `DbEngine` on disk and `authenticate_action`, emitting `live_storage_trace.json`, `live_index_trace.json`, and `live_auth_trace.json`.
   - `verify_traces_with_tlc.py` compiles TLA+ `INSTANCE` trace validators and runs `tlc2.TLC` to prove every live trace is a valid behavior of its TLA+ specification, while confirming 4 negative violation fixtures (`formal/conformance/fixtures/neg_*.json`) are rejected by TLC.
3. **Direction 2 — TLA+ Scenarios & 5,000-Transition State-Machine Refinement (`crates/rustdoc-core/tests/state_machine_conformance.rs`)**:
   - Executes declarative TLA+-derived scenarios (`formal/conformance/scenarios/tla_derived_scenarios.json`).
   - Runs 20 deterministic PRNG seeds × 250 randomized CRUD / index DDL / crash-orphan-`.tmp` / engine-reopen transitions (5,000 transitions, 50,000 query equivalence probes), checking `Abstraction(Disk) == ReferenceModel` and `IXSCAN == COLLSCAN` at every step.
