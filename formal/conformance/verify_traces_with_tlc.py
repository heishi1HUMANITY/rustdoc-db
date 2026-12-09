#!/usr/bin/env python3
"""
Direction 1 Conformance (`Rust Implementation Traces -> TLC v1.7.4 Checker`).

Validates:
1. All live execution traces emitted by `cargo test --test trace_emission`
   against the actual TLA+ models (`RustDocStorage`, `RustDocIndexEquivalence`,
   `RustDocAuth`) using TLC v1.7.4 (`tlc2.TLC`) -> MUST PASS.
2. All negative violation fixtures in `formal/conformance/fixtures/neg_*.json`
   against the same TLA+ models using TLC v1.7.4 -> MUST FAIL (catching the bug).
"""

import json
import os
import pathlib
import shutil
import subprocess
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
FORMAL_DIR = REPO_ROOT / "formal"
CONF_DIR = FORMAL_DIR / "conformance"
WORK_DIR = CONF_DIR / ".work"
LIVE_TRACE_DIR = WORK_DIR / "live_traces"
FIXTURES_DIR = CONF_DIR / "fixtures"


def locate_tlc_jar() -> pathlib.Path:
    candidates = [
        pathlib.Path(os.environ.get("TLA2TOOLS_JAR", "")) if os.environ.get("TLA2TOOLS_JAR") else None,
        FORMAL_DIR / "tla2tools.jar",
        REPO_ROOT / "tla2tools.jar",
        pathlib.Path("/tmp/tla2tools.jar"),
    ]
    for c in candidates:
        if c and c.is_file():
            return c
    raise FileNotFoundError(
        "tla2tools.jar not found. Set TLA2TOOLS_JAR or download TLC v1.7.4 to formal/tla2tools.jar."
    )


def tla_bool(b: bool) -> str:
    return "TRUE" if b else "FALSE"


def tla_str(s: str) -> str:
    escaped = s.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def tla_str_set(items: list[str]) -> str:
    if not items:
        return "{}"
    return "{" + ", ".join(tla_str(x) for x in items) + "}"


def tla_str_seq(items: list[str]) -> str:
    if not items:
        return "<< >>"
    return "<<" + ", ".join(tla_str(x) for x in items) + ">>"


def build_auth_trace_tla(mod_name: str, states: list[dict]) -> tuple[str, str]:
    trace_elems = []
    for st in states:
        elem = (
            "[\n"
            f"  initialized       |-> {tla_bool(st['initialized'])},\n"
            f"  active_admin_key  |-> {tla_str(st['active_admin_key'])},\n"
            f"  active_ro_key     |-> {tla_str(st['active_ro_key'])},\n"
            f"  active_session    |-> {tla_str(st['active_session'])},\n"
            f"  allow_public_read |-> {tla_bool(st['allow_public_read'])},\n"
            f"  revoked_creds     |-> {tla_str_set(st['revoked_creds'])},\n"
            f"  last_req          |-> [key |-> {tla_str(st['req_key'])}, action |-> {tla_str(st['req_action'])}],\n"
            f"  last_decision     |-> [allowed |-> {tla_bool(st['allowed'])}, status |-> {st['status']}, "
            f"role |-> {tla_str(st['role'])}, lock |-> {tla_str(st['lock'])}]\n"
            "]"
        )
        trace_elems.append(elem)

    trace_literal = "<<\n  " + ",\n  ".join(trace_elems) + "\n>>"
    tla = f"""--------------------------- MODULE {mod_name} ---------------------------
EXTENDS Naturals, Sequences, FiniteSets

Trace == {trace_literal}

VARIABLES
    idx,
    initialized,
    active_admin_key,
    active_ro_key,
    active_session,
    allow_public_read,
    revoked_creds,
    last_req,
    last_decision

Auth == INSTANCE RustDocAuth

vars == <<
    idx, initialized, active_admin_key, active_ro_key, active_session,
    allow_public_read, revoked_creds, last_req, last_decision
>>

BindState(s) ==
    /\\ initialized       = s.initialized
    /\\ active_admin_key  = s.active_admin_key
    /\\ active_ro_key     = s.active_ro_key
    /\\ active_session    = s.active_session
    /\\ allow_public_read = s.allow_public_read
    /\\ revoked_creds     = s.revoked_creds
    /\\ last_req          = s.last_req
    /\\ last_decision     = s.last_decision

BindNextState(s) ==
    /\\ initialized'       = s.initialized
    /\\ active_admin_key'  = s.active_admin_key
    /\\ active_ro_key'     = s.active_ro_key
    /\\ active_session'    = s.active_session
    /\\ allow_public_read' = s.allow_public_read
    /\\ revoked_creds'     = s.revoked_creds
    /\\ last_req'          = s.last_req
    /\\ last_decision'     = s.last_decision

TraceInit ==
    /\\ idx = 1
    /\\ BindState(Trace[1])
    /\\ Auth!Init

TraceStep ==
    /\\ idx < Len(Trace)
    /\\ idx' = idx + 1
    /\\ BindNextState(Trace[idx + 1])
    /\\ (Auth!Next \\/ UNCHANGED Auth!vars)

TraceDone ==
    /\\ idx = Len(Trace)
    /\\ UNCHANGED vars

TraceNext == TraceStep \\/ TraceDone
TraceSpec == TraceInit /\\ [][TraceNext]_vars

InvTypeOK == Auth!TypeOK
InvUninit == Auth!UninitializedBlocksAllExceptStatusAndSetup
InvNoReSetup == Auth!SetupNeverAllowedOnceInitialized
InvNoWrite == Auth!NoWriteDdlOrStudioAdminWithoutAdminCred
InvRevoked == Auth!RotatedOrLoggedOutCredsImmediatelyRevoked
InvPrivate == Auth!PrivateModeRejectsAnonymousReads
InvNoDowngrade == Auth!InvalidNonEmptyCredNeverDowngradesToPublicRead
InvRo403 == Auth!ReadOnlyKeyGets403OnMutationAndStudioAdmin
InvLock == Auth!LockDisciplineInvariant
=============================================================================
"""
    cfg = """SPECIFICATION TraceSpec
INVARIANTS
    InvTypeOK
    InvUninit
    InvNoReSetup
    InvNoWrite
    InvRevoked
    InvPrivate
    InvNoDowngrade
    InvRo403
    InvLock
"""
    return tla, cfg


def build_index_trace_tla(mod_name: str, states: list[dict]) -> tuple[str, str]:
    def fmt_fv(fv: dict) -> str:
        return (
            f"[kind |-> {tla_str(fv['kind'])}, "
            f"val |-> {tla_str(fv['val'])}, "
            f"arr |-> {tla_str_seq(fv['arr'])}]"
        )

    trace_elems = []
    for st in states:
        d1_str = fmt_fv(st["docs"]["d1"])
        d2_str = fmt_fv(st["docs"]["d2"])
        docs_fn = f'("d1" :> {d1_str} @@ "d2" :> {d2_str})'
        elem = (
            "[\n"
            f"  active_ids    |-> {tla_str_set(st['active_ids'])},\n"
            f"  docs          |-> {docs_fn},\n"
            f"  index_enabled |-> {tla_bool(st['index_enabled'])},\n"
            f"  index_unique  |-> {tla_bool(st['index_unique'])}\n"
            "]"
        )
        trace_elems.append(elem)

    trace_literal = "<<\n  " + ",\n  ".join(trace_elems) + "\n>>"
    tla = f"""--------------------------- MODULE {mod_name} ---------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC

DocIds  == {{"d1", "d2"}}
Scalars == {{"a", "b"}}

Trace == {trace_literal}

VARIABLES
    idx,
    docs,
    active_ids,
    index_enabled,
    index_unique

Idx == INSTANCE RustDocIndexEquivalence

vars == <<idx, docs, active_ids, index_enabled, index_unique>>

TraceInit ==
    /\\ idx = 1
    /\\ active_ids    = Trace[1].active_ids
    /\\ docs          = Trace[1].docs
    /\\ index_enabled = Trace[1].index_enabled
    /\\ index_unique  = Trace[1].index_unique
    /\\ Idx!Init

TraceStep ==
    /\\ idx < Len(Trace)
    /\\ idx' = idx + 1
    /\\ active_ids'    = Trace[idx + 1].active_ids
    /\\ docs'          = Trace[idx + 1].docs
    /\\ index_enabled' = Trace[idx + 1].index_enabled
    /\\ index_unique'  = Trace[idx + 1].index_unique
    /\\ (Idx!Next \\/ UNCHANGED Idx!vars)

TraceDone ==
    /\\ idx = Len(Trace)
    /\\ UNCHANGED vars

TraceNext == TraceStep \\/ TraceDone
TraceSpec == TraceInit /\\ [][TraceNext]_vars

InvTypeOK == Idx!TypeOK
InvEq == Idx!IxscanEqEqualsCollscan
InvIn == Idx!IxscanInEqualsCollscan
InvUnique == Idx!UniqueIndexSoundness
=============================================================================
"""
    cfg = """SPECIFICATION TraceSpec
INVARIANTS
    InvTypeOK
    InvEq
    InvIn
    InvUnique
"""
    return tla, cfg


def build_storage_trace_tla(mod_name: str, states: list[dict]) -> tuple[str, str]:
    def fmt_doc_set(docs: list[dict]) -> str:
        if not docs:
            return "{}"
        items = [f"[id |-> {tla_str(d['id'])}, ukey |-> {tla_str(d['ukey'])}]" for d in docs]
        return "{" + ", ".join(items) + "}"

    trace_elems = []
    for st in states:
        elem = (
            "[\n"
            f"  disk_committed     |-> {fmt_doc_set(st['disk_committed'])},\n"
            f"  disk_tmp           |-> {tla_str(st['disk_tmp'])},\n"
            f"  unique_idx_enabled |-> {tla_bool(st['unique_idx_enabled'])},\n"
            f"  disk_seq           |-> {st['disk_seq']},\n"
            f"  acked_ver          |-> {st['acked_ver']}\n"
            "]"
        )
        trace_elems.append(elem)

    max_tx = max([st["disk_seq"] for st in states] + [2])
    trace_literal = "<<\n  " + ",\n  ".join(trace_elems) + "\n>>"
    tla = f"""--------------------------- MODULE {mod_name} ---------------------------
EXTENDS Naturals, Sequences, FiniteSets

Workers    == {{"w1", "w2"}}
DocIds     == {{"id1", "id2"}}
UniqueVals == {{"u1", "null"}}
MaxTx      == {max_tx}

Trace == {trace_literal}

VARIABLES
    idx,
    lock_sh,
    lock_ex,
    disk_committed,
    disk_tmp,
    unique_idx_enabled,
    pc,
    worker_staged,
    reader_obs,
    committed_history,
    disk_seq,
    acked_ver

Store == INSTANCE RustDocStorage

vars == <<
    idx, lock_sh, lock_ex, disk_committed, disk_tmp, unique_idx_enabled,
    pc, worker_staged, reader_obs, committed_history, disk_seq, acked_ver
>>

QuiescentLocks ==
    /\\ lock_sh = {{}}
    /\\ lock_ex = "none"
    /\\ pc = [w \\in Workers |-> "idle"]
    /\\ worker_staged = [w \\in Workers |-> {{}}]
    /\\ reader_obs = [w \\in Workers |-> {{}}]

TraceInit ==
    /\\ idx = 1
    /\\ QuiescentLocks
    /\\ disk_committed     = Trace[1].disk_committed
    /\\ disk_tmp           = Trace[1].disk_tmp
    /\\ unique_idx_enabled = Trace[1].unique_idx_enabled
    /\\ disk_seq           = Trace[1].disk_seq
    /\\ acked_ver          = Trace[1].acked_ver
    /\\ committed_history  = {{Trace[1].disk_committed}}
    /\\ Store!Init

ValidMacroTransition ==
    \\/ \\/ /\\ disk_committed' = disk_committed
          /\\ unique_idx_enabled' = unique_idx_enabled
          /\\ disk_seq' = disk_seq
          /\\ acked_ver' = acked_ver
       \\/ /\\ ~unique_idx_enabled
          /\\ unique_idx_enabled' = TRUE
          /\\ disk_committed' = disk_committed
          /\\ Store!SatisfiesUniqueIndex(disk_committed, TRUE)
          /\\ disk_seq' = disk_seq + 1
          /\\ acked_ver' = disk_seq + 1
       \\/ /\\ unique_idx_enabled' = unique_idx_enabled
          /\\ disk_committed' \\in Store!ValidPrimaryDocSets
          /\\ Store!SatisfiesUniqueIndex(disk_committed', unique_idx_enabled')
          /\\ disk_tmp' = "absent"
          /\\ disk_seq' = disk_seq + 1
          /\\ acked_ver' = disk_seq + 1

TraceStep ==
    /\\ idx < Len(Trace)
    /\\ idx' = idx + 1
    /\\ disk_committed'     = Trace[idx + 1].disk_committed
    /\\ disk_tmp'           = Trace[idx + 1].disk_tmp
    /\\ unique_idx_enabled' = Trace[idx + 1].unique_idx_enabled
    /\\ disk_seq'           = Trace[idx + 1].disk_seq
    /\\ acked_ver'          = Trace[idx + 1].acked_ver
    /\\ committed_history'  = committed_history \\cup {{Trace[idx + 1].disk_committed}}
    /\\ UNCHANGED <<lock_sh, lock_ex, pc, worker_staged, reader_obs>>
    /\\ ValidMacroTransition

TraceDone ==
    /\\ idx = Len(Trace)
    /\\ UNCHANGED vars

TraceNext == TraceStep \\/ TraceDone
TraceSpec == TraceInit /\\ [][TraceNext]_vars

InvTypeOK == Store!TypeOK
InvLock == Store!LockMutualExclusion
InvPrimary == Store!PrimaryIdUniqueInvariant
InvUnique == Store!SecondaryUniqueIndexInvariant
InvDurable == Store!CommittedDurabilityInvariant
=============================================================================
"""
    cfg = """SPECIFICATION TraceSpec
INVARIANTS
    InvTypeOK
    InvLock
    InvPrimary
    InvUnique
    InvDurable
"""
    return tla, cfg


def run_tlc_on_trace(jar: pathlib.Path, trace_file: pathlib.Path, idx_num: int) -> None:
    bundle = json.loads(trace_file.read_text(encoding="utf-8"))
    model = bundle["model"]
    expect_valid = bool(bundle["expect_valid"])
    states = bundle["states"]

    mod_name = f"TraceValidate_{idx_num}"
    run_dir = WORK_DIR / f"tlc_run_{idx_num}"
    shutil.rmtree(run_dir, ignore_errors=True)
    run_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(FORMAL_DIR / f"{model}.tla", run_dir / f"{model}.tla")

    if model == "RustDocAuth":
        tla_src, cfg_src = build_auth_trace_tla(mod_name, states)
    elif model == "RustDocIndexEquivalence":
        tla_src, cfg_src = build_index_trace_tla(mod_name, states)
    elif model == "RustDocStorage":
        tla_src, cfg_src = build_storage_trace_tla(mod_name, states)
    else:
        raise ValueError(f"Unknown TLA+ model '{model}' in {trace_file}")

    (run_dir / f"{mod_name}.tla").write_text(tla_src, encoding="utf-8")
    (run_dir / f"{mod_name}.cfg").write_text(cfg_src, encoding="utf-8")

    proc = subprocess.run(
        [
            "java",
            "-XX:+UseParallelGC",
            "-cp",
            str(jar),
            "tlc2.TLC",
            "-workers",
            "1",
            "-cleanup",
            "-config",
            f"{mod_name}.cfg",
            f"{mod_name}.tla",
        ],
        cwd=run_dir,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    tlc_passed = (proc.returncode == 0) and ("No error has been found." in proc.stdout)
    shutil.rmtree(run_dir, ignore_errors=True)

    if expect_valid and not tlc_passed:
        print(proc.stdout)
        raise AssertionError(f"[FAIL] Live trace '{trace_file.name}' rejected by TLC!")
    if (not expect_valid) and tlc_passed:
        raise AssertionError(
            f"[FAIL] Negative violation fixture '{trace_file.name}' was erroneously ACCEPTED by TLC!"
        )

    tag = "VALID-PASS" if expect_valid else "NEG-REJECTED-OK"
    print(f"  [{tag}] {trace_file.name} -> checked against {model}.tla ({len(states)} states)")


def main() -> int:
    jar = locate_tlc_jar()
    live_files = sorted(LIVE_TRACE_DIR.glob("*.json"))
    if len(live_files) < 3:
        raise RuntimeError(
            "Live traces missing. Run `cargo test -p rustdoc-core --test trace_emission` first."
        )
    neg_files = sorted(FIXTURES_DIR.glob("neg_*.json"))
    if len(neg_files) < 5:
        raise RuntimeError("Expected at least 5 negative trace fixtures in formal/conformance/fixtures/")

    print(f"Running TLC v1.7.4 Direction 1 Trace Conformance ({len(live_files)} live + {len(neg_files)} negative)...")
    all_files = live_files + neg_files
    for i, tf in enumerate(all_files, start=1):
        run_tlc_on_trace(jar, tf, i)

    print(f"[OK] All {len(live_files)} live Rust traces accepted and all {len(neg_files)} negative fixtures rejected by TLC.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
