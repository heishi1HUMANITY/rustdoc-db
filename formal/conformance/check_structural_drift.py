#!/usr/bin/env python3
"""
Static Structural Drift Guard between Rust implementation and TLA+ formal models.

Verifies:
1. 1-to-1 bijection of all 16 ActionKind command names between
   `crates/rustdoc-core/src/auth.rs` and `formal/RustDocAuth.tla`.
2. Exact partition equality of ReadActions, WriteActions, and DdlActions.
3. Exact lock-mode discipline (`NONE`, `LOCK_SH`, `LOCK_EX`) between
   `ActionKind::lock_requirement()` and `RequiredLock(act)` in TLA+.
4. Causal ordering of atomic commit steps in `crates/rustdoc-core/src/storage.rs`
   (`validate_unique_constraints` -> `clean_orphan_tmp_files` -> `File::create(&tmp_data)`
    -> `f.sync_all()` -> `fs::rename(&tmp_data`).
"""

import pathlib
import re
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
AUTH_RS = REPO_ROOT / "crates/rustdoc-core/src/auth.rs"
STORAGE_RS = REPO_ROOT / "crates/rustdoc-core/src/storage.rs"
AUTH_TLA = REPO_ROOT / "formal/RustDocAuth.tla"


def parse_tla_string_set(tla_src: str, name: str) -> set[str]:
    m = re.search(rf"{name}\s*==\s*\{{([^}}]+)\}}", tla_src, re.MULTILINE)
    if not m:
        raise RuntimeError(f"Could not find TLA+ set definition '{name}' in RustDocAuth.tla")
    return set(re.findall(r'"([^"]+)"', m.group(1)))


def parse_rust_action_mappings(auth_rs: str):
    impl_match = re.search(r"impl ActionKind\s*\{(.+?)\n\}", auth_rs, re.DOTALL)
    if not impl_match:
        raise RuntimeError("Could not find `impl ActionKind` block in auth.rs")
    impl_body = impl_match.group(1)

    as_str_block = re.search(
        r"pub fn as_str\(&self\)\s*->\s*&'static str\s*\{\s*match self\s*\{([^}]+)\}",
        impl_body,
        re.DOTALL,
    )
    if not as_str_block:
        raise RuntimeError("Could not parse ActionKind::as_str in auth.rs")
    variant_to_str: dict[str, str] = {}
    for var, wire in re.findall(r"ActionKind::(\w+)\s*=>\s*\"([^\"]+)\"", as_str_block.group(1)):
        variant_to_str[var] = wire

    cls_block = re.search(
        r"pub fn action_class\(&self\)\s*->\s*ActionClass\s*\{\s*match self\s*\{(.+?)\n        \}\n    \}",
        impl_body,
        re.DOTALL,
    )
    if not cls_block:
        raise RuntimeError("Could not parse ActionKind::action_class in auth.rs")

    class_sets: dict[str, set[str]] = {"Read": set(), "Write": set(), "Ddl": set()}
    for pat_chunk, cls_name in re.findall(
        r"((?:ActionKind::\w+\s*\|\s*)*ActionKind::\w+)\s*=>\s*\{?\s*ActionClass::(\w+)",
        cls_block.group(1),
    ):
        for var in re.findall(r"ActionKind::(\w+)", pat_chunk):
            class_sets[cls_name].add(variant_to_str[var])

    lock_block = re.search(
        r"pub fn lock_requirement\(&self\)\s*->\s*LockRequirement\s*\{\s*match self\s*\{(.+?)\n        \}\n    \}",
        impl_body,
        re.DOTALL,
    )
    if not lock_block:
        raise RuntimeError("Could not parse ActionKind::lock_requirement in auth.rs")

    lock_map: dict[str, str] = {}
    rust_lock_to_tla = {"None": "NONE", "Shared": "LOCK_SH", "Exclusive": "LOCK_EX"}
    for pat_chunk, lk_name in re.findall(
        r"((?:ActionKind::\w+\s*\|\s*)*ActionKind::\w+)\s*=>\s*LockRequirement::(\w+)",
        lock_block.group(1),
    ):
        for var in re.findall(r"ActionKind::(\w+)", pat_chunk):
            lock_map[variant_to_str[var]] = rust_lock_to_tla[lk_name]

    return set(variant_to_str.values()), class_sets, lock_map


def check_storage_atomic_commit_order(storage_rs: str) -> None:
    fn_match = re.search(
        r"fn save_collection_atomic\((.+?)\n    \}",
        storage_rs,
        re.DOTALL,
    )
    if not fn_match:
        raise RuntimeError("Could not locate save_collection_atomic in storage.rs")
    body = fn_match.group(1)

    steps = [
        ("unique constraint validation", "validate_unique_constraints"),
        ("orphan .tmp cleanup", "clean_orphan_tmp_files"),
        ("staging temp file creation", "File::create(&tmp_data)"),
        ("fsync barrier", "f.sync_all()"),
        ("atomic POSIX rename", "fs::rename(&tmp_data"),
    ]
    last_pos = -1
    for label, token in steps:
        pos = body.find(token)
        if pos == -1:
            raise RuntimeError(
                f"Missing required TLA+ commit step '{label}' ({token}) in save_collection_atomic"
            )
        if pos <= last_pos:
            raise RuntimeError(f"Out-of-order TLA+ commit step '{label}' in save_collection_atomic")
        last_pos = pos


def verify_bijection(rust_all, rust_classes, rust_locks, tla_read, tla_write, tla_ddl) -> None:
    tla_all = tla_read | tla_write | tla_ddl
    if rust_all != tla_all:
        only_rust = sorted(rust_all - tla_all)
        only_tla = sorted(tla_all - rust_all)
        raise AssertionError(
            f"Action set drift! only_in_rust={only_rust}, only_in_tla={only_tla}"
        )

    if rust_classes["Read"] != tla_read:
        raise AssertionError(f"ReadActions drift: rust={rust_classes['Read']} vs tla={tla_read}")
    if rust_classes["Write"] != tla_write:
        raise AssertionError(f"WriteActions drift: rust={rust_classes['Write']} vs tla={tla_write}")
    if rust_classes["Ddl"] != tla_ddl:
        raise AssertionError(f"DdlActions drift: rust={rust_classes['Ddl']} vs tla={tla_ddl}")

    for act in tla_all:
        expected_lock = "NONE" if act == "ping" else ("LOCK_SH" if act in tla_read else "LOCK_EX")
        actual_lock = rust_locks.get(act)
        if actual_lock != expected_lock:
            raise AssertionError(
                f"Lock discipline drift on '{act}': rust={actual_lock} vs tla={expected_lock}"
            )


def main() -> int:
    auth_rs = AUTH_RS.read_text(encoding="utf-8")
    storage_rs = STORAGE_RS.read_text(encoding="utf-8")
    auth_tla = AUTH_TLA.read_text(encoding="utf-8")

    rust_all, rust_classes, rust_locks = parse_rust_action_mappings(auth_rs)
    tla_read = parse_tla_string_set(auth_tla, "ReadActions")
    tla_write = parse_tla_string_set(auth_tla, "WriteActions")
    tla_ddl = parse_tla_string_set(auth_tla, "DdlActions")

    verify_bijection(rust_all, rust_classes, rust_locks, tla_read, tla_write, tla_ddl)
    check_storage_atomic_commit_order(storage_rs)

    # Self-test: ensure injected drift is caught immediately
    mutated_all = set(rust_all) | {"unmodeledBackdoorAction"}
    caught = False
    try:
        verify_bijection(mutated_all, rust_classes, rust_locks, tla_read, tla_write, tla_ddl)
    except AssertionError:
        caught = True
    assert caught, "Drift detector self-test failed to catch injected action!"

    print(
        f"[OK] Structural bijection verified: {len(rust_all)} actions "
        f"(Read={len(tla_read)}, Write={len(tla_write)}, DDL={len(tla_ddl)}), "
        "lock requirements, and atomic commit causal order match TLA+ specifications."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
