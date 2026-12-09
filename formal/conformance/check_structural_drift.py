#!/usr/bin/env python3
"""
Static Structural Drift Guard between Rust implementation and TLA+ formal models.

Verifies:
1. 1-to-1 bijection of all 21 ActionKind command names across all 7 ActionClass
   partitions (`PublicMeta`, `Bootstrap`, `StudioAuth`, `StudioAdmin`, `Read`,
   `Write`, `Ddl`) between `crates/rustdoc-core/src/auth.rs` and `formal/RustDocAuth.tla`.
2. Exact lock-mode discipline (`NONE`, `LOCK_SH`, `LOCK_EX`).
3. Causal ordering of atomic commit steps in `crates/rustdoc-core/src/storage.rs`.
4. Absence of any `.php` files inside `web/` (Pure-CGI zero-PHP invariant!).
"""

import pathlib
import re
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
AUTH_RS = REPO_ROOT / "crates/rustdoc-core/src/auth.rs"
STORAGE_RS = REPO_ROOT / "crates/rustdoc-core/src/storage.rs"
AUTH_TLA = REPO_ROOT / "formal/RustDocAuth.tla"
WEB_DIR = REPO_ROOT / "web"

CLASS_TO_TLA_SET = {
    "PublicMeta": "PublicMetaActions",
    "Bootstrap": "BootstrapActions",
    "StudioAuth": "StudioAuthActions",
    "StudioAdmin": "StudioAdminActions",
    "Read": "ReadActions",
    "Write": "WriteActions",
    "Ddl": "DdlActions",
}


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

    class_sets: dict[str, set[str]] = {k: set() for k in CLASS_TO_TLA_SET}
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


def check_zero_php_in_web() -> None:
    php_files = list(WEB_DIR.rglob("*.php"))
    if php_files:
        raise AssertionError(f"web/ must be 100% zero-PHP static assets, found: {php_files}")
    if not (WEB_DIR / "index.html").is_file():
        raise AssertionError("web/index.html is missing!")


def verify_bijection(rust_all, rust_classes, rust_locks, tla_sets: dict[str, set[str]]) -> None:
    tla_all = set().union(*tla_sets.values())
    if rust_all != tla_all:
        only_rust = sorted(rust_all - tla_all)
        only_tla = sorted(tla_all - rust_all)
        raise AssertionError(
            f"Action set drift! only_in_rust={only_rust}, only_in_tla={only_tla}"
        )

    for cls_key, tla_name in CLASS_TO_TLA_SET.items():
        if rust_classes[cls_key] != tla_sets[tla_name]:
            raise AssertionError(
                f"{tla_name} drift: rust={rust_classes[cls_key]} vs tla={tla_sets[tla_name]}"
            )

    sh_set = (tla_sets["PublicMetaActions"] | tla_sets["ReadActions"]) - {"ping"}
    for act in tla_all:
        expected_lock = "NONE" if act == "ping" else ("LOCK_SH" if act in sh_set else "LOCK_EX")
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
    tla_sets = {tla_name: parse_tla_string_set(auth_tla, tla_name) for tla_name in CLASS_TO_TLA_SET.values()}

    verify_bijection(rust_all, rust_classes, rust_locks, tla_sets)
    check_storage_atomic_commit_order(storage_rs)
    check_zero_php_in_web()

    # Self-test: ensure injected drift is caught immediately
    mutated_all = set(rust_all) | {"unmodeledBackdoorAction"}
    caught = False
    try:
        verify_bijection(mutated_all, rust_classes, rust_locks, tla_sets)
    except AssertionError:
        caught = True
    assert caught, "Drift detector self-test failed to catch injected action!"

    print(
        f"[OK] Structural bijection verified: {len(rust_all)} actions across 7 classes, "
        "lock requirements, atomic commit order, and zero-PHP web/ directory verified."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
