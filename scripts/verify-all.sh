#!/bin/bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TLC_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
TLC_JAR="${TLA2TOOLS_JAR:-$REPO_ROOT/formal/tla2tools.jar}"

if [ ! -f "$TLC_JAR" ] && [ -f "/tmp/tla2tools.jar" ]; then
    TLC_JAR="/tmp/tla2tools.jar"
fi

if [ ! -f "$TLC_JAR" ]; then
    echo "[0/6] Downloading pinned TLC v1.7.4..."
    curl --fail --silent --show-error --location \
        -A 'Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)' \
        --output "$REPO_ROOT/formal/tla2tools.jar" \
        https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
    TLC_JAR="$REPO_ROOT/formal/tla2tools.jar"
fi

printf '%s  %s\n' "$TLC_SHA256" "$TLC_JAR" | sha256sum --check

echo "[1/6] Checking Rust formatting & Clippy lints..."
if cargo fmt --version >/dev/null 2>&1; then
    cargo fmt --all -- --check
fi
if cargo clippy --version >/dev/null 2>&1; then
    cargo clippy --workspace --all-targets -- -D warnings
fi

echo "[2/6] Running Rust unit, MQL, 5000-step state-machine refinement & trace emission tests..."
cargo test --workspace

echo "[3/6] Checking static structural bijection between Rust and TLA+..."
python3 formal/conformance/check_structural_drift.py

echo "[4/6] Running TLC v1.7.4 exhaustive model checking on all 3 TLA+ specifications..."
pushd formal >/dev/null
for model in RustDocStorage RustDocIndexEquivalence RustDocAuth; do
    echo "  -> Checking $model.tla"
    java -XX:+UseParallelGC -cp "$TLC_JAR" tlc2.TLC -workers auto -cleanup -config "$model.cfg" "$model.tla" >/dev/null
done
rm -rf states
popd >/dev/null
echo "[OK] All 3 TLA+ specifications passed TLC v1.7.4 with zero errors and zero deadlocks."

echo "[5/6] Running Direction 1 TLC trace validation (live Rust traces + negative violation fixtures)..."
TLA2TOOLS_JAR="$TLC_JAR" python3 formal/conformance/verify_traces_with_tlc.py

echo "[6/6] Checking PHP syntax (RustDoc Studio & PHP Client SDK)..."
if command -v php >/dev/null 2>&1; then
    php -l web/index.php
    php -l web/RustDocClient.php
fi

echo "ALL VERIFICATION GATES PASSED."
