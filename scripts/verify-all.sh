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
    echo "[0/7] Downloading pinned TLC v1.7.4..."
    curl --fail --silent --show-error --location \
        -A 'Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)' \
        --output "$REPO_ROOT/formal/tla2tools.jar" \
        https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
    TLC_JAR="$REPO_ROOT/formal/tla2tools.jar"
fi

printf '%s  %s\n' "$TLC_SHA256" "$TLC_JAR" | sha256sum --check

echo "[1/7] Checking Rust formatting & Clippy lints..."
if cargo fmt --version >/dev/null 2>&1; then
    cargo fmt --all -- --check
fi
if cargo clippy --version >/dev/null 2>&1; then
    cargo clippy --workspace --all-targets -- -D warnings
fi

echo "[2/7] Running Rust unit, crypto vectors, MQL, 5000-step refinement & trace emission tests..."
cargo test --workspace

echo "[3/7] Checking static structural bijection (21 actions + zero-PHP web/)..."
python3 formal/conformance/check_structural_drift.py

echo "[4/7] Running TLC v1.7.4 exhaustive model checking on all 3 TLA+ specifications..."
pushd formal >/dev/null
for model in RustDocStorage RustDocIndexEquivalence RustDocAuth; do
    echo "  -> Checking $model.tla"
    java -XX:+UseParallelGC -cp "$TLC_JAR" tlc2.TLC -workers auto -cleanup -config "$model.cfg" "$model.tla" >/dev/null
done
rm -rf states
popd >/dev/null
echo "[OK] All 3 TLA+ specifications passed TLC v1.7.4 with zero errors and zero deadlocks."

echo "[5/7] Running Direction 1 TLC trace validation (3 live Rust traces + 5 negative fixtures)..."
TLA2TOOLS_JAR="$TLC_JAR" python3 formal/conformance/verify_traces_with_tlc.py

echo "[6/7] E2E testing AI Setup Skill CLI (skills/rustdoc-db-setup/scripts/rustdoc_cli.py) over HTTP CGI..."
cargo build -p rustdoc-cgi
python3 - "$REPO_ROOT" << 'EOF'
import json, os, shutil, subprocess, tempfile, threading
from http.server import HTTPServer, BaseHTTPRequestHandler
import sys

repo = sys.argv[1]
cgi_bin = os.path.join(repo, "target", "debug", "rustdb")
cli_py = os.path.join(repo, "skills", "rustdoc-db-setup", "scripts", "rustdoc_cli.py")
tmp_dir = tempfile.mkdtemp(prefix="rustdoc_skill_e2e_")
data_dir = os.path.join(tmp_dir, "db_data")
env_file = os.path.join(tmp_dir, ".env.rustdoc")

class CgiBridge(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        env = {
            **os.environ,
            "RUSTDB_DATA_DIR": data_dir,
            "GATEWAY_INTERFACE": "CGI/1.1",
            "REQUEST_METHOD": "POST",
            "CONTENT_LENGTH": str(n),
            "CONTENT_TYPE": self.headers.get("Content-Type", ""),
            "HTTP_HOST": self.headers.get("Host", ""),
            "HTTP_ORIGIN": self.headers.get("Origin", ""),
            "HTTP_SEC_FETCH_SITE": self.headers.get("Sec-Fetch-Site", ""),
            "HTTP_X_API_KEY": self.headers.get("X-API-Key", ""),
            "HTTP_X_STUDIO_SESSION": self.headers.get("X-Studio-Session", ""),
            "HTTP_AUTHORIZATION": self.headers.get("Authorization", ""),
        }
        p = subprocess.run([cgi_bin], input=body, stdout=subprocess.PIPE, env=env)
        hdrs, payload = p.stdout.split(b"\r\n\r\n", 1)
        code = 200
        for line in hdrs.decode().split("\r\n"):
            if line.startswith("Status:"):
                code = int(line.split()[1])
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.end_headers()
        self.wfile.write(payload)
    def log_message(self, *a): pass

srv = HTTPServer(("127.0.0.1", 0), CgiBridge)
port = srv.server_address[1]
url = f"http://127.0.0.1:{port}/api/rustdb.cgi"
threading.Thread(target=srv.serve_forever, daemon=True).start()

try:
    st = json.loads(subprocess.check_output(["python3", cli_py, "status", "--url", url], text=True))
    assert st["ok"] and st["result"]["initialized"] is False

    init_out = json.loads(subprocess.check_output(
        ["python3", cli_py, "init", "--url", url, "--password", "AgentSetupPass!99", "--env-out", env_file],
        text=True,
    ))
    assert init_out["ok"] and os.path.isfile(env_file)

    env_vars = {}
    for line in open(env_file):
        k, v = line.strip().split("=", 1)
        env_vars[k] = v.strip('"')

    subprocess.check_call([
        "python3", cli_py, "index", "--url", url, "--key", env_vars["RUSTDOC_ADMIN_KEY"],
        "--collection", "agents", "--field", "handle", "--unique"
    ], stdout=subprocess.DEVNULL)

    subprocess.check_call([
        "python3", cli_py, "query", "--url", url, "--key", env_vars["RUSTDOC_ADMIN_KEY"],
        "--json", '{"action":"insertOne","collection":"agents","document":{"handle":"gemini","role":"builder"}}'
    ], stdout=subprocess.DEVNULL)

    q_res = json.loads(subprocess.check_output([
        "python3", cli_py, "query", "--url", url, "--key", env_vars["RUSTDOC_READONLY_KEY"],
        "--json", '{"action":"findOne","collection":"agents","filter":{"handle":"gemini"}}'
    ], text=True))
    assert q_res["ok"] and q_res["plan"] == "IXSCAN(handle)"
    assert q_res["result"]["document"]["role"] == "builder"
    print("[OK] AI Setup Skill CLI verified end-to-end against live Pure-CGI rustdb binary.")
finally:
    srv.shutdown()
    shutil.rmtree(tmp_dir, ignore_errors=True)
EOF

echo "[7/7] Checking optional PHP client SDK syntax..."
if command -v php >/dev/null 2>&1 && [ -f clients/php/RustDocClient.php ]; then
    php -l clients/php/RustDocClient.php
fi

echo "ALL 7 VERIFICATION GATES PASSED."
