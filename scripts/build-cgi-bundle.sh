#!/bin/bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TARGET="${1:-x86_64-unknown-linux-gnu}"
DIST_DIR="$REPO_ROOT/dist"
STAGE_DIR="$DIST_DIR/stage"

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/api" "$DIST_DIR"

echo "[1/3] Building static Pure-CGI binary ($TARGET)..."
if [ "$TARGET" = "x86_64-unknown-linux-gnu" ]; then
    RUSTFLAGS="-C target-feature=+crt-static" cargo build --release -p rustdoc-cgi --target "$TARGET"
else
    cargo build --release -p rustdoc-cgi --target "$TARGET"
fi

cp "target/$TARGET/release/rustdb" "$STAGE_DIR/api/rustdb.cgi"
chmod 755 "$STAGE_DIR/api" "$STAGE_DIR/api/rustdb.cgi"
cp web/index.html "$STAGE_DIR/index.html"
cp README.md "$STAGE_DIR/README.md"

echo "[2/3] Verifying zero dynamic shared-library dependencies & zero PHP files..."
if command -v readelf >/dev/null 2>&1; then
    if readelf -d "$STAGE_DIR/api/rustdb.cgi" | grep -q NEEDED; then
        echo "ERROR: Binary still has dynamic library dependencies!" >&2
        exit 1
    fi
fi
if find "$STAGE_DIR" -name '*.php' | grep -q .; then
    echo "ERROR: Deployment bundle must contain zero PHP files!" >&2
    exit 1
fi

echo "[3/3] Packaging dist/rustdoc-db-cgi-bundle.zip..."
python3 - "$STAGE_DIR" "$DIST_DIR/rustdoc-db-cgi-bundle.zip" << 'EOF'
import os, stat, sys, zipfile

stage, out_zip = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    d_info = zipfile.ZipInfo("api/")
    d_info.external_attr = (stat.S_IFDIR | 0o755) << 16
    zf.writestr(d_info, b"")
    for root, dirs, files in os.walk(stage):
        dirs.sort(); files.sort()
        for fn in files:
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, stage).replace("\\", "/")
            zi = zipfile.ZipInfo(rel)
            zi.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if rel == "api/rustdb.cgi" else 0o644
            zi.external_attr = (stat.S_IFREG | mode) << 16
            with open(full, "rb") as f:
                zf.writestr(zi, f.read())
print("Created zero-PHP bundle:", out_zip, os.path.getsize(out_zip), "bytes")
EOF
rm -rf "$STAGE_DIR"
