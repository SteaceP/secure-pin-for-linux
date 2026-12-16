#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WIKI_SRC="$ROOT_DIR/docs/wiki"
WIKI_URL="${WIKI_URL:-https://github.com/SteaceP/secure-pin-for-linux.wiki.git}"

if [ ! -d "$WIKI_SRC" ]; then
    echo "Error: Wiki source directory not found at $WIKI_SRC" >&2
    exit 1
fi

TMP_WIKI="$(mktemp -d)"
cleanup() {
    rm -rf "$TMP_WIKI"
}
trap cleanup EXIT

if command -v gh >/dev/null 2>&1; then
    gh auth setup-git >/dev/null 2>&1 || true
fi

if ! git clone "$WIKI_URL" "$TMP_WIKI" 2>/dev/null; then
    cat >&2 <<'EOF'
Error: Could not clone https://github.com/SteaceP/secure-pin-for-linux.wiki.git

GitHub only creates the underlying *.wiki.git repository after the very first
page is saved manually in the web UI (once per repository).

To initialize it:
  1. Open https://github.com/SteaceP/secure-pin-for-linux/wiki/_new
  2. Click "Save Page" (the content does not matter; it will be replaced)
  3. Re-run: ./scripts/publish-wiki.sh
EOF
    exit 1
fi

find "$TMP_WIKI" -maxdepth 1 -name '*.md' -delete
cp "$WIKI_SRC"/*.md "$TMP_WIKI/"

cd "$TMP_WIKI"
git add -A
if git diff --cached --quiet; then
    echo "GitHub Wiki is already up to date."
    exit 0
fi

git commit -m "docs(wiki): publish documentation from docs/wiki"
git push origin HEAD
echo "GitHub Wiki published successfully!"
