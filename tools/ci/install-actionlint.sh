#!/usr/bin/env bash
# Installs actionlint at a pinned version, checked against a pinned sha256 (no curl | bash).
# Usage: install-actionlint.sh <bin-dir>. Skips the download when that version is already there.
set -euo pipefail
VER=1.7.12
SHA=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
dir=${1:-$HOME/.local/bin}
if command -v actionlint >/dev/null && actionlint --version | head -1 | grep -qx "$VER"; then exit 0; fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
f=actionlint_${VER}_linux_amd64.tar.gz
curl -fsSL -o "$tmp/$f" "https://github.com/rhysd/actionlint/releases/download/v$VER/$f"
echo "$SHA  $tmp/$f" | sha256sum -c --quiet
tar -xzf "$tmp/$f" -C "$tmp" actionlint
mkdir -p "$dir" && install -m 0755 "$tmp/actionlint" "$dir/actionlint"
