#!/usr/bin/env bash
# Installs just at a pinned version, checked against a pinned sha256 (no third-party action, no curl | bash).
# Usage: install-just.sh <bin-dir>.
set -euo pipefail
VER=1.59.0
SHA=409044617b6f06517c1035e55ca38c8c856ff8b650e41bc2aa1ef82d5903a23e
dir=${1:-$HOME/.local/bin}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
f=just-${VER}-x86_64-unknown-linux-musl.tar.gz
curl -fsSL -o "$tmp/$f" "https://github.com/casey/just/releases/download/$VER/$f"
echo "$SHA  $tmp/$f" | sha256sum -c --quiet
tar -xzf "$tmp/$f" -C "$tmp" just
mkdir -p "$dir" && install -m 0755 "$tmp/just" "$dir/just"
