#!/usr/bin/env bash
# Install the Blood toolchain pinned in workspace.blood, verified against the release's SHA256SUMS.
set -euo pipefail
ver=$(sed -n 's/.*toolchain: "\(.*\)".*/\1/p' workspace.blood)
case "$(uname -sm)" in
  "Darwin arm64") asset="blood-$ver-macos-arm64.tar.gz" ;;
  "Linux x86_64") asset="blood-$ver-linux-x86_64.tar.gz" ;;
  "Linux aarch64") asset="blood-$ver-linux-arm64.tar.gz" ;;
  MINGW*|MSYS*|CYGWIN*) asset="blood-$ver-windows-x86_64.zip" ;;
  *) echo "no Blood $ver toolchain for $(uname -sm)" >&2; exit 1 ;;
esac
dir="${RUNNER_TOOL_CACHE:-$HOME/.cache}/blood/$ver"
tmp=$(mktemp -d)
base="https://github.com/anomalyco/blood/releases/download/v$ver"
curl -fsSL "$base/$asset" -o "$tmp/$asset"
curl -fsSL "$base/SHA256SUMS.txt" -o "$tmp/SHA256SUMS.txt"
(cd "$tmp" && grep "  $asset\$" SHA256SUMS.txt > sum.txt && { sha256sum -c sum.txt 2>/dev/null || shasum -a 256 -c sum.txt; })
mkdir -p "$dir"
case "$asset" in
  *.zip) if command -v unzip > /dev/null; then unzip -q -o "$tmp/$asset" -d "$dir"; else 7z x -y -o"$dir" "$tmp/$asset" > /dev/null; fi; bin="$dir/bin" ;;
  *) tar -xzf "$tmp/$asset" -C "$dir"; bin="$dir" ;;
esac
if command -v cygpath > /dev/null; then bin=$(cygpath -w "$bin"); fi
echo "$bin" >> "$GITHUB_PATH"
if [ -d "/c/Program Files/LLVM/bin" ]; then echo "C:\\Program Files\\LLVM\\bin" >> "$GITHUB_PATH"; fi
