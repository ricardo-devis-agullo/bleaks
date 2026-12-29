#!/bin/sh
# Run bleaks' guard generator inside an unmodified betterleaks v2.0.3 tree: overlay/export.go is
# added to its scan package and overlay/main.go as cmd/bleaksguards (go -overlay), so the analysis
# is betterleaks' own code. Needs Go 1.26. From the repository root:
#   tools/guards/gen.sh table > guards/table.blood
#   tools/guards/gen.sh fixture 100 /tmp/bleak-benchmark-corpora.noindex ../betterleaks/testdata > guards/testdata/equivalence.txt
#   tools/guards/gen.sh stats /tmp/bleak-benchmark-corpora.noindex/kubernetes
# BETTERLEAKS_SRC overrides the betterleaks v2.0.3 tree (default ../betterleaks).
set -e
here=$(cd "$(dirname "$0")" && pwd)
bleaks=$(cd "$here/../.." && pwd)
ref=$(cd "${BETTERLEAKS_SRC:-$bleaks/../betterleaks}" && pwd)
# Relative paths in the arguments refer to the caller's directory.
caller=$(pwd)
args=""
for a in "$@"; do
  case "$a" in
    /*|table|fixture|stats|ruletests|[0-9]*) args="$args $a" ;;
    *) args="$args $(cd "$caller" && cd "$a" && pwd)" ;;
  esac
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/overlay.json" <<EOF
{"Replace": {
  "$ref/scan/zz_bleaks_export.go": "$here/overlay/export.go",
  "$ref/cmd/bleaksguards/main.go": "$here/overlay/main.go"
}}
EOF
cd "$ref"
go build -overlay "$tmp/overlay.json" -o "$tmp/bleaksguards" ./cmd/bleaksguards
# shellcheck disable=SC2086
"$tmp/bleaksguards" $args
