#!/bin/bash
# Shared helpers: overlay a variant's changed RTL files on top of src/rtl.
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)   # analysis/aes256_latency
REPO=$(cd "$HERE/../.." && pwd)

# overlay <variant> <dir>: baseline = unmodified src/rtl
overlay() {
  local v=$1 dir=$2
  mkdir -p "$dir"
  cp "$REPO"/src/rtl/*.v "$dir"/
  if [ "$v" != "baseline" ]; then
    [ -d "$HERE/variants/$v" ] || { echo "unknown variant: $v" >&2; exit 1; }
    cp "$HERE/variants/$v"/*.v "$dir"/
  fi
}
