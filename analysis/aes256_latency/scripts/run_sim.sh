#!/bin/bash
# Usage: scripts/run_sim.sh <baseline | directory name under variants/>
# Cycle-accurate latency + correctness (NIST + 300 random vectors) at the
# aes_core boundary, bus-level latency at the aes.v boundary, and for v6*
# the init->encrypt overlap test. Needs iverilog.
set -e
source "$(dirname "$0")/common.sh"
V=${1:?usage: run_sim.sh <variant>}
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
overlay "$V" "$W/rtl"
cp "$HERE/tb/vectors.hex" "$W/"
cd "$W"
CORE=$(ls rtl/*.v | grep -v '/aes\.v$')
iverilog -g2012 -o core.vvp "$HERE/tb/tb_cycles.v" $CORE
vvp -n core.vvp | grep -E "^(PHASE|LAT|RESULT)|ERROR"
iverilog -g2012 -o top.vvp "$HERE/tb/tb_top_cycles.v" rtl/*.v
vvp -n top.vvp | grep -E "^TOP|ERROR"
case "$V" in v6*)
  iverilog -g2012 -o ovl.vvp "$HERE/tb/tb_overlap.v" $CORE
  vvp -n ovl.vvp | grep -E "^OVERLAP|ERROR"
;; esac
