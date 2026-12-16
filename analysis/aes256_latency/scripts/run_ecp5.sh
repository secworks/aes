#!/bin/bash
# Usage: scripts/run_ecp5.sh <variant> [seed]
# Yosys synth_ecp5 + nextpnr-ecp5 on the same part as the repo CI
# (LFE5U-85F, CABGA381, speed 6), top = aes. Prints Fmax and resources.
# Note: the 16-S-box variants need ~7.5 GB RAM in synth_ecp5; run one at a time.
set -e
source "$(dirname "$0")/common.sh"
V=${1:?usage: run_ecp5.sh <variant> [seed]}; SEED=${2:-1}
OUT=${OUT:-$HERE/build/$V}; mkdir -p "$OUT"
overlay "$V" "$OUT/rtl"
yosys -q -l "$OUT/synth.log" -p "read_verilog $(ls "$OUT"/rtl/*.v | tr '\n' ' '); synth_ecp5 -top aes -json $OUT/aes.json; tee -o $OUT/stat.txt stat" >/dev/null
nextpnr-ecp5 --85k --package CABGA381 --speed 6 --json "$OUT/aes.json" --freq 200 --seed "$SEED" \
  --lpf-allow-unconstrained --timing-allow-fail > "$OUT/pnr_s$SEED.log" 2>&1
echo "$V seed $SEED: $(grep 'Max frequency for clock' "$OUT/pnr_s$SEED.log" | tail -1 | grep -oE '[0-9.]+ MHz' | head -1)"
grep -E "^ +(LUT4|TRELLIS_FF|PFUMX|L6MUX21) " "$OUT/stat.txt" | awk '{printf "  %s=%s", $1, $2} END {print ""}'
