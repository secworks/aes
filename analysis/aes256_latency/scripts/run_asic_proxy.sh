#!/bin/bash
# Usage: scripts/run_asic_proxy.sh <variant>
# Technology-independent ASIC proxy for aes_core: Yosys generic synthesis,
# ABC mapping to 2-input gates + MUX, transistor count (stat -tech cmos,
# GE = transistors / 4) and longest combinational path in gates (ltp).
set -e
source "$(dirname "$0")/common.sh"
V=${1:?usage: run_asic_proxy.sh <variant>}
OUT=${OUT:-$HERE/build/$V}; mkdir -p "$OUT"
overlay "$V" "$OUT/rtl"
yosys -q -l "$OUT/asic.log" -p "read_verilog $(ls "$OUT"/rtl/*.v | grep -v '/aes\.v$' | tr '\n' ' '); synth -flatten -top aes_core; abc -g AND,NAND,OR,NOR,XOR,XNOR,ANDNOT,ORNOT,MUX; opt_clean; tee -o $OUT/asic_stat.txt stat -tech cmos; tee -o $OUT/asic_ltp.txt ltp -noff" >/dev/null
T=$(grep -i transistors "$OUT/asic_stat.txt" | tail -1 | grep -oE '[0-9]+' | tail -1)
FF=$(grep -E '\$_DFF' "$OUT/asic_stat.txt" | awk '{s+=$2} END {print s}')
D=$(grep -oE 'length=[0-9]+' "$OUT/asic_ltp.txt" | head -1 | cut -d= -f2)
echo "$V: FFs=$FF transistors=$T (~$((T / 4)) GE) longest_path=$D gates"
