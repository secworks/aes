# AES-256 single-block latency: analysis and verified prototypes

Scope: the AES core in this repository at `953247a` (`src/rtl`). Goal: reduce
the number of clock cycles needed to process one 128-bit block with a 256-bit
key, and quantify the Fmax and area cost of each change.

Every number below was **measured**, not estimated, unless it is marked
*(estimate)*:

* cycle counts: cycle-accurate simulation (Icarus Verilog) of every variant,
  checked against the 20 NIST vectors from `tb_aes_core.v` and 300 random
  AES-128/256 vectors from an independent reference (pyca/cryptography). Both
  directions are tested, back-to-back and with 2-cycle `init`/`next` pulses.
  The overlap variants also start an encryption 1 to 16 cycles after `init`;
* FPGA: Yosys `synth_ecp5` + nextpnr-ecp5 on the same part as the repo CI
  (LFE5U-85F, CABGA381, speed 6), top = `aes`. Fmax is the mean of three
  placement seeds. Seed-to-seed spread is up to ±5 %, so differences smaller
  than that are noise;
* ASIC proxy: Yosys + ABC mapped to generic 2-input gates (+MUX); area in gate
  equivalents (GE = transistors / 4), depth = longest combinational path in
  gates. It is technology-independent and shows relative trends only.

Nothing in `src/rtl` is modified. Each directory in `variants/` holds only the
files that differ from `src/rtl`; the scripts overlay them.

## TL;DR

* Today an AES-256 block takes **72 cycles** at the `aes_core` boundary (74 at
  the `aes.v` register interface), plus **18 cycles** of key expansion per key.
  56 of the 72 cycles are SubBytes: the four shared S-boxes process 32 bits per
  cycle.
* The baseline critical path is **not** the S-box. It is
  `round_ctr_reg -> 15:1 x 128-bit key_mem read mux -> AddRoundKey ->
  InvMixColumns -> state register`, and 84 % of its delay is routing.
* 16 S-boxes per direction, a one-cycle round, and a registered (prefetched)
  round key give **14 cycles per block** (-81 %). The clock also gets
  *faster*: **76.9 MHz vs 57.5 MHz**. That is **182 ns vs 1,252 ns per block
  (6.9x)** for **+16 % LUT4** and about the same FF count on ECP5.
* Starting the first encryption while the key schedule is still running cuts
  "new key + one block" from **90 to 15 cycles** (1,565 ns -> 194 ns). It costs
  one flip-flop and no Fmax (v6b).

## 1. Current cycle breakdown (measured)

Latency is the number of rising edges from the edge that samples `next` (or
`init`) to the edge that registers `ready` (and `result_valid`). It does not
depend on the data: minimum equals maximum in every run.

### AES-256 block, encrypt or decrypt: 72 cycles

| Phase | Module / FSM state | Cycles | Share | Work |
|---|---|---:|---:|---|
| SubBytes | `aes_{en,de}cipher_block` `CTRL_SBOX`, 4 words x 14 rounds | 56 | 78 % | `sword_ctr_reg` picks one of `block_w0..3_reg`; 4 shared S-boxes substitute 32 bits per cycle |
| Round function | `CTRL_MAIN` x 14 | 14 | 19 % | ShiftRows + MixColumns + AddRoundKey (13 rounds), ShiftRows + AddRoundKey (final round); decrypt: AddRoundKey + InvMixColumns + InvShiftRows |
| Start | `CTRL_INIT` | 1 | 1.4 % | initial AddRoundKey (decrypt also InvShiftRows). The edge that samples `next` only moves IDLE to INIT and does no datapath work |
| Handshake | `aes_core` `CTRL_NEXT -> CTRL_IDLE` | 1 | 1.4 % | the core's `ready_reg`/`result_valid_reg` follow `enc_ready`/`dec_ready` one cycle late |
| **Total** | | **72** | | 14 rounds x (4 + 1) + 2 |

How busy each resource is over those 72 cycles: the S-boxes 56/72, the
(already 128-bit wide) MixColumns logic 13/72 = 18 %, and the key-memory read
port 15/72. The design is limited by S-box bandwidth: with 4 S-box lanes no
schedule can go below 16 bytes x 14 rounds / 4 = 56 cycles.

### Other contributors

| Item | Cycles | Breakdown |
|---|---:|---|
| Key expansion (`aes_key_mem`), per `init`, AES-256 | 18 | 1 `CTRL_INIT` (only resets `round_ctr_reg`) + 15 `CTRL_GENERATE` (one round key per cycle; K0 and K1 are plain copies of the key but still cost 2 cycles) + 1 `CTRL_DONE` + 1 `aes_core` `CTRL_INIT -> IDLE` handshake |
| Register interface (`aes.v`) | +2 | `next_reg` pulse register on the way in; `ready_reg`/`valid_reg`/`result_reg` copies on the way out. CTRL write to STATUS.ready = **74** (block), **20** (key init). STATUS also shows a stale ready=1/valid=1 for 2 cycles after the CTRL write |
| New key + one block | 90 | 18 + 72 at `aes_core` (94 at `aes.v`) |
| AES-128 for reference | 52 / 14 | block / key init. The top-level README lists "46 cycles/block"; the current RTL measures 52 |

## 2. Results for all variants

Cycle counts are AES-256 at the `aes_core` boundary unless the column says
otherwise. "New key + block" runs from the `init` edge to the encrypted
result.

| Variant | Change (cumulative where noted) | Block | Key init | New key + block | Bus (`aes.v`) block | ECP5 Fmax (MHz), 3 seeds | ns per block | ECP5 LUT4 | ECP5 FF | ASIC-proxy GE | Depth (gates) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline | - | 72 | 18 | 90 | 74 | 57.5 (56.8-58.0) | 1,252 | 13,122 | 2,994 | 26.4k | 27 |
| `v1_fsm` | FSM/handshake trims | 70 | 13 | 83 | 72 | 55.4 (53.5-57.8) | 1,263 | 14,065 | 2,986 | 26.2k | 26 |
| `v2_fused4` | v1 + 4 S-boxes, last SubWord fused into the round | 56 | 13 | 69 | 58 | 54.4 (53.6-55.3) | 1,030 | 11,816 | 2,984 | 26.2k | 31 |
| `v3_round2` | v1 + 16 S-boxes, 2-cycle round | 28 | 13 | 41 | 30 | 59.8 (58.3-60.9) | 468 | 16,614 | 2,982 | 52.6k | 23 |
| `v4_round1` | v1 + 16 S-boxes, 1-cycle round | 14 | 13 | 27 | 16 | 59.1 (56.0-61.7) | 237 | 16,255 | 2,978 | 51.5k | 22 |
| `v5_round1_rk` | v4 + registered round-key prefetch | 14 | 13 | 27 | 16 | 76.9 (75.8-78.4) | 182 | 15,358 | 3,106 | 52.2k | 20 |
| `v5w_wrapper` | v5 + `aes.v` interface trims | 14 | 13 | 27 | **14** | 76.9 (73.0-80.4) | 182 | 15,233 | 2,976 | 52.2k | 20 |
| `v6b_overlap_gated` | v5w + encrypt may start during key expansion (gated start) | 14 | 13 | **15** | 14 | **77.2** (75.0-78.4) | **181** | 15,237 | 2,977 | 52.1k | 20 |
| `v6_overlap` | v5w + overlap via first derived key on the `init` edge | 14 | **12** | **15** | 14 | 69.7 (67.2-71.2) | 201 | 15,806 | 2,976 | 53.1k | 21 |
| `baseline_cf` | baseline with composite-field S-boxes | 72 | 18 | 90 | 74 | - | - | - | - | 21.9k | 41 |
| `v5w_cf` | v5w with composite-field S-boxes | 14 | 13 | 27 | 14 | - | - | - | - | **30.9k** | 35 |

AES-128 for the same variants: block 52 / 50 / 40 / 20 / 10 / 10 / 10 / 10 /
10 cycles, key init 14 / 10 / 10 / 10 / 10 / 10 / 10 / 10 / 9, new key +
block 66 (baseline), 20 (v5w), 12 (v6b), 11 (v6).

The ASIC proxy covers `aes_core` only, so `aes.v` is excluded and V5 and V5w
give identical numbers. The ECP5 numbers cover the whole `aes` top. The
"ns per block" column is AES-256 block cycles divided by the mean Fmax.

## 3. Prioritized optimizations (ranked by cycles saved, AES-256)

| Rank | Change | Cycles saved | Fmax (ECP5, 3-seed mean) | Area (ECP5 LUT4 / FF; ASIC proxy) | Prototype |
|---:|---|---|---|---|---|
| 1 | Full-width datapath: 16 S-boxes, one round per cycle | **-56** per block (70 -> 14) | 57.5 -> 59.1 MHz; **76.9 MHz with 1a** | +17 % to +24 % / ~0; ASIC ~2x with table S-boxes, **+17 % with composite-field S-boxes** | v4, v5 |
| 1a | Registered round-key prefetch (do it together with 1) | 0 | **+30 %** (59.1 -> 76.9 MHz) | +128 FF, -900 LUT4 vs v4 | v5 |
| 1b | *Alternative to 1:* 16 S-boxes, 2-cycle round | -42 (70 -> 28) | 59.8 MHz (would also gain from 1a) | +27 % / ~0 | v3 |
| 1c | *Alternative to 1:* 4 S-boxes, fuse the last SubWord into MixColumns | -14 (70 -> 56) | 54.4 MHz (false path through the shared S-box) | **-10 %** / ~0 | v2 |
| 1d | *Alternative to 1 (estimate):* 8 S-boxes per direction + 4 for the key schedule, 2 cycles per round (substitute 2 words, then 2 words fused with ShiftRows/MixColumns/AddRoundKey) | -42 (70 -> 28) | about v4 plus a 2:1 word mux in front of the S-boxes | 20 S-box lanes vs 36 (v5) and 8 (baseline) | - |
| 2 | Start the first encryption during key expansion | **-12** on new key + block (27 -> 15); AES-128 20 -> 12 | 77.2 MHz: no change | +1 FF, +4 LUT4; ASIC no change | v6b (v6) |
| 3 | 2-round unrolling *(estimate)* | -7 (14 -> 7) | roughly halves; wall-clock break-even on FPGA | +16 S-box bytes per direction, second (Inv)MixColumns, 2 keys per cycle | - |
| 4 | Start/finish FSM trims | -2 per block (72 -> 70); -5 per key init (18 -> 13) | -4 % on its own (within seed noise); no measurable cost with 1a | +7 % LUT4; ASIC -0.7 % | v1 |
| 5 | `aes.v` register-interface trims | -2 at the bus (16 -> 14); STATUS stale window 2 -> 0 | no change (76.9 vs 76.9 MHz) | -130 FF | v5w |

Rows 1, 1b, 1c and 1d are alternatives: pick one datapath width. All other
rows add on top. "Cycles saved" for rows 1 to 1d is counted from v1 (70
cycles), so the -2 from row 4 is not counted twice. The recommended stack is
1 + 1a + 2 + 4 + 5, which is `v6b_overlap_gated`: **14 cycles per block, 15
cycles for new key + block, 77 MHz**.

### 3.1 Full-width datapath: 16 S-boxes and a one-cycle round (-56 cycles)

**Change.** Run SubBytes -> ShiftRows -> MixColumns -> AddRoundKey on the whole
128-bit state in one cycle.

* `aes_encipher_block`
  * Remove `block_w0..3_reg`, `block_wN_we`, `sword_ctr_*`, `update_type`,
    `muxed_sboxw`, the `sboxw`/`new_sboxw` ports and the
    `CTRL_INIT`/`CTRL_SBOX`/`CTRL_MAIN` states.
  * Add `state_reg[127:0]`, a 1-bit `enc_ctrl_reg` (IDLE/ROUND), and four
    `aes_sbox` instances on `state_reg`.
  * Round logic:
    `state_new = (round_ctr_reg < num_rounds) ? mixcolumns(shiftrows(sb)) ^ round_key : shiftrows(sb) ^ round_key`.
* `aes_decipher_block`: the same, with four `aes_inv_sbox` instances.
  `state_new = inv_shiftrows(inv_mixcolumns(isb ^ round_key))`; the final round
  is `isb ^ round_key`. `round_ctr_reg` counts Nr-1 down to 0. While idle,
  `round` presents Nr.
* `aes_core`: remove `sbox_inst`, `sbox_mux`, `muxed_sboxw`, `new_sboxw`,
  `enc_sboxw`, `keymem_sboxw` and `init_state`.
* `aes_key_mem`: give it its own `aes_sbox` instance (4 lanes) instead of
  borrowing the datapath S-boxes. Sharing 4 of the 16 lanes would save 4 S-box
  lanes, but it puts a 2:1 mux in front of them on the round's critical path
  and keeps the false timing path through the key schedule (v2's limiter).
  A dedicated S-box is also what makes 3.3 possible.

**Cycles.** 14 rounds x 1 cycle. With the trims from 3.5 (initial
AddRoundKey on the `next` edge, no core handshake), AES-256 is 72 -> 14 and
AES-128 is 52 -> 10.

**Fmax.** Measured 57.5 -> 59.1 MHz with the combinational key read (v4), and
76.9 MHz with the registered round key (v5, 3.2). Logic depth (ASIC proxy)
drops from 27 to 20 gates. The S-box -> MixColumns -> AddRoundKey path is
shorter than the key-memory read path it replaces as the limiter (section 4).

**Area.**
* ECP5: LUT4 +24 % (v4) or +17 % (v5); FF unchanged. The S-boxes are not
  the dominant area. The 1,920-FF key memory and its 15:1 x 128-bit read mux
  are.
* ASIC: the S-box circuit decides the cost. v5 has 36 S-box lanes (16
  forward, 16 inverse, 4 key schedule) against 8 in the baseline. From the
  variant differences, the truth-table S-box costs about 900 GE per lane in
  the proxy and the composite-field one about 300. With table S-boxes, v5
  is therefore about 2x the baseline (52.2k vs 26.4k GE). With the
  composite-field S-box from `tb/gen_cf_sbox.py` (exhaustively verified),
  v5w is **30.9k GE: +17 % vs the current design**, or +41 % vs the current
  design given the same composite-field S-boxes (21.9k GE). Logic depth is
  35 gates.
* If you only need encryption (CTR/GCM/CCM/CMAC), remove the decipher block.
  That drops 16 of the 36 S-box lanes plus InvMixColumns
  (*estimate:* about 14k GE with table S-boxes, about 5k with composite-field
  S-boxes). The top-level README reports that removing the decipher module
  roughly halves the current core.

On FPGAs with block RAM, a T-table implementation (SubBytes and MixColumns
folded into 8 dual-port BRAM lookups per direction, BRAM output register as
the round register) also gives one cycle per round while moving most logic
into BRAM. It was not prototyped here.

### 3.2 Registered round-key prefetch (0 cycles; keeps 3.1 fast)

* `aes_core`: add `rk_reg[127:0] <= key_mem[muxed_round_nr]` every cycle and
  feed `rk_reg` to both datapaths as `round_key`. The datapaths drive the
  index they will need in the next cycle on `round`: encrypt sends 1 while
  idle and `round_ctr_reg + 1` otherwise; decrypt sends Nr-1 while idle and
  `round_ctr_reg - 1` otherwise.
* `aes_key_mem`: export fixed taps `key_first = key_mem[0]` and
  `key_last = keylen ? key_mem[14] : key_mem[10]` for the initial
  AddRoundKey. These need no read port. They keep the first AddRoundKey
  correct when `encdec` changes in the same cycle as `next`, and when a decrypt
  is issued in the cycle right after key expansion finishes (K_Nr is written
  on that edge). Both cases are covered by the testbench.
* Result: the key-memory read mux becomes a full-cycle path instead of sitting
  in series with the round logic. 59.1 -> 76.9 MHz, +128 FF. The same change
  would lift v3 (59.8 MHz, same limiter) and the baseline.

### 3.3 Start the first encryption during key expansion (new key + block: 27 -> 15 cycles)

Requires 3.1 (dedicated key-schedule S-box) and 3.2 (prefetch).
Recommended implementation: `v6b_overlap_gated`.

* `aes_key_mem`: new output
  `enc_ok = ready_reg || (key_mem_ctrl_reg == CTRL_GENERATE && round_ctr_reg >= 2)`.
  It means "an encryption that starts now will find every round key in
  time". The prefetch reads K_r on edge E+r-1 for a start on edge E, and
  `CTRL_GENERATE` writes K_r one edge earlier once `round_ctr_reg >= 2`. For
  AES-256 that holds from the first cycle after `init` (K0 and K1 are copies
  of the key). For AES-128 it holds from the second.
* `aes_core`:
  * accept an encrypt request while the key schedule runs:
    `enc_req = next & enc_ready & dec_ready & !enc_pend_reg & !(init & ready)`;
  * start it when the key memory allows:
    `enc_next = (enc_req | enc_pend_reg) & key_enc_ok`;
  * otherwise hold it in a new 1-bit `enc_pend_reg`. That happens only for
    AES-128, for one cycle, when `next` comes one cycle after `init`;
  * decrypt still needs K_Nr first: `dec_next = next & ready`;
  * `result_valid_reg` is set on the request.
* Result: `init` -> ciphertext in **15 cycles for AES-256** (12 for AES-128),
  Fmax unchanged (77.2 MHz), +1 FF.
* Alternative, `v6_overlap`: compute the first derived key (K1 for AES-128,
  K2 for AES-256) on the `init` edge directly from the key port, and preset
  `rcon_reg`/`round_ctr_reg`. This trims key expansion by one more cycle
  (12 / 9) and AES-128 `init` -> ciphertext to 11. The cost is a 2:1 mux
  (key port vs `prev_key*_reg`) in front of the key-schedule S-box:
  69.7 MHz (-9 %), +570 LUT4, +0.9k GE. Worth it only if the clock is fixed
  and the 1 cycle matters.
* **Pitfall found while prototyping:** if neither fix is used, an AES-128
  encryption that starts one cycle after `init` makes the prefetch read
  `key_mem[1]` on the same edge that writes K1, so it gets a stale key.
  AES-256 is unaffected, so an AES-256-only test misses this. The overlap
  testbench sweeps the start from 1 to 16 cycles after `init`. As a
  mutation test, changing v6b's threshold from 2 to 1 fails exactly the 93
  AES-128 runs that start one cycle after `init`, and nothing else.
* **Timing lesson:** the first version of v6 steered that key-port mux with
  `key_init_load`, which is `init` AND the ready flags of all three blocks.
  That put the core handshake in front of the S-box: 61 MHz. Steering the mux
  from the registered FSM state (`key_mem_ctrl_reg == CTRL_IDLE`) instead
  gave 69.7 MHz. Rule: steer datapath muxes from registered state, and gate
  only the write enables.
* For encrypt-only modes, a full on-the-fly key schedule also removes the
  key memory. That is the largest single area item: 1,920 of the 2,994 FFs
  plus the 15:1 x 128 read mux. The upstream `on-the-fly-keygen` branch
  (README, "Branches") already does this for the current 4-S-box core.

### 3.4 Two-round unrolling (-7 cycles, *estimate*)

Two rounds per cycle gives 7 cycles for AES-256 and 5 for AES-128. The
critical path is about 2x the round datapath, so on FPGA the wall-clock
latency is at best unchanged. Area: 16 more S-box bytes per direction, a
second MixColumns/InvMixColumns, and two round keys per cycle (a 256-bit
prefetch register). Only worth it when the SoC fixes the clock and the round
logic has at least 2x slack, for example the TSMC 180 nm @ 20 MHz
implementation in the top-level README.

### 3.5 Start/finish FSM trims (-2 cycles per block, -5 per key init)

* `aes_encipher_block.encipher_ctrl`: in `CTRL_IDLE` with `next`, do
  `INIT_UPDATE` (block ^ K0), `round_ctr_inc` and `sword_ctr_rst`, then go
  straight to `CTRL_SBOX`. In the final branch of `CTRL_MAIN`, assert
  `round_ctr_rst` instead of `round_ctr_inc`, so that `round_ctr_reg == 0`
  (K0) whenever the block is idle. (-1 cycle)
* `aes_decipher_block`: the same, with
  `assign round = (dec_ctrl_reg == CTRL_IDLE) ? Nr : round_ctr_reg;`.
* `aes_core`: drop `aes_core_ctrl_reg` and `ready_reg`, and use
  `ready = key_ready & enc_ready & dec_ready` and
  `result_valid = result_valid_reg & ready`. (-1 cycle per block and per key
  init)
* `aes_key_mem`: on the `init` edge write `key_mem[0] <= key[255:128]` and
  `key_mem[1] <= key[127:0]`, load `prev_key0/1_reg`, set `rcon_reg = 8'h01`
  and `round_ctr_reg = 2` (AES-256) or 1 (AES-128), and go IDLE ->
  `CTRL_GENERATE`. Set `ready` on the edge that writes K_Nr. Delete
  `CTRL_INIT` and `CTRL_DONE`. (18 -> 13 cycles)
* Fmax: 55.4 vs 57.5 MHz on its own (-4 %, about the size of the seed noise).
  The decipher's idle `round` mux sits on the combinational key-read path. With
  3.2 that mux moves into the full-cycle prefetch path, so we expect no
  measurable cost there (not measured separately).

### 3.6 `aes.v` register-interface trims (-2 cycles at the bus)

* `assign core_next = next_new; assign core_init = init_new;`. Keep
  `next_reg`/`init_reg` only for CTRL readback.
* Read STATUS as `{core_valid, core_ready}` and RESULT from `core_result`.
  Delete `ready_reg`, `valid_reg` and `result_reg` (-130 FF).
* This also removes the 2-cycle window in which STATUS shows the previous
  block's ready/valid after a CTRL write.
* Cost: a combinational path from the bus decode (`cs`/`we`/`address`) into the
  core FSMs. That is fine if the bus master drives registered signals.

## 4. Critical-path findings (ECP5, post-route)

| Variant | Critical path | Delay | Routing |
|---|---|---:|---:|
| baseline | `enc round_ctr_reg -> encdec round mux -> key_mem 15:1 read mux -> AddRoundKey -> InvMixColumns -> block_new mux -> dec block_w0_reg` | 17.3 ns | 84 % |
| v1 | the same, plus the decipher idle-round mux | 18.7 ns | - |
| v2 | `next_reg -> enc FSM -> muxed_sboxw -> aes_core sbox_mux -> S-box -> key-schedule XOR -> key_mem[14]` (structural false path through the shared S-box) | 18.7 ns | - |
| v3 / v4 | `round index -> key_mem read -> AddRoundKey -> InvMixColumns -> dec state_reg` | 16.4 / 16.7 ns | 75-80 % |
| v5, v5w, v6b | either `round index -> next-index arithmetic -> key_mem read -> rk_reg` (prefetch, full cycle) or `prev_key1_reg -> key-schedule S-box -> XOR chain -> prev_key1_reg / key_mem`, depending on the seed | 12.4-13.7 ns | 76-84 % |
| v6, first version | `enc_block.ready_reg -> core ready -> init gating -> key-port mux select -> S-box -> XOR -> key_mem[1]` | 16.4 ns | 75 % |
| v6 | `key_reg (aes.v) / keylen_reg / FSM state -> key-port vs prev_key mux -> S-box -> XOR chain -> key_mem[11/14]` | 14.0-14.9 ns | 78-79 % |

The single-seed delays for v1, v2 and v3/v4 are from seed 1. In v5, v5w and
v6b the round datapath is not the limiter. Next Fmax steps, if needed:
* pre-decode the next key index into a registered one-hot select, so the
  15:1 mux becomes an AND-OR tree without the index arithmetic;
* duplicate the index register to reduce fanout;
* split the key-schedule XOR chain. That chain cannot be retimed in v6 or
  v6b, where the schedule must produce one key per cycle.

## 5. Integration notes and risks

1. **Software polling protocol.** The top-level README tells drivers to
   "Wait for the ready bit in the status register to be cleared and then to
   be set again". With a 14-cycle core, a driver whose first STATUS poll
   arrives more than 14 cycles after the CTRL write never sees ready=0 and
   hangs. With the current `aes.v`, a poll within 2 cycles of the write sees
   stale ready/valid=1. Use 3.6 (no stale window, `valid` drops on the write
   edge) and poll `valid` after writing `next`.
2. **Testbenches.** `tb_aes_core.v` and `tb_aes.v` pass unchanged on v5w, v6
   and v6b (20/20 each). `tb_aes_encipher_block.v`,
   `tb_aes_decipher_block.v` and `tb_aes_key_mem.v` drive the S-box ports and
   need updating for v3 and later.
3. **Protocol in v6/v6b.** An encrypt `next` may be issued from one cycle
   after `init` on. A `next` in the same cycle as `init` is ignored. Decrypt
   still waits for `ready`. Over the register interface, `init` and `next`
   are separate CTRL writes, so the one-cycle gap is automatic.
4. **Constant time.** Latency is independent of the data in every variant.
   Peak switching activity per cycle is higher with 16 S-box lanes, so
   re-check the power/IR budget and the DPA profile if those matter.
5. **Language.** The prototypes keep the repo's Verilog-2001 style and pass
   the repo's Verilator lint flags with zero warnings.

## 6. Reproducing

```bash
scripts/run_sim.sh <variant>          # cycles + correctness (iverilog)
scripts/run_ecp5.sh <variant> [seed]  # Fmax + resources (yosys + nextpnr-ecp5)
scripts/run_asic_proxy.sh <variant>   # GE + logic depth (yosys + abc)
```

`<variant>` is `baseline` or a directory name under `variants/`. The
16-S-box variants need about 7.5 GB of RAM in `synth_ecp5`, because each
`SBOX[{x,3'h0} +: 8]` lookup becomes a large `$shiftx` tree. Run them one at
a time. Outputs go to `build/` (ignored by git).

Files:
* `tb/tb_cycles.v`: `aes_core` latency and correctness (NIST + random,
  back-to-back, 2-cycle pulses)
* `tb/tb_top_cycles.v`: `aes.v` bus-level latency and stale-STATUS check
* `tb/tb_overlap.v`: encrypt started 1 to 16 cycles after `init`, then
  decrypt (v6, v6b)
* `tb/gen_vectors.py`, `tb/vectors.hex`: random vectors (pyca/cryptography)
* `tb/gen_cf_sbox.py`: composite-field S-box generator with exhaustive
  self-check

Tools: Icarus Verilog 12.0, Yosys 0.33, nextpnr-ecp5 0.6, Verilator 5.020,
pyca/cryptography 50.0.1.
