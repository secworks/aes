//======================================================================
//
// aes_key_mem.v
// -------------
// The AES key memory including round key generator.
//
//
// Author: Joachim Strombergson
// Copyright (c) 2013 Secworks Sweden AB
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or
// without modification, are permitted provided that the following
// conditions are met:
//
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in
//    the documentation and/or other materials provided with the
//    distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
// COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
// BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
// LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
// ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
//======================================================================

`default_nettype none

module aes_key_mem(
                   input wire            clk,
                   input wire            reset_n,

                   input wire [255 : 0]  key,
                   input wire            keylen,
                   input wire            init,

                   input wire    [3 : 0] round,
                   output wire [127 : 0] round_key,
                   output wire [127 : 0] key_first,
                   output wire [127 : 0] key_last,
                   output wire           ready
                  );


  //----------------------------------------------------------------
  // Parameters.
  //----------------------------------------------------------------
  localparam AES_128_BIT_KEY = 1'h0;
  localparam AES_256_BIT_KEY = 1'h1;

  localparam AES_128_NUM_ROUNDS = 10;
  localparam AES_256_NUM_ROUNDS = 14;

  localparam CTRL_IDLE     = 3'h0;
  localparam CTRL_GENERATE = 3'h2;


  //----------------------------------------------------------------
  // Registers.
  //----------------------------------------------------------------
  reg [127 : 0] key_mem [0 : 14];
  reg [127 : 0] key_mem_new;
  reg           key_mem_we;

  reg [127 : 0] prev_key0_reg;
  reg [127 : 0] prev_key0_new;
  reg           prev_key0_we;

  reg [127 : 0] prev_key1_reg;
  reg [127 : 0] prev_key1_new;
  reg           prev_key1_we;

  reg [3 : 0] round_ctr_reg;
  reg [3 : 0] round_ctr_new;
  reg         round_ctr_rst;
  reg         round_ctr_inc;
  reg         round_ctr_we;

  reg [2 : 0] key_mem_ctrl_reg;
  reg [2 : 0] key_mem_ctrl_new;
  reg         key_mem_ctrl_we;

  reg         ready_reg;
  reg         ready_new;
  reg         ready_we;

  reg [7 : 0] rcon_reg;
  reg [7 : 0] rcon_new;
  reg         rcon_we;
  reg         rcon_set;
  reg         rcon_next;


  //----------------------------------------------------------------
  // Wires.
  //----------------------------------------------------------------
  /* verilator lint_off UNOPTFLAT */
  reg [31 : 0]  tmp_sboxw;
  /* verilator lint_on UNOPTFLAT */
  wire [31 : 0] new_sboxw;
  reg           round_key_update;
  reg           key_init_load;
  reg [127 : 0] tmp_round_key;


  //----------------------------------------------------------------
  // Concurrent assignments for ports.
  //----------------------------------------------------------------
  assign round_key = tmp_round_key;
  assign key_first = key_mem[0];
  assign key_last  = (keylen == AES_256_BIT_KEY) ? key_mem[AES_256_NUM_ROUNDS] : key_mem[AES_128_NUM_ROUNDS];
  assign ready     = ready_reg;

  // V4: dedicated S-box for the key schedule (no sharing with the
  // datapath, so no S-box mux in the round critical path).
  aes_sbox sbox_inst(.sboxw(tmp_sboxw), .new_sboxw(new_sboxw));


  //----------------------------------------------------------------
  // reg_update
  //
  // Update functionality for all registers in the core.
  // All registers are positive edge triggered with asynchronous
  // active low reset. All registers have write enable.
  //----------------------------------------------------------------
  always @ (posedge clk or negedge reset_n)
    begin: reg_update
      integer i;

      if (!reset_n)
        begin
          for (i = 0 ; i <= AES_256_NUM_ROUNDS ; i = i + 1)
            key_mem [i] <= 128'h0;

          ready_reg        <= 1'b1;
          rcon_reg         <= 8'h0;
          round_ctr_reg    <= 4'h0;
          prev_key0_reg    <= 128'h0;
          prev_key1_reg    <= 128'h0;
          key_mem_ctrl_reg <= CTRL_IDLE;
        end
      else
        begin
          if (ready_we)
            ready_reg <= ready_new;

          if (rcon_we)
            rcon_reg <= rcon_new;

          if (round_ctr_we)
            round_ctr_reg <= round_ctr_new;

          if (key_mem_we)
            key_mem[round_ctr_reg] <= key_mem_new;

          // V6: on the init edge write K0, K1 and the first *derived*
          // key (K1 for AES-128, K2 for AES-256), computed directly from
          // the key port. This keeps the schedule >= 1 cycle ahead of an
          // encryption started one cycle after init, for both key sizes.
          if (key_init_load)
            begin
              key_mem[0] <= key[255 : 128];
              key_mem[1] <= (keylen == AES_256_BIT_KEY) ? key[127 : 000] : key_mem_new;
              if (keylen == AES_256_BIT_KEY)
                key_mem[2] <= key_mem_new;
            end

          if (prev_key0_we)
            prev_key0_reg <= prev_key0_new;

          if (prev_key1_we)
            prev_key1_reg <= prev_key1_new;

          if (key_mem_ctrl_we)
            key_mem_ctrl_reg <= key_mem_ctrl_new;
        end
    end // reg_update


  //----------------------------------------------------------------
  // key_mem_read
  //
  // Combinational read port for the key memory.
  //----------------------------------------------------------------
  always @*
    begin : key_mem_read
      tmp_round_key = key_mem[round];
    end // key_mem_read


  //----------------------------------------------------------------
  // round_key_gen
  //
  // The round key generator logic for AES-128 and AES-256.
  // V6: K0, K1 and the first derived key are written on the init edge
  // (see reg_update), so CTRL_GENERATE only computes K2..K10 (AES-128)
  // or K3..K14 (AES-256).
  //----------------------------------------------------------------
  always @*
    begin: round_key_gen
      reg [31 : 0]  w0, w1, w2, w3, w4, w5, w6, w7;
      reg [31 : 0]  k0, k1, k2, k3;
      reg [31 : 0]  rconw, rotstw, tw, trw;
      reg [127 : 0] pk0, pk1;
      reg           odd_step;
      reg           load_sel;

      // Default assignments.
      key_mem_new   = 128'h0;
      key_mem_we    = 1'b0;
      prev_key0_new = 128'h0;
      prev_key0_we  = 1'b0;
      prev_key1_new = 128'h0;
      prev_key1_we  = 1'b0;

      rcon_set   = 1'b0;
      rcon_next  = 1'b0;

      // On the init edge the "previous keys" come straight from the
      // key port; otherwise from the prev_key registers. The muxes are
      // steered by the registered FSM state only (load_sel), not by
      // key_init_load (= init & ready of all blocks), which keeps the
      // init/ready handshake out of the S-box path. In IDLE without
      // init the result is computed but not written.
      load_sel = (key_mem_ctrl_reg == CTRL_IDLE);
      if (load_sel)
        begin
          pk0 = key[255 : 128];
          pk1 = (keylen == AES_256_BIT_KEY) ? key[127 : 0] : key[255 : 128];
        end
      else
        begin
          pk0 = prev_key0_reg;
          pk1 = prev_key1_reg;
        end

      w0 = pk0[127 : 096];
      w1 = pk0[095 : 064];
      w2 = pk0[063 : 032];
      w3 = pk0[031 : 000];

      w4 = pk1[127 : 096];
      w5 = pk1[095 : 064];
      w6 = pk1[063 : 032];
      w7 = pk1[031 : 000];

      rconw = {(load_sel ? 8'h01 : rcon_reg), 24'h0};
      tmp_sboxw = w7;
      rotstw = {new_sboxw[23 : 00], new_sboxw[31 : 24]};
      trw = rotstw ^ rconw;
      tw = new_sboxw;

      // AES-256 alternates RotWord/Rcon steps (even) and SubWord-only
      // steps (odd). The init edge computes K2, an even step.
      odd_step = !load_sel && round_ctr_reg[0];

      k0 = 32'h0;
      k1 = 32'h0;
      k2 = 32'h0;
      k3 = 32'h0;

      if (key_init_load)
        rcon_set = 1'b1;

      // The next key is computed every cycle; only the write enables
      // depend on round_key_update / key_init_load.
      key_mem_we = round_key_update;
      case (keylen)
        AES_128_BIT_KEY:
          begin
            k0 = w4 ^ trw;
            k1 = w5 ^ w4 ^ trw;
            k2 = w6 ^ w5 ^ w4 ^ trw;
            k3 = w7 ^ w6 ^ w5 ^ w4 ^ trw;

            key_mem_new   = {k0, k1, k2, k3};
            prev_key1_new = {k0, k1, k2, k3};
            prev_key1_we  = round_key_update || key_init_load;
            rcon_next     = round_key_update;
          end

        AES_256_BIT_KEY:
          begin
            if (!odd_step)
              begin
                k0 = w0 ^ trw;
                k1 = w1 ^ w0 ^ trw;
                k2 = w2 ^ w1 ^ w0 ^ trw;
                k3 = w3 ^ w2 ^ w1 ^ w0 ^ trw;
              end
            else
              begin
                k0 = w0 ^ tw;
                k1 = w1 ^ w0 ^ tw;
                k2 = w2 ^ w1 ^ w0 ^ tw;
                k3 = w3 ^ w2 ^ w1 ^ w0 ^ tw;
                rcon_next = round_key_update;
              end

            key_mem_new   = {k0, k1, k2, k3};
            prev_key1_new = {k0, k1, k2, k3};
            prev_key1_we  = round_key_update || key_init_load;
            prev_key0_new = pk1;
            prev_key0_we  = round_key_update || key_init_load;
          end

        default:
          begin
          end
      endcase // case (keylen)
    end // round_key_gen


  //----------------------------------------------------------------
  // rcon_logic
  //----------------------------------------------------------------
  always @*
    begin : rcon_logic
      reg [7 : 0] tmp_rcon;
      rcon_new = 8'h00;
      rcon_we  = 1'b0;

      tmp_rcon = {rcon_reg[6 : 0], 1'b0} ^ (8'h1b & {8{rcon_reg[7]}});

      if (rcon_set)
        begin
          rcon_new = (keylen == AES_256_BIT_KEY) ? 8'h01 : 8'h02;
          rcon_we  = 1'b1;
        end

      if (rcon_next)
        begin
          rcon_new = tmp_rcon[7 : 0];
          rcon_we  = 1'b1;
        end
    end


  //----------------------------------------------------------------
  // round_ctr
  //
  // V6: round_ctr_rst loads the first round index computed in
  // CTRL_GENERATE: 2 for AES-128, 3 for AES-256.
  //----------------------------------------------------------------
  always @*
    begin : round_ctr
      round_ctr_new = 4'h0;
      round_ctr_we  = 1'b0;

      if (round_ctr_rst)
        begin
          round_ctr_new = (keylen == AES_256_BIT_KEY) ? 4'h3 : 4'h2;
          round_ctr_we  = 1'b1;
        end

      else if (round_ctr_inc)
        begin
          round_ctr_new = round_ctr_reg + 1'b1;
          round_ctr_we  = 1'b1;
        end
    end


  //----------------------------------------------------------------
  // key_mem_ctrl
  //
  // V1: IDLE -> GENERATE directly (K0/K1 loaded on the init edge),
  // ready set on the edge that writes the last round key.
  //----------------------------------------------------------------
  always @*
    begin: key_mem_ctrl
      reg [3 : 0] num_rounds;

      // Default assignments.
      ready_new        = 1'b0;
      ready_we         = 1'b0;
      round_key_update = 1'b0;
      key_init_load    = 1'b0;
      round_ctr_rst    = 1'b0;
      round_ctr_inc    = 1'b0;
      key_mem_ctrl_new = CTRL_IDLE;
      key_mem_ctrl_we  = 1'b0;

      if (keylen == AES_128_BIT_KEY)
        num_rounds = AES_128_NUM_ROUNDS;
      else
        num_rounds = AES_256_NUM_ROUNDS;

      case(key_mem_ctrl_reg)
        CTRL_IDLE:
          begin
            if (init)
              begin
                key_init_load    = 1'b1;
                round_ctr_rst    = 1'b1;
                ready_new        = 1'b0;
                ready_we         = 1'b1;
                key_mem_ctrl_new = CTRL_GENERATE;
                key_mem_ctrl_we  = 1'b1;
              end
          end

        CTRL_GENERATE:
          begin
            round_ctr_inc    = 1'b1;
            round_key_update = 1'b1;
            if (round_ctr_reg == num_rounds)
              begin
                ready_new        = 1'b1;
                ready_we         = 1'b1;
                key_mem_ctrl_new = CTRL_IDLE;
                key_mem_ctrl_we  = 1'b1;
              end
          end

        default:
          begin
          end
      endcase // case (key_mem_ctrl_reg)

    end // key_mem_ctrl
endmodule // aes_key_mem

//======================================================================
// EOF aes_key_mem.v
//======================================================================
