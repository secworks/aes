//======================================================================
//
// aes_encipher_block.v
// --------------------
// The AES encipher round. A pure combinational module that implements
// the initial round, main round and final round logic for
// enciper operations.
//
//
// Author: Joachim Strombergson
// Copyright (c) 2013, 2014, Secworks Sweden AB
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

// V4 prototype: 16 S-boxes, one full round per clock cycle.
// SubBytes -> ShiftRows -> MixColumns -> AddRoundKey in a single cycle.
// Latency: 1 cycle initial AddRoundKey (on the edge that samples next)
//          + Nr round cycles.
// V5: round_key is a *registered* key (prefetched by aes_core one cycle
// ahead), so 'round' presents the index needed in the NEXT cycle. The
// initial AddRoundKey uses first_key (K0) directly.
module aes_encipher_block(
                          input wire            clk,
                          input wire            reset_n,

                          input wire            next,

                          input wire            keylen,
                          output wire [3 : 0]   round,
                          input wire [127 : 0]  round_key,
                          input wire [127 : 0]  first_key,

                          input wire [127 : 0]  block,
                          output wire [127 : 0] new_block,
                          output wire           ready
                         );


  //----------------------------------------------------------------
  // Internal constant and parameter definitions.
  //----------------------------------------------------------------
  localparam AES_256_BIT_KEY = 1'h1;

  localparam AES128_ROUNDS = 4'ha;
  localparam AES256_ROUNDS = 4'he;

  localparam CTRL_IDLE  = 1'h0;
  localparam CTRL_ROUND = 1'h1;


  //----------------------------------------------------------------
  // Round functions with sub functions.
  //----------------------------------------------------------------
  function automatic [7 : 0] gm2(input [7 : 0] op);
    begin
      gm2 = {op[6 : 0], 1'b0} ^ (8'h1b & {8{op[7]}});
    end
  endfunction // gm2

  function automatic [7 : 0] gm3(input [7 : 0] op);
    begin
      gm3 = gm2(op) ^ op;
    end
  endfunction // gm3

  function automatic [31 : 0] mixw(input [31 : 0] w);
    reg [7 : 0] b0, b1, b2, b3;
    reg [7 : 0] mb0, mb1, mb2, mb3;
    begin
      b0 = w[31 : 24];
      b1 = w[23 : 16];
      b2 = w[15 : 08];
      b3 = w[07 : 00];

      mb0 = gm2(b0) ^ gm3(b1) ^ b2      ^ b3;
      mb1 = b0      ^ gm2(b1) ^ gm3(b2) ^ b3;
      mb2 = b0      ^ b1      ^ gm2(b2) ^ gm3(b3);
      mb3 = gm3(b0) ^ b1      ^ b2      ^ gm2(b3);

      mixw = {mb0, mb1, mb2, mb3};
    end
  endfunction // mixw

  function automatic [127 : 0] mixcolumns(input [127 : 0] data);
    begin
      mixcolumns = {mixw(data[127 : 096]), mixw(data[095 : 064]),
                    mixw(data[063 : 032]), mixw(data[031 : 000])};
    end
  endfunction // mixcolumns

  function automatic [127 : 0] shiftrows(input [127 : 0] data);
    reg [31 : 0] w0, w1, w2, w3;
    reg [31 : 0] ws0, ws1, ws2, ws3;
    begin
      w0 = data[127 : 096];
      w1 = data[095 : 064];
      w2 = data[063 : 032];
      w3 = data[031 : 000];

      ws0 = {w0[31 : 24], w1[23 : 16], w2[15 : 08], w3[07 : 00]};
      ws1 = {w1[31 : 24], w2[23 : 16], w3[15 : 08], w0[07 : 00]};
      ws2 = {w2[31 : 24], w3[23 : 16], w0[15 : 08], w1[07 : 00]};
      ws3 = {w3[31 : 24], w0[23 : 16], w1[15 : 08], w2[07 : 00]};

      shiftrows = {ws0, ws1, ws2, ws3};
    end
  endfunction // shiftrows


  //----------------------------------------------------------------
  // Registers including update variables and write enable.
  //----------------------------------------------------------------
  reg [127 : 0] state_reg;
  reg [127 : 0] state_new;
  reg           state_we;

  reg [3 : 0]   round_ctr_reg;
  reg [3 : 0]   round_ctr_new;
  reg           round_ctr_we;

  reg           ready_reg;
  reg           ready_new;
  reg           ready_we;

  reg           enc_ctrl_reg;
  reg           enc_ctrl_new;
  reg           enc_ctrl_we;


  //----------------------------------------------------------------
  // Wires.
  //----------------------------------------------------------------
  wire [127 : 0] sb_block;
  wire [3 : 0]   num_rounds_w;


  //----------------------------------------------------------------
  // 16 S-boxes: full-width SubBytes.
  //----------------------------------------------------------------
  aes_sbox sbox0(.sboxw(state_reg[127 : 096]), .new_sboxw(sb_block[127 : 096]));
  aes_sbox sbox1(.sboxw(state_reg[095 : 064]), .new_sboxw(sb_block[095 : 064]));
  aes_sbox sbox2(.sboxw(state_reg[063 : 032]), .new_sboxw(sb_block[063 : 032]));
  aes_sbox sbox3(.sboxw(state_reg[031 : 000]), .new_sboxw(sb_block[031 : 000]));


  //----------------------------------------------------------------
  // Concurrent connectivity for ports etc.
  //----------------------------------------------------------------
  assign num_rounds_w = (keylen == AES_256_BIT_KEY) ? AES256_ROUNDS : AES128_ROUNDS;
  assign round        = ((enc_ctrl_reg == CTRL_IDLE) || (round_ctr_reg == num_rounds_w)) ?
                        4'h1 : (round_ctr_reg + 1'b1);
  assign new_block = state_reg;
  assign ready     = ready_reg;


  //----------------------------------------------------------------
  // reg_update
  //----------------------------------------------------------------
  always @ (posedge clk or negedge reset_n)
    begin: reg_update
      if (!reset_n)
        begin
          state_reg     <= 128'h0;
          round_ctr_reg <= 4'h0;
          ready_reg     <= 1'b1;
          enc_ctrl_reg  <= CTRL_IDLE;
        end
      else
        begin
          if (state_we)
            state_reg <= state_new;

          if (round_ctr_we)
            round_ctr_reg <= round_ctr_new;

          if (ready_we)
            ready_reg <= ready_new;

          if (enc_ctrl_we)
            enc_ctrl_reg <= enc_ctrl_new;
        end
    end // reg_update


  //----------------------------------------------------------------
  // encipher_ctrl
  //
  // Combined round datapath and FSM. round_ctr_reg is 0 whenever
  // idle, so round_key == K0 on the edge that samples next.
  //----------------------------------------------------------------
  always @*
    begin: encipher_ctrl
      reg [3 : 0]   num_rounds;
      reg [127 : 0] sr_block, mc_block;

      num_rounds = (keylen == AES_256_BIT_KEY) ? AES256_ROUNDS : AES128_ROUNDS;
      sr_block   = shiftrows(sb_block);
      mc_block   = mixcolumns(sr_block);

      state_new     = 128'h0;
      state_we      = 1'b0;
      round_ctr_new = 4'h0;
      round_ctr_we  = 1'b0;
      ready_new     = 1'b0;
      ready_we      = 1'b0;
      enc_ctrl_new  = CTRL_IDLE;
      enc_ctrl_we   = 1'b0;

      case (enc_ctrl_reg)
        CTRL_IDLE:
          begin
            if (next)
              begin
                state_new     = block ^ first_key;
                state_we      = 1'b1;
                round_ctr_new = 4'h1;
                round_ctr_we  = 1'b1;
                ready_new     = 1'b0;
                ready_we      = 1'b1;
                enc_ctrl_new  = CTRL_ROUND;
                enc_ctrl_we   = 1'b1;
              end
          end

        CTRL_ROUND:
          begin
            state_we     = 1'b1;
            round_ctr_we = 1'b1;
            if (round_ctr_reg < num_rounds)
              begin
                state_new     = mc_block ^ round_key;
                round_ctr_new = round_ctr_reg + 1'b1;
              end
            else
              begin
                state_new     = sr_block ^ round_key;
                round_ctr_new = 4'h0;
                ready_new     = 1'b1;
                ready_we      = 1'b1;
                enc_ctrl_new  = CTRL_IDLE;
                enc_ctrl_we   = 1'b1;
              end
          end

        default:
          begin
          end
      endcase // case (enc_ctrl_reg)
    end // encipher_ctrl

endmodule // aes_encipher_block

//======================================================================
// EOF aes_encipher_block.v
//======================================================================
