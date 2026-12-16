//======================================================================
//
// aes_decipher_block.v
// --------------------
// The AES decipher round. A pure combinational module that implements
// the initial round, main round and final round logic for
// decciper operations.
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

// V3 prototype: 16 inverse S-boxes, two cycles per round
// (InvSubBytes registered, then AddRoundKey/InvMixColumns/InvShiftRows).
// Keeps the original operation grouping: the state register holds
// InvShiftRows'ed data, and each cycle does
//   InvSubBytes -> AddRoundKey -> InvMixColumns -> InvShiftRows.
// Latency: 1 cycle initial AddRoundKey + InvShiftRows (on the edge that
//          samples next) + Nr round cycles.
module aes_decipher_block(
                          input wire            clk,
                          input wire            reset_n,

                          input wire            next,

                          input wire            keylen,
                          output wire [3 : 0]   round,
                          input wire [127 : 0]  round_key,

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

  localparam CTRL_IDLE  = 2'h0;
  localparam CTRL_SUB   = 2'h1;
  localparam CTRL_MIX   = 2'h2;


  //----------------------------------------------------------------
  // Galois multiplication functions for Inverse MixColumn.
  //----------------------------------------------------------------
  function automatic [7 : 0] gm2(input [7 : 0] op);
    begin
      gm2 = {op[6 : 0], 1'b0} ^ (8'h1b & {8{op[7]}});
    end
  endfunction // gm2

  function automatic [7 : 0] gm4(input [7 : 0] op);
    begin
      gm4 = gm2(gm2(op));
    end
  endfunction // gm4

  function automatic [7 : 0] gm8(input [7 : 0] op);
    begin
      gm8 = gm2(gm4(op));
    end
  endfunction // gm8

  function automatic [7 : 0] gm09(input [7 : 0] op);
    begin
      gm09 = gm8(op) ^ op;
    end
  endfunction // gm09

  function automatic [7 : 0] gm11(input [7 : 0] op);
    begin
      gm11 = gm8(op) ^ gm2(op) ^ op;
    end
  endfunction // gm11

  function automatic [7 : 0] gm13(input [7 : 0] op);
    begin
      gm13 = gm8(op) ^ gm4(op) ^ op;
    end
  endfunction // gm13

  function automatic [7 : 0] gm14(input [7 : 0] op);
    begin
      gm14 = gm8(op) ^ gm4(op) ^ gm2(op);
    end
  endfunction // gm14

  function automatic [31 : 0] inv_mixw(input [31 : 0] w);
    reg [7 : 0] b0, b1, b2, b3;
    reg [7 : 0] mb0, mb1, mb2, mb3;
    begin
      b0 = w[31 : 24];
      b1 = w[23 : 16];
      b2 = w[15 : 08];
      b3 = w[07 : 00];

      mb0 = gm14(b0) ^ gm11(b1) ^ gm13(b2) ^ gm09(b3);
      mb1 = gm09(b0) ^ gm14(b1) ^ gm11(b2) ^ gm13(b3);
      mb2 = gm13(b0) ^ gm09(b1) ^ gm14(b2) ^ gm11(b3);
      mb3 = gm11(b0) ^ gm13(b1) ^ gm09(b2) ^ gm14(b3);

      inv_mixw = {mb0, mb1, mb2, mb3};
    end
  endfunction // inv_mixw

  function automatic [127 : 0] inv_mixcolumns(input [127 : 0] data);
    begin
      inv_mixcolumns = {inv_mixw(data[127 : 096]), inv_mixw(data[095 : 064]),
                        inv_mixw(data[063 : 032]), inv_mixw(data[031 : 000])};
    end
  endfunction // inv_mixcolumns

  function automatic [127 : 0] inv_shiftrows(input [127 : 0] data);
    reg [31 : 0] w0, w1, w2, w3;
    reg [31 : 0] ws0, ws1, ws2, ws3;
    begin
      w0 = data[127 : 096];
      w1 = data[095 : 064];
      w2 = data[063 : 032];
      w3 = data[031 : 000];

      ws0 = {w0[31 : 24], w3[23 : 16], w2[15 : 08], w1[07 : 00]};
      ws1 = {w1[31 : 24], w0[23 : 16], w3[15 : 08], w2[07 : 00]};
      ws2 = {w2[31 : 24], w1[23 : 16], w0[15 : 08], w3[07 : 00]};
      ws3 = {w3[31 : 24], w2[23 : 16], w1[15 : 08], w0[07 : 00]};

      inv_shiftrows = {ws0, ws1, ws2, ws3};
    end
  endfunction // inv_shiftrows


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

  reg [1 : 0]   dec_ctrl_reg;
  reg [1 : 0]   dec_ctrl_new;
  reg           dec_ctrl_we;


  //----------------------------------------------------------------
  // Wires.
  //----------------------------------------------------------------
  wire [127 : 0] isb_block;
  wire [3 : 0]   num_rounds;


  //----------------------------------------------------------------
  // 16 inverse S-boxes: full-width InvSubBytes.
  //----------------------------------------------------------------
  aes_inv_sbox isbox0(.sboxw(state_reg[127 : 096]), .new_sboxw(isb_block[127 : 096]));
  aes_inv_sbox isbox1(.sboxw(state_reg[095 : 064]), .new_sboxw(isb_block[095 : 064]));
  aes_inv_sbox isbox2(.sboxw(state_reg[063 : 032]), .new_sboxw(isb_block[063 : 032]));
  aes_inv_sbox isbox3(.sboxw(state_reg[031 : 000]), .new_sboxw(isb_block[031 : 000]));


  //----------------------------------------------------------------
  // Concurrent connectivity for ports etc.
  // While idle the round port presents Nr so the initial
  // AddRoundKey can use K_Nr on the edge that samples next.
  //----------------------------------------------------------------
  assign num_rounds = (keylen == AES_256_BIT_KEY) ? AES256_ROUNDS : AES128_ROUNDS;
  assign round      = (dec_ctrl_reg == CTRL_IDLE) ? num_rounds : round_ctr_reg;
  assign new_block  = state_reg;
  assign ready      = ready_reg;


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
          dec_ctrl_reg  <= CTRL_IDLE;
        end
      else
        begin
          if (state_we)
            state_reg <= state_new;

          if (round_ctr_we)
            round_ctr_reg <= round_ctr_new;

          if (ready_we)
            ready_reg <= ready_new;

          if (dec_ctrl_we)
            dec_ctrl_reg <= dec_ctrl_new;
        end
    end // reg_update


  //----------------------------------------------------------------
  // decipher_ctrl
  //----------------------------------------------------------------
  always @*
    begin: decipher_ctrl
      reg [127 : 0] ark_block;

      ark_block = state_reg ^ round_key;

      state_new     = 128'h0;
      state_we      = 1'b0;
      round_ctr_new = 4'h0;
      round_ctr_we  = 1'b0;
      ready_new     = 1'b0;
      ready_we      = 1'b0;
      dec_ctrl_new  = CTRL_IDLE;
      dec_ctrl_we   = 1'b0;

      case (dec_ctrl_reg)
        CTRL_IDLE:
          begin
            if (next)
              begin
                state_new     = inv_shiftrows(block ^ round_key);
                state_we      = 1'b1;
                round_ctr_new = num_rounds - 1'b1;
                round_ctr_we  = 1'b1;
                ready_new     = 1'b0;
                ready_we      = 1'b1;
                dec_ctrl_new  = CTRL_SUB;
                dec_ctrl_we   = 1'b1;
              end
          end

        CTRL_SUB:
          begin
            state_new    = isb_block;
            state_we     = 1'b1;
            dec_ctrl_new = CTRL_MIX;
            dec_ctrl_we  = 1'b1;
          end

        CTRL_MIX:
          begin
            state_we    = 1'b1;
            dec_ctrl_we = 1'b1;
            if (round_ctr_reg > 0)
              begin
                state_new     = inv_shiftrows(inv_mixcolumns(ark_block));
                round_ctr_new = round_ctr_reg - 1'b1;
                round_ctr_we  = 1'b1;
                dec_ctrl_new  = CTRL_SUB;
              end
            else
              begin
                state_new     = ark_block;
                ready_new     = 1'b1;
                ready_we      = 1'b1;
                dec_ctrl_new  = CTRL_IDLE;
              end
          end

        default:
          begin
          end
      endcase // case (dec_ctrl_reg)
    end // decipher_ctrl

endmodule // aes_decipher_block

//======================================================================
// EOF aes_decipher_block.v
//======================================================================
