//======================================================================
//
// aes_core.v
// ----------
// The AES core. This core supports key size of 128, and 256 bits.
// Most of the functionality is within the submodules.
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

module aes_core(
                input wire            clk,
                input wire            reset_n,

                input wire            encdec,
                input wire            init,
                input wire            next,
                output wire           ready,

                input wire [255 : 0]  key,
                input wire            keylen,

                input wire [127 : 0]  block,
                output wire [127 : 0] result,
                output wire           result_valid
               );


  //----------------------------------------------------------------
  // Registers including update variables and write enable.
  //----------------------------------------------------------------

  reg         result_valid_reg;
  reg         result_valid_new;
  reg         result_valid_we;

  reg         enc_pend_reg;
  reg         enc_pend_new;
  reg         enc_pend_we;


  //----------------------------------------------------------------
  // Wires.
  //----------------------------------------------------------------
  reg            init_key;

  wire [127 : 0] round_key;
  wire [127 : 0] key_first;
  wire [127 : 0] key_last;
  reg  [127 : 0] rk_reg;
  wire           key_ready;
  wire           key_enc_ok;
  reg            enc_req;

  reg            enc_next;
  wire [3 : 0]   enc_round_nr;
  wire [127 : 0] enc_new_block;
  wire           enc_ready;

  reg            dec_next;
  wire [3 : 0]   dec_round_nr;
  wire [127 : 0] dec_new_block;
  wire           dec_ready;

  reg [127 : 0]  muxed_new_block;
  reg [3 : 0]    muxed_round_nr;


  //----------------------------------------------------------------
  // Instantiations.
  //----------------------------------------------------------------
  aes_encipher_block enc_block(
                               .clk(clk),
                               .reset_n(reset_n),

                               .next(enc_next),

                               .keylen(keylen),
                               .round(enc_round_nr),
                               .round_key(rk_reg),
                               .first_key(key_first),

                               .block(block),
                               .new_block(enc_new_block),
                               .ready(enc_ready)
                              );


  aes_decipher_block dec_block(
                               .clk(clk),
                               .reset_n(reset_n),

                               .next(dec_next),

                               .keylen(keylen),
                               .round(dec_round_nr),
                               .round_key(rk_reg),
                               .first_key(key_last),

                               .block(block),
                               .new_block(dec_new_block),
                               .ready(dec_ready)
                              );


  aes_key_mem keymem(
                     .clk(clk),
                     .reset_n(reset_n),

                     .key(key),
                     .keylen(keylen),
                     .init(init_key),

                     .round(muxed_round_nr),
                     .round_key(round_key),
                     .key_first(key_first),
                     .key_last(key_last),
                     .enc_ok(key_enc_ok),
                     .ready(key_ready)
                    );


  //----------------------------------------------------------------
  // Concurrent connectivity for ports etc.
  //
  // V1: ready is the AND of the sub-block ready registers instead of
  // a separate core FSM register that lags them by one cycle.
  //----------------------------------------------------------------
  wire core_ready = key_ready & enc_ready & dec_ready;

  assign ready        = core_ready;
  assign result_valid = result_valid_reg & core_ready;
  assign result       = result_valid ? muxed_new_block : 128'h0;


  //----------------------------------------------------------------
  // reg_update
  //----------------------------------------------------------------
  always @ (posedge clk or negedge reset_n)
    begin: reg_update
      if (!reset_n)
        begin
          result_valid_reg  <= 1'b0;
          enc_pend_reg      <= 1'b0;
          rk_reg            <= 128'h0;
        end
      else
        begin
          // V5: round key prefetch register. The datapath presents the
          // index it needs next cycle; the key memory read mux is thus a
          // full-cycle path instead of being in series with the round.
          rk_reg <= round_key;

          if (result_valid_we)
            result_valid_reg <= result_valid_new;

          if (enc_pend_we)
            enc_pend_reg <= enc_pend_new;
        end
    end // reg_update


  //----------------------------------------------------------------
  // encdex_mux
  //----------------------------------------------------------------
  always @*
    begin : encdec_mux
      enc_req  = 1'b0;
      enc_next = 1'b0;
      dec_next = 1'b0;

      if (encdec)
        begin
          // Encipher operations.
          // V6b: an encrypt may be requested while the key schedule is
          // still running, but not on the same edge as init (K0 is
          // written on that edge). It starts as soon as the key memory
          // says every round key will be ready in time (key_enc_ok);
          // until then it is held in enc_pend_reg (at most one cycle,
          // only for AES-128 one cycle after init).
          enc_req         = next & enc_ready & dec_ready & !enc_pend_reg &
                            !(init & core_ready);
          enc_next        = (enc_req | enc_pend_reg) & key_enc_ok;
          muxed_round_nr  = enc_round_nr;
          muxed_new_block = enc_new_block;
        end
      else
        begin
          // Decipher operations: needs K_Nr first, so wait for key_ready.
          dec_next        = next & core_ready;
          muxed_round_nr  = dec_round_nr;
          muxed_new_block = dec_new_block;
        end
    end // encdec_mux


  //----------------------------------------------------------------
  // result_valid control (replaces the aes_core_ctrl FSM).
  //----------------------------------------------------------------
  always @*
    begin : aes_core_ctrl
      init_key          = init & core_ready;
      result_valid_new  = 1'b0;
      result_valid_we   = 1'b0;

      // Pending encrypt start (see encdec_mux).
      enc_pend_new = enc_req & !key_enc_ok;
      enc_pend_we  = (enc_req & !key_enc_ok) | (enc_pend_reg & key_enc_ok);

      if (init && core_ready)
        begin
          result_valid_new = 1'b0;
          result_valid_we  = 1'b1;
        end
      else if (enc_req || dec_next)
        begin
          result_valid_new = 1'b1;
          result_valid_we  = 1'b1;
        end
    end // aes_core_ctrl
endmodule // aes_core

//======================================================================
// EOF aes_core.v
//======================================================================
