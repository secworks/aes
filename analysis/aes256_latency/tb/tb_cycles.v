//======================================================================
// tb_cycles.v
// Cycle-accurate latency measurement + correctness check for aes_core.
//
// Latency definition: number of rising edges from the edge that samples
// init/next (edge 0) to the edge that registers ready=1 (and
// result_valid=1 for blocks). Stimulus is driven on falling edges.
//
// Phase 1: NIST FIPS-197 / SP 800-38A vectors (same set as tb_aes_core).
// Phase 2: random vectors from pyca/cryptography, issued back-to-back
//          (next asserted on the same falling edge ready is observed),
//          with key re-init and keylen switching between blocks.
// Phase 3: init/next held high for 2 cycles (as the repo testbenches do).
//======================================================================
`timescale 1ns/1ps
`default_nettype none

module tb_cycles;
  parameter NVEC = 300;

  reg            clk = 1'b0;
  reg            reset_n = 1'b0;
  reg            encdec = 1'b0;
  reg            init = 1'b0;
  reg            next = 1'b0;
  reg  [255 : 0] key = 256'h0;
  reg            keylen = 1'b0;
  reg  [127 : 0] block = 128'h0;
  wire           ready;
  wire [127 : 0] result;
  wire           result_valid;

  aes_core dut(
               .clk(clk),
               .reset_n(reset_n),
               .encdec(encdec),
               .init(init),
               .next(next),
               .ready(ready),
               .key(key),
               .keylen(keylen),
               .block(block),
               .result(result),
               .result_valid(result_valid)
              );

  always #5 clk = ~clk;

  integer errors = 0;
  integer tests  = 0;

  // Latency stats, index: 0=KEYINIT128 1=KEYINIT256 2=ENC128 3=DEC128 4=ENC256 5=DEC256
  integer lat_min [0 : 5];
  integer lat_max [0 : 5];
  integer lat_cnt [0 : 5];

  task record(input integer idx, input integer lat);
    begin
      if (lat_cnt[idx] == 0 || lat < lat_min[idx]) lat_min[idx] = lat;
      if (lat_cnt[idx] == 0 || lat > lat_max[idx]) lat_max[idx] = lat;
      lat_cnt[idx] = lat_cnt[idx] + 1;
    end
  endtask

  // Must be called at a falling edge with the DUT ready. Returns at a
  // falling edge with ready == 1.
  task do_init(input [255 : 0] k, input kl, input integer hold, output integer lat);
    integer i;
    reg dropped;
    begin
      key    = k;
      keylen = kl;
      init   = 1'b1;
      @(posedge clk);                       // edge 0 samples init
      lat = 0;
      @(negedge clk);
      dropped = !ready;
      for (i = 1 ; i < hold ; i = i + 1)
        begin
          @(posedge clk); lat = lat + 1; @(negedge clk);
          dropped = dropped | !ready;
        end
      init = 1'b0;
      while (!ready)
        begin
          @(posedge clk); lat = lat + 1; @(negedge clk);
        end
      if (!dropped)
        begin
          $display("*** ERROR: ready never dropped during key init");
          errors = errors + 1;
        end
      record(kl ? 1 : 0, lat);
    end
  endtask

  task do_block(input ed, input kl, input [127 : 0] blk, input [127 : 0] expected,
                input integer hold, output integer lat);
    integer i;
    reg dropped;
    begin
      encdec = ed;
      block  = blk;
      next   = 1'b1;
      @(posedge clk);                       // edge 0 samples next
      lat = 0;
      @(negedge clk);
      dropped = !ready;
      for (i = 1 ; i < hold ; i = i + 1)
        begin
          @(posedge clk); lat = lat + 1; @(negedge clk);
          dropped = dropped | !ready;
        end
      next = 1'b0;
      while (!(ready && result_valid))
        begin
          @(posedge clk); lat = lat + 1; @(negedge clk);
        end
      tests = tests + 1;
      if (!dropped)
        begin
          $display("*** ERROR: ready never dropped during block processing");
          errors = errors + 1;
        end
      if (result !== expected)
        begin
          errors = errors + 1;
          $display("*** ERROR: %s keylen=%0d block=%032x expected=%032x got=%032x",
                   ed ? "ENC" : "DEC", kl, blk, expected, result);
        end
      record(2 + 2 * kl + (ed ? 0 : 1), lat);
    end
  endtask

  reg [515 : 0] vec [0 : NVEC - 1];

  initial
    begin : main
      integer i, lat;
      reg [255 : 0] k;
      reg           kl;
      reg [127 : 0] pt, ct;
      reg [255 : 0] cur_key;
      reg           cur_kl;
      reg [31 : 0]  rnd;

      reg [255 : 0] nist_aes128_key1, nist_aes128_key2, nist_aes256_key1, nist_aes256_key2;
      reg [127 : 0] p0, p1, p2, p3, p4;
      reg [127 : 0] e128_0, e128_1, e128_2, e128_3, e128_4;
      reg [127 : 0] e256_0, e256_1, e256_2, e256_3, e256_4;

      for (i = 0 ; i < 6 ; i = i + 1)
        begin
          lat_min[i] = 0; lat_max[i] = 0; lat_cnt[i] = 0;
        end

      nist_aes128_key1 = 256'h2b7e151628aed2a6abf7158809cf4f3c00000000000000000000000000000000;
      nist_aes128_key2 = 256'h000102030405060708090a0b0c0d0e0f00000000000000000000000000000000;
      nist_aes256_key1 = 256'h603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4;
      nist_aes256_key2 = 256'h000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;
      p0 = 128'h6bc1bee22e409f96e93d7e117393172a;
      p1 = 128'hae2d8a571e03ac9c9eb76fac45af8e51;
      p2 = 128'h30c81c46a35ce411e5fbc1191a0a52ef;
      p3 = 128'hf69f2445df4f9b17ad2b417be66c3710;
      p4 = 128'h00112233445566778899aabbccddeeff;
      e128_0 = 128'h3ad77bb40d7a3660a89ecaf32466ef97;
      e128_1 = 128'hf5d3d58503b9699de785895a96fdbaaf;
      e128_2 = 128'h43b1cd7f598ece23881b00e3ed030688;
      e128_3 = 128'h7b0c785e27e8ad3f8223207104725dd4;
      e128_4 = 128'h69c4e0d86a7b0430d8cdb78070b4c55a;
      e256_0 = 128'hf3eed1bdb5d2a03c064b5a7e3db181f8;
      e256_1 = 128'h591ccb10d410ed26dc5ba74a31362870;
      e256_2 = 128'hb6ed21b99ca6f4f9f153e7b1beafed1d;
      e256_3 = 128'h23304b7a39f9f3ff067d8d8f9e24ecc7;
      e256_4 = 128'h8ea2b7ca516745bfeafc49904b496089;

      $readmemh("vectors.hex", vec);

      // Reset.
      reset_n = 1'b0;
      repeat (3) @(posedge clk);
      @(negedge clk);
      reset_n = 1'b1;
      @(negedge clk);

      //------------------------------------------------------------
      // Phase 1: NIST vectors, single-cycle init/next pulses.
      //------------------------------------------------------------
      do_init(nist_aes128_key1, 1'b0, 1, lat);
      do_block(1'b1, 1'b0, p0, e128_0, 1, lat);
      do_block(1'b1, 1'b0, p1, e128_1, 1, lat);
      do_block(1'b1, 1'b0, p2, e128_2, 1, lat);
      do_block(1'b1, 1'b0, p3, e128_3, 1, lat);
      do_block(1'b0, 1'b0, e128_0, p0, 1, lat);
      do_block(1'b0, 1'b0, e128_1, p1, 1, lat);
      do_block(1'b0, 1'b0, e128_2, p2, 1, lat);
      do_block(1'b0, 1'b0, e128_3, p3, 1, lat);
      do_init(nist_aes128_key2, 1'b0, 1, lat);
      do_block(1'b1, 1'b0, p4, e128_4, 1, lat);
      do_block(1'b0, 1'b0, e128_4, p4, 1, lat);

      do_init(nist_aes256_key1, 1'b1, 1, lat);
      do_block(1'b1, 1'b1, p0, e256_0, 1, lat);
      do_block(1'b1, 1'b1, p1, e256_1, 1, lat);
      do_block(1'b1, 1'b1, p2, e256_2, 1, lat);
      do_block(1'b1, 1'b1, p3, e256_3, 1, lat);
      do_block(1'b0, 1'b1, e256_0, p0, 1, lat);
      do_block(1'b0, 1'b1, e256_1, p1, 1, lat);
      do_block(1'b0, 1'b1, e256_2, p2, 1, lat);
      do_block(1'b0, 1'b1, e256_3, p3, 1, lat);
      do_init(nist_aes256_key2, 1'b1, 1, lat);
      do_block(1'b1, 1'b1, p4, e256_4, 1, lat);
      do_block(1'b0, 1'b1, e256_4, p4, 1, lat);
      $display("PHASE1 NIST tests=%0d errors=%0d", tests, errors);

      //------------------------------------------------------------
      // Phase 2: random vectors, back-to-back, mixed key lengths.
      //------------------------------------------------------------
      cur_key = 256'h0; cur_kl = 1'b0;
      for (i = 0 ; i < NVEC ; i = i + 1)
        begin
          kl = vec[i][512];
          k  = vec[i][511 : 256];
          pt = vec[i][255 : 128];
          ct = vec[i][127 : 0];
          do_init(k, kl, 1, lat);
          rnd = $random;
          if (rnd[0])
            begin
              do_block(1'b1, kl, pt, ct, 1, lat);
              do_block(1'b0, kl, ct, pt, 1, lat);
            end
          else
            begin
              do_block(1'b0, kl, ct, pt, 1, lat);
              do_block(1'b1, kl, pt, ct, 1, lat);
            end
          // Same key, repeated blocks (exercises steady-state back-to-back).
          if (rnd[1])
            begin
              do_block(1'b1, kl, pt, ct, 1, lat);
              do_block(1'b1, kl, pt, ct, 1, lat);
              do_block(1'b0, kl, ct, pt, 1, lat);
            end
        end
      $display("PHASE2 RANDOM tests=%0d errors=%0d", tests, errors);

      //------------------------------------------------------------
      // Phase 3: two-cycle init/next pulses (repo testbench style).
      //------------------------------------------------------------
      do_init(nist_aes256_key1, 1'b1, 2, lat);
      do_block(1'b1, 1'b1, p0, e256_0, 2, lat);
      do_block(1'b0, 1'b1, e256_0, p0, 2, lat);
      do_init(nist_aes128_key1, 1'b0, 2, lat);
      do_block(1'b1, 1'b0, p0, e128_0, 2, lat);
      do_block(1'b0, 1'b0, e128_0, p0, 2, lat);
      $display("PHASE3 HOLD2 tests=%0d errors=%0d", tests, errors);

      $display("LAT KEYINIT128=%0d..%0d KEYINIT256=%0d..%0d ENC128=%0d..%0d DEC128=%0d..%0d ENC256=%0d..%0d DEC256=%0d..%0d",
               lat_min[0], lat_max[0], lat_min[1], lat_max[1], lat_min[2], lat_max[2],
               lat_min[3], lat_max[3], lat_min[4], lat_max[4], lat_min[5], lat_max[5]);
      if (errors == 0)
        $display("RESULT PASS tests=%0d", tests);
      else
        $display("RESULT FAIL tests=%0d errors=%0d", tests, errors);
      $finish;
    end

  // Watchdog.
  initial
    begin
      #50000000;
      $display("RESULT FAIL watchdog timeout");
      $finish;
    end
endmodule
`default_nettype wire
