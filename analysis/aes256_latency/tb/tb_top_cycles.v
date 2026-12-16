//======================================================================
// tb_top_cycles.v
// Bus-level latency measurement for the aes.v register interface.
//
// Latency = rising edges from the edge that registers the CTRL write
// (edge 0) until a STATUS read returns ready=1 and valid=1, after
// ready has been observed low (the README's "wait for ready to clear,
// then set" protocol). Also records how many cycles after the CTRL
// write the STATUS register still shows a stale ready=1.
//======================================================================
`timescale 1ns/1ps
`default_nettype none

module tb_top_cycles;
  localparam ADDR_CTRL    = 8'h08;
  localparam ADDR_STATUS  = 8'h09;
  localparam ADDR_CONFIG  = 8'h0a;
  localparam ADDR_KEY0    = 8'h10;
  localparam ADDR_BLOCK0  = 8'h20;
  localparam ADDR_RESULT0 = 8'h30;

  reg           clk = 1'b0;
  reg           reset_n = 1'b0;
  reg           cs = 1'b0;
  reg           we = 1'b0;
  reg  [7 : 0]  address = 8'h0;
  reg  [31 : 0] write_data = 32'h0;
  wire [31 : 0] read_data;

  aes dut(.clk(clk), .reset_n(reset_n), .cs(cs), .we(we),
          .address(address), .write_data(write_data), .read_data(read_data));

  always #5 clk = ~clk;

  integer errors = 0;
  integer tests  = 0;

  // All tasks start and end on a falling edge.
  task write_word(input [7 : 0] a, input [31 : 0] d);
    begin
      cs = 1'b1; we = 1'b1; address = a; write_data = d;
      @(posedge clk);
      @(negedge clk);
      cs = 1'b0; we = 1'b0;
    end
  endtask

  task read_word(input [7 : 0] a, output [31 : 0] d);
    begin
      cs = 1'b1; we = 1'b0; address = a;
      #1 d = read_data;
      @(posedge clk);
      @(negedge clk);
      cs = 1'b0;
    end
  endtask

  // Issue a CTRL write and poll STATUS every cycle (combinational read).
  task ctrl_and_wait(input [31 : 0] ctrl, input need_valid,
                     output integer lat, output integer stale);
    reg seen_low;
    reg [31 : 0] st;
    begin
      cs = 1'b1; we = 1'b1; address = ADDR_CTRL; write_data = ctrl;
      @(posedge clk);                 // edge 0: CTRL write registered
      lat = 0; stale = 0; seen_low = 1'b0;
      @(negedge clk);
      we = 1'b0; address = ADDR_STATUS;
      forever
        begin
          #1 st = read_data;
          if (!st[0])
            seen_low = 1'b1;
          else if (!seen_low)
            stale = stale + 1;
          if (seen_low && st[0] && (!need_valid || st[1]))
            disable ctrl_and_wait;
          @(posedge clk); lat = lat + 1; @(negedge clk);
        end
    end
  endtask

  task run_case(input [255 : 0] key, input kl, input ed,
                input [127 : 0] blk, input [127 : 0] expected,
                output integer lat_init, output integer lat_blk, output integer stale_blk);
    integer i, st_i;
    reg [31 : 0] d;
    reg [127 : 0] res;
    begin
      for (i = 0 ; i < 8 ; i = i + 1)
        write_word(ADDR_KEY0 + i, key[(7 - i) * 32 +: 32]);
      write_word(ADDR_CONFIG, {30'h0, kl, ed});
      ctrl_and_wait(32'h1, 1'b0, lat_init, st_i);
      cs = 1'b0;
      @(negedge clk);
      for (i = 0 ; i < 4 ; i = i + 1)
        write_word(ADDR_BLOCK0 + i, blk[(3 - i) * 32 +: 32]);
      ctrl_and_wait(32'h2, 1'b1, lat_blk, stale_blk);
      cs = 1'b0;
      @(negedge clk);
      for (i = 0 ; i < 4 ; i = i + 1)
        begin
          read_word(ADDR_RESULT0 + i, d);
          res[(3 - i) * 32 +: 32] = d;
        end
      tests = tests + 1;
      if (res !== expected)
        begin
          errors = errors + 1;
          $display("*** ERROR: keylen=%0d encdec=%0d got %032x expected %032x", kl, ed, res, expected);
        end
    end
  endtask

  initial
    begin : main
      integer li, lb, sb;
      reset_n = 1'b0;
      repeat (3) @(posedge clk);
      @(negedge clk);
      reset_n = 1'b1;
      @(negedge clk);

      run_case(256'h603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4, 1'b1, 1'b1,
               128'h6bc1bee22e409f96e93d7e117393172a, 128'hf3eed1bdb5d2a03c064b5a7e3db181f8, li, lb, sb);
      $display("TOP AES256 ENC: key_init=%0d block=%0d stale_status_cycles=%0d", li, lb, sb);
      run_case(256'h603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4, 1'b1, 1'b0,
               128'hf3eed1bdb5d2a03c064b5a7e3db181f8, 128'h6bc1bee22e409f96e93d7e117393172a, li, lb, sb);
      $display("TOP AES256 DEC: key_init=%0d block=%0d stale_status_cycles=%0d", li, lb, sb);
      run_case(256'h000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f, 1'b1, 1'b1,
               128'h00112233445566778899aabbccddeeff, 128'h8ea2b7ca516745bfeafc49904b496089, li, lb, sb);
      run_case(256'h000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f, 1'b1, 1'b0,
               128'h8ea2b7ca516745bfeafc49904b496089, 128'h00112233445566778899aabbccddeeff, li, lb, sb);
      run_case(256'h2b7e151628aed2a6abf7158809cf4f3c00000000000000000000000000000000, 1'b0, 1'b1,
               128'h6bc1bee22e409f96e93d7e117393172a, 128'h3ad77bb40d7a3660a89ecaf32466ef97, li, lb, sb);
      $display("TOP AES128 ENC: key_init=%0d block=%0d stale_status_cycles=%0d", li, lb, sb);
      run_case(256'h2b7e151628aed2a6abf7158809cf4f3c00000000000000000000000000000000, 1'b0, 1'b0,
               128'h3ad77bb40d7a3660a89ecaf32466ef97, 128'h6bc1bee22e409f96e93d7e117393172a, li, lb, sb);

      if (errors == 0)
        $display("TOPRESULT PASS tests=%0d", tests);
      else
        $display("TOPRESULT FAIL tests=%0d errors=%0d", tests, errors);
      $finish;
    end

  initial
    begin
      #2000000;
      $display("TOPRESULT FAIL watchdog");
      $finish;
    end
endmodule
`default_nettype wire
