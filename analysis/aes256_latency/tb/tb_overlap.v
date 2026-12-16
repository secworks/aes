// tb_overlap.v: init, then an encrypt next d cycles later, while the key
// schedule may still be running; random AES-128/256 vectors, each followed
// by a decrypt of the result (which must wait for the key schedule).
// Phase 1: d = 1, measures the latency from the init edge to ready+valid.
// Phase 2: d = 1..16 (sweeps every start point during and after key
//          expansion), correctness only.
`timescale 1ns/1ps
`default_nettype none
module tb_overlap;
  parameter NVEC = 300;
  reg clk = 1'b0, reset_n = 1'b0, encdec = 1'b1, init = 1'b0, next = 1'b0, keylen = 1'b0;
  reg [255 : 0] key = 256'h0;
  reg [127 : 0] block = 128'h0;
  wire ready, result_valid;
  wire [127 : 0] result;
  aes_core dut(.clk(clk), .reset_n(reset_n), .encdec(encdec), .init(init), .next(next),
               .ready(ready), .key(key), .keylen(keylen), .block(block),
               .result(result), .result_valid(result_valid));
  always #5 clk = ~clk;
  reg [515 : 0] vec [0 : NVEC - 1];
  integer i, lat, errors = 0, tests = 0, lmin [0:1], lmax [0:1];

  // init on edge 0, encrypt next sampled on edge d, then decrypt.
  task run_vec(input integer idx, input integer d, input integer measure);
    integer k;
    begin
      keylen = vec[idx][512]; key = vec[idx][511:256]; block = vec[idx][255:128]; encdec = 1'b1;
      init = 1'b1;
      @(posedge clk); lat = 0;                  // edge 0 samples init
      @(negedge clk); init = 1'b0;
      for (k = 1 ; k < d ; k = k + 1) begin @(posedge clk); lat = lat + 1; @(negedge clk); end
      next = 1'b1;                              // sampled at edge d
      @(posedge clk); lat = lat + 1;
      @(negedge clk); next = 1'b0;
      while (!(ready && result_valid)) begin @(posedge clk); lat = lat + 1; @(negedge clk); end
      tests = tests + 1;
      if (result !== vec[idx][127:0]) begin
        errors = errors + 1;
        $display("*** ERROR enc vec %0d d=%0d keylen=%0d got %032x exp %032x",
                 idx, d, keylen, result, vec[idx][127:0]);
      end
      if (measure) begin
        if (lat < lmin[keylen]) lmin[keylen] = lat;
        if (lat > lmax[keylen]) lmax[keylen] = lat;
      end
      encdec = 1'b0; block = vec[idx][127:0]; next = 1'b1;
      @(posedge clk); @(negedge clk); next = 1'b0;
      while (!(ready && result_valid)) begin @(posedge clk); @(negedge clk); end
      tests = tests + 1;
      if (result !== vec[idx][255:128]) begin
        errors = errors + 1;
        $display("*** ERROR dec vec %0d d=%0d", idx, d);
      end
    end
  endtask

  initial begin
    $readmemh("vectors.hex", vec);
    lmin[0] = 999; lmin[1] = 999; lmax[0] = 0; lmax[1] = 0;
    repeat (3) @(posedge clk); @(negedge clk); reset_n = 1'b1; @(negedge clk);
    for (i = 0 ; i < NVEC ; i = i + 1)
      run_vec(i, 1, 1);
    for (i = 0 ; i < NVEC ; i = i + 1)
      run_vec(i, 1 + (i % 16), 0);
    $display("OVERLAP init->enc result latency (next 1 cycle after init): AES128=%0d..%0d AES256=%0d..%0d",
             lmin[0], lmax[0], lmin[1], lmax[1]);
    if (errors == 0) $display("OVERLAPRESULT PASS tests=%0d (enc+dec, next 1..16 cycles after init)", tests);
    else $display("OVERLAPRESULT FAIL errors=%0d of %0d", errors, tests);
    $finish;
  end
endmodule
`default_nettype wire
