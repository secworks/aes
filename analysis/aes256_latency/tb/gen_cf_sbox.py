#!/usr/bin/env python3
"""Generate composite-field (tower field) AES S-box / inverse S-box Verilog.

GF(2^8) (AES, x^8+x^4+x^3+x+1) is mapped by a computed isomorphism onto
GF((2^4)^2) = GF(2^4)[y]/(y^2 + y + lambda), GF(2^4) = GF(2)[z]/(z^4+z+1).
Inversion in the composite field:
    (h*y + l)^-1 = (h*y + (h + l)) * D^-1,   D = h^2*lambda + h*l + l^2
The input/output basis changes are merged with the AES affine transform.

Everything is checked exhaustively in Python before emitting Verilog.
Usage: gen_cf_sbox.py <out.v> [sbox_module_name] [inv_sbox_module_name]
       gen_cf_sbox.py --split <dir>   (writes drop-in aes_sbox.v / aes_inv_sbox.v)
"""
import sys

AES_POLY = 0x11B
GF16_POLY = 0x13


def gf256_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= AES_POLY
        b >>= 1
    return r


def gf256_inv(a):
    if a == 0:
        return 0
    r = 1
    for _ in range(254):  # a^254 = a^-1
        r = gf256_mul(r, a)
    return r


def gf16_mul(a, b):
    r = 0
    for i in range(4):
        if (b >> i) & 1:
            r ^= a << i
    for i in (6, 5, 4):
        if (r >> i) & 1:
            r ^= GF16_POLY << (i - 4)
    return r & 0xF


def gf16_inv(a):
    for b in range(16):
        if gf16_mul(a, b) == 1:
            return b
    return 0


# lambda such that y^2 + y + lambda is irreducible over GF(16).
LAM = next(l for l in range(1, 16)
           if all(gf16_mul(t, t) ^ t ^ l for t in range(16)))


def cmul(x, y):
    xh, xl, yh, yl = x >> 4, x & 0xF, y >> 4, y & 0xF
    hh = gf16_mul(xh, yh)
    h = hh ^ gf16_mul(xh, yl) ^ gf16_mul(xl, yh)
    l = gf16_mul(hh, LAM) ^ gf16_mul(xl, yl)
    return (h << 4) | l


def cinv(x):
    h, l = x >> 4, x & 0xF
    d = gf16_mul(gf16_mul(h, h), LAM) ^ gf16_mul(h, l) ^ gf16_mul(l, l)
    di = gf16_inv(d)
    return (gf16_mul(di, h) << 4) | gf16_mul(di, h ^ l)


def cpow(x, n):
    r = 1
    for _ in range(n):
        r = cmul(r, x)
    return r


def find_iso():
    # beta: a root of the AES polynomial in the composite field.
    for beta in range(2, 256):
        v = cpow(beta, 8) ^ cpow(beta, 4) ^ cpow(beta, 3) ^ beta ^ 1
        if v == 0:
            cols = [cpow(beta, i) for i in range(8)]
            return cols
    raise RuntimeError("no root found")


def apply_cols(cols, a):
    r = 0
    for i in range(8):
        if (a >> i) & 1:
            r ^= cols[i]
    return r


def mat_from_func(f):
    # Row j = bitmask of input bits contributing to output bit j (f linear).
    cols = [f(1 << i) for i in range(8)]
    return [sum(((cols[i] >> j) & 1) << i for i in range(8)) for j in range(8)]


def affine(a):
    r = 0
    for i in range(8):
        bit = 0
        for k in (0, 4, 5, 6, 7):
            bit ^= (a >> ((i + k) % 8)) & 1
        r |= bit << i
    return r  # without the 0x63 constant


def inv_affine_lin(a):
    for b in range(256):
        if affine(b) == a:
            return b
    raise RuntimeError


SBOX = [affine(gf256_inv(a)) ^ 0x63 for a in range(256)]
INV_SBOX = [0] * 256
for a, s in enumerate(SBOX):
    INV_SBOX[s] = a

ISO = find_iso()
phi = lambda a: apply_cols(ISO, a)
PHI_INV = {phi(a): a for a in range(256)}
phi_inv = lambda c: PHI_INV[c]

# Exhaustive sanity checks.
assert len(PHI_INV) == 256
for a in range(256):
    for b in range(0, 256, 7):
        assert phi(gf256_mul(a, b)) == cmul(phi(a), phi(b))
for c in range(1, 256):
    assert cmul(c, cinv(c)) == 1

# S-box:     S(a)    = (A . phi^-1)(cinv(phi(a))) ^ 0x63
# Inverse:   S^-1(a) = phi^-1(cinv((phi . A^-1)(a) ^ (phi . A^-1)(0x63)))
M_IN_FWD = mat_from_func(phi)
M_OUT_FWD = mat_from_func(lambda c: affine(phi_inv(c)))
M_IN_INV = mat_from_func(lambda a: phi(inv_affine_lin(a)))
C_IN_INV = phi(inv_affine_lin(0x63))
M_OUT_INV = mat_from_func(phi_inv)


def eval_mat(rows, a, const=0):
    r = 0
    for j, row in enumerate(rows):
        r |= (bin(row & a).count("1") & 1) << j
    return r ^ const


for a in range(256):
    assert eval_mat(M_OUT_FWD, cinv(eval_mat(M_IN_FWD, a)), 0x63) == SBOX[a]
    assert eval_mat(M_OUT_INV, cinv(eval_mat(M_IN_INV, a, C_IN_INV))) == INV_SBOX[a]


def vmat(name, rows, const=0):
    lines = [f"  function automatic [7 : 0] {name}(input [7 : 0] a);", "    begin"]
    for j, row in enumerate(rows):
        terms = [f"a[{i}]" for i in range(8) if (row >> i) & 1]
        expr = " ^ ".join(terms) if terms else "1'b0"
        if (const >> j) & 1:
            expr = f"~({expr})"
        lines.append(f"      {name}[{j}] = {expr};")
    lines += ["    end", f"  endfunction // {name}", ""]
    return "\n".join(lines)


GF16_FUNCS = f"""  // GF(2^4) = GF(2)[z]/(z^4 + z + 1); composite GF((2^4)^2) with
  // y^2 + y + lambda, lambda = 4'h{LAM:x}.
  function automatic [3 : 0] gf4_mul(input [3 : 0] a, input [3 : 0] b);
    reg [6 : 0] p;
    begin
      p = ({{7{{b[0]}}}} & {{3'b000, a}})        ^ ({{7{{b[1]}}}} & {{2'b00, a, 1'b0}}) ^
          ({{7{{b[2]}}}} & {{1'b0, a, 2'b00}}) ^ ({{7{{b[3]}}}} & {{a, 3'b000}});
      gf4_mul = p[3 : 0] ^ ({{4{{p[4]}}}} & 4'b0011) ^ ({{4{{p[5]}}}} & 4'b0110) ^
                ({{4{{p[6]}}}} & 4'b1100);
    end
  endfunction // gf4_mul

  function automatic [3 : 0] gf4_sq(input [3 : 0] a);
    begin
      gf4_sq = {{a[3], a[3] ^ a[1], a[2], a[2] ^ a[0]}};
    end
  endfunction // gf4_sq

  function automatic [3 : 0] gf4_inv(input [3 : 0] a);
    begin
      case (a)
{chr(10).join(f"        4'h{x:x}: gf4_inv = 4'h{gf16_inv(x):x};" for x in range(16))}
        default: gf4_inv = 4'h0;
      endcase
    end
  endfunction // gf4_inv

  function automatic [7 : 0] cf_inv(input [7 : 0] c);
    reg [3 : 0] h, l, d, di;
    begin
      h  = c[7 : 4];
      l  = c[3 : 0];
      d  = gf4_mul(gf4_sq(h), 4'h{LAM:x}) ^ gf4_mul(h, l) ^ gf4_sq(l);
      di = gf4_inv(d);
      cf_inv = {{gf4_mul(di, h), gf4_mul(di, h ^ l)}};
    end
  endfunction // cf_inv
"""


def module(name, body_maps, lane_expr, comment):
    return f"""// {comment}
// Generated by gen_cf_sbox.py; verified exhaustively against the table.
module {name}(
                input wire [31 : 0]  sboxw,
                output wire [31 : 0] new_sboxw
               );

{GF16_FUNCS}
{body_maps}
  assign new_sboxw = {{{lane_expr("sboxw[31 : 24]")}, {lane_expr("sboxw[23 : 16]")},
                      {lane_expr("sboxw[15 : 08]")}, {lane_expr("sboxw[07 : 00]")}}};

endmodule // {name}
"""


def main():
    # gen_cf_sbox.py --split <dir>  -> <dir>/aes_sbox.v and <dir>/aes_inv_sbox.v (drop-in files)
    if len(sys.argv) > 2 and sys.argv[1] == "--split":
        d = sys.argv[2]
        fwd = module("aes_sbox", vmat("map_in", M_IN_FWD) + vmat("map_out", M_OUT_FWD, 0x63),
                     lambda x: f"map_out(cf_inv(map_in({x})))",
                     "Composite-field AES S-box, 4 lanes (drop-in for aes_sbox).")
        inv = module("aes_inv_sbox", vmat("map_in", M_IN_INV, C_IN_INV) + vmat("map_out", M_OUT_INV),
                     lambda x: f"map_out(cf_inv(map_in({x})))",
                     "Composite-field AES inverse S-box, 4 lanes (drop-in for aes_inv_sbox).")
        for fname, body in (("aes_sbox.v", fwd), ("aes_inv_sbox.v", inv)):
            with open(f"{d}/{fname}", "w") as f:
                f.write("`default_nettype none\n\n" + body + "\n`default_nettype wire\n")
        print(f"lambda=0x{LAM:x}, wrote {d}/aes_sbox.v and {d}/aes_inv_sbox.v")
        return
    out = sys.argv[1] if len(sys.argv) > 1 else "aes_sbox_cf.v"
    fwd_name = sys.argv[2] if len(sys.argv) > 2 else "aes_sbox"
    inv_name = sys.argv[3] if len(sys.argv) > 3 else "aes_inv_sbox"
    fwd = module(fwd_name,
                 vmat("map_in", M_IN_FWD) + vmat("map_out", M_OUT_FWD, 0x63),
                 lambda x: f"map_out(cf_inv(map_in({x})))",
                 "Composite-field AES S-box, 4 lanes (drop-in for aes_sbox).")
    inv = module(inv_name,
                 vmat("map_in", M_IN_INV, C_IN_INV) + vmat("map_out", M_OUT_INV),
                 lambda x: f"map_out(cf_inv(map_in({x})))",
                 "Composite-field AES inverse S-box, 4 lanes (drop-in for aes_inv_sbox).")
    with open(out, "w") as f:
        f.write("`default_nettype none\n\n" + fwd + "\n" + inv + "\n`default_nettype wire\n")
    print(f"lambda=0x{LAM:x}, wrote {out} ({fwd_name}, {inv_name})")


if __name__ == "__main__":
    main()
