# Key agreement (ECDH, X25519, X448): algorithm analysis

Companion of `ecdhe_feature_plan.md`. It explains why the programs of the engine are what they are, with the numbers that the model and the
RTL test measured. Sources: NIST SP 800-56A Rev. 3 (5.6.2.3.3 full public key validation, 5.7.1.2 ECC CDH primitive), RFC 7748 (X25519 and
X448, sections 5 and 6), RFC 8446 section 7.4.2 (all-zero shared secret), RFC 5903 (the NIST curves in key exchange), Renes, Costello and Batina
2016 (complete addition formulas, already used by the signature programs), Coron 1999 (scalar blinding, already used by `smul_secret`).
The standards texts are not stored in the repository; the values of RFC 7748 were typed from the RFC and confirmed against OpenSSL 3.6
(`kex_ref.py` self test), and every ECDH value is computed by OpenSSL, not by the model.

## 1. What "ECDHE" needs from the hardware

| Step of the protocol | Done by | In this IP |
|---|---|---|
| Fresh key pair for the session (ephemeral) | Software gives a new random `d`; the IP computes `Q = d G` | Key generation of the curve (operation 0) for P-256, P-384, P-521, secp256k1; for X25519 and X448 the public key is `X(d, base)`: the key-agreement operation with the base point `u = 9` (X25519) or `u = 5` (X448) |
| Shared secret from the peer's public key | The IP | Key-agreement operation (`dsig_op.op` = 3) |
| Signature of the handshake transcript (ECDHE_ECDSA) | The IP | Signing operation (existing) |
| Key derivation (HKDF) | Software, on the shared hash engine of the SoC | Not in this IP |

So "ephemeral" is a property of how software uses `d`; the hardware needs one new operation. The IP does not keep `d` between
operations (the key store is cleared at the end of every operation, REQ-SEC-005), which is also why an IP-internal ephemeral key
(plan phase C) needs a slot of its own and is not part of this version.

## 2. ECDH on prime-order Weierstrass curves (P-256, P-384, P-521, secp256k1)

Primitive (SP 800-56A 5.7.1.2): `Z = x(h d Q)` with the cofactor `h` = 1 for all four curves, so `Z = x(d Q)`, written as a big-endian
string of `ceil(log2 p / 8)` bytes (32, 48, 66, 32). The engine program `prog_ecdh`:

1. `d` is read from the key store; `1 <= d <= n - 1` is checked, otherwise error BADKEY (as for ECDSA signing).
2. The peer point `Q = (x, y)` is read from the public-key area of the buffer (uncompressed, `x` then `y`, big endian). It is validated as a
   full public key: `x < p` and `y < p`; `y^2 = x^3 + a x + b (mod p)`. Failure is BADPT. The point at infinity cannot be encoded in
   affine form. Because `h` = 1 every point of the curve has order `n`, so the check `n Q = O` of 5.6.2.3.3 is implied.
3. `d Q` by the scalar multiplication loop of the engine (`smul_secret`): a fixed number of iterations, each a doubling and an addition,
   with the addition result kept or dropped by a register move, so the instruction stream does not depend on `d`.
4. `x = X / Z` by one power `Z^(p-2)` and one multiplication. `Z` is never 0: `d` is in `1..n-1` and `Q` has order `n`.
5. `x` is written to the result area.

Why the validation is not optional. The complete addition formulas do not use the curve parameter `b`; a point that lies on a different
curve with the same `a` and `p` goes through the arithmetic without any error, and the result leaks `d` modulo the small orders of that
curve (the invalid-curve attack of Biehl, Meyer and Mueller). The on-curve check closes it. The same check also makes the scalar blinding
below sound.

Scalar blinding. With `PARA_EN_DPA_EC` 1 the scalar is replaced by `k' = d + r n` with a 48-bit random `r` (Coron). `k' Q = d Q` only if
`n Q = O`, which step 2 guarantees. A program that skipped the validation would silently produce a different result under blinding;
the test runs every vector with and without the masking and requires the same result.

Cost, measured. Model: 24,357 instructions and 8,709 field multiplications for P-256, the same for every key (the constant-time test).
RTL (`PARA_MUL_W` 64): P-256 134,885 cycles, P-384 258,969, P-521 465,386, secp256k1 136,458. An error before the multiplication ends
within 10 to 160 cycles. At 100 MHz: 741 agreements per second for P-256 (requirement of the same order as signing, REQ-PERF-002: at
least 100 per second).

## 3. X25519 and X448

Why a ladder and not the Edwards multiplication of Ed25519. The map between the Edwards form and the Montgomery form is defined only for
points on the curve; X25519 must give an answer for every 32-byte `u`, including values on the twist and values of small order, and the
answer must equal the RFC. Taking the Edwards route would need the recovery of `y` from `u`, which fails for the twist. The Montgomery
ladder works on the `x`-coordinate only, for every `u`, and is the algorithm of the RFC.

RFC 7748 section 5: with `a24` = 121665 (Curve25519) or 39081 (Curve448), state `(x2 : z2)` = infinity, `(x3 : z3) = (u : 1)`; for
`t` from `b - 1` down to 0 (`b` = 255 or 448):

```
swap ^= k_t ; cswap(swap, x2, x3) ; cswap(swap, z2, z3) ; swap = k_t
A = x2 + z2 ; AA = A^2 ; B = x2 - z2 ; BB = B^2 ; E = AA - BB ; C = x3 + z3 ; D = x3 - z3
DA = D A ; CB = C B ; x3 = (DA + CB)^2 ; z3 = x1 (DA - CB)^2 ; x2 = AA BB ; z2 = E (AA + a24 E)
```

then a last conditional swap and `u = x2 z2^(p-2)`. Implementation facts:

- The conditional swap is six register moves (`MOV`, `CMOV`, `CMOV` for two register pairs). There is no branch and no address that depends on a key
  bit. The flag logic `swap = bit xor previous bit` uses `FAND`, `FOR`, `FNOT` (the instruction set has no flag XOR): 4 instructions.
- The bit `k_t` is taken with `BIT` at a fixed index of the register; the scalar register is shifted left by one in each step. The step
  counter is a register decremented with `SUB` and tested with `ISZ`; the loop branch depends on the counter only.
- Per step: 10 multiplications (5 products, 4 squares, one by `a24`) and 18 instructions of arithmetic. Measured: X25519 2,551
  multiplications and 8,707 executed instructions; X448 4,481 and 15,267, the same for every key and every `u`.
  RTL: X25519 46,744 cycles (2.9 times faster than the P-256 agreement), X448 113,922 cycles. A rejected result ends 8 cycles earlier
  (no write of the result).
- Clamping (`k[0] &= 248; k[31] &= 127; k[31] |= 64`, X448 `k[0] &= 252; k[55] |= 128`) uses the clamp constants of Ed25519 and Ed448 that
  the ROM already holds. Clamping clears the low three bits (X448: two), which multiplies by the cofactor: for a `u` in the prime-order
  subgroup the result is in it; for small-order `u` the result is 0.
- `u` is reduced modulo `p` (`RED`); for X25519 bit 255 is masked first. Non-canonical values (`u` + `p`) are therefore accepted as RFC 7748
  requires; vectors cover `5 + p` and a `u` with bit 255 set.
- All-zero output. The values of small order (X25519: `u` = 0, 1, `p - 1` and two of order 8; X448: 0, 1, `p - 1`) and the twist points of small order
  give `z2` = 0 and `u` = 0. RFC 7748 section 6.1 allows the check and RFC 8446 section 7.4.2 requires it in TLS 1.3; the program
  rejects a zero result with BADPT and writes nothing. The check is always on (no parameter): one comparison, and a second build variant would
  double the vectors for no benefit.
- Masking. With `PARA_EN_DPA_EC` 1 both ladder points are multiplied by a random `lambda` (projective randomization, Coron's third
  countermeasure): `(x2 : z2) = (lambda : 0)`, `(x3 : z3) = (lambda u : lambda)`. The ladder is invariant under the scale of the projective
  coordinates because only the ratio `x2 / z2` is used at the end and `x1` stays affine. `lambda` comes from the first `nb` bytes of the random pool; `lambda` = 0
  (probability about 2^-250) makes the result 0 and BADPT, so software retries. Blinding the scalar with a multiple of the group order, as for the Weierstrass
  curves, is not used: it changes the result for twist points and for small-order points, which the RFC fixes.
- Public key. `X(d, 9)` is the key-agreement operation with `u` = 9 (X448: 5), so the same program makes the ephemeral public key. The RFC 7748
  sections 6.1 and 6.2 vectors (Alice and Bob) test both directions.

Why the X-programs are on algorithm index 0 and 3 (decision D1). The Montgomery form is the same curve as the Edwards form of Ed25519 and Ed448: same field,
same clamping constants, `A24` the only new constant. The operation code 3 selects the key agreement for these algorithm indexes, so no
CSR field changes; a build that has `PARA_OP_KEX` bit 0 needs `PARA_EN_ED25519` and `dsig_alg_en` bit 0 enables X25519 as well.

## 4. Where the shared secret goes, and the wipe (decisions D2 and D4)

The shared secret is written to the result area of the buffer, the same place as a signature (D2: result area by default). The
checks of review of this area found (step A0 of the plan):

- The buffer is a RAM (`m_vlsit_sfifo_mem` behind the byte lanes): neither a reset nor the secret clear of the control block (`w_zero`) reaches it.
  A secret that stays there is readable through the window and the AXI4 port while the IP is idle, until it is overwritten.
- A reset therefore cannot wipe it. That is a limit of the RAM, recorded in the specification (section 18) and the reason why a secret-output
  port (`PARA_KEX_SINK`, plan phase A2) is the option for an integrator who needs the secret never to enter the buffer.

What the IP does (D4, as built):

- When the build has a key agreement (`PARA_KEX_WIPE`), the control block remembers the algorithm and the result offset of the last key
  agreement and a "pending" flag, set when the engine is started for it and cleared when the wipe ends.
- The clear command (`dsig_cmd.clr`) with a pending secret first runs a wipe program on the engine (a `WRB` of zero over the result area of the saved
  algorithm: 4 instructions) and then clears as before. The wipe uses the saved offset and algorithm, not the current operation
  fields, so another operation between the agreement and the clear command does not redirect it.
- An abort or an error of the engine also leaves the flag pending (the result may have been written); an abort during the wipe leaves it
  pending; the next clear command wipes again.
- The wipe is not automatic after the result is read, because the IP cannot know when software has read it. Software shall issue the clear command after
  it has taken the shared secret (section 11.2 step added). The clear command is also what clears the result flags, so this is the existing
  sequence.

## 5. Timing

The key agreement adds no datapath: it runs the multiplier, adder and compare of the signature programs, so the critical paths of the
engine do not change. What changes:

- The program ROM grows from 6,379 to 6,947 words of 64 bits (+568, 8.9 percent) and stays under the 8,192 of the 13-bit program counter.
  The ROM words of the key agreement are built only for the algorithms of `PARA_KEX_MASK`, so a build without it is the same logic as before.
  Measured logic depth: `docs/DEPTH.md` (script `env/misc/run_depth.py`).
- The control block adds one decode arm and 23 flip-flops (saved algorithm 4, saved offset 17, two flags), removed by synthesis when `PARA_OP_KEX` is 0 and a three-way choice of the
  operation fields at its outputs.

The timing option of the plan, `PARA_PIPE_ROM`, registers the ROM output. It is the first step if the path program counter -> ROM -> instruction register
fails in a technology; it costs one cycle per instruction fetch and does not change results. See `ecdhe_feature_plan.md` section 3 for the ladder
of options and the rules T1 to T4.
