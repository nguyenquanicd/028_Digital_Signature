# Gate levels of the blocks against the 800 MHz target

Measured on 2026-12-27 with yosys 0.72 on the RTL of commit 95145f2 (`verification/env/misc/run_depth_blocks.py`, default parameters except the key block, which has both key sources). A level is a two-input gate or a multiplexer; the number is the longest path between flip-flops, inputs and outputs of the block.

This is not a timing result: no library, no wires, and word memories cut out, so a path through a memory is missing.

Two recipes are used. The area recipe turns fast adders into ripple chains (a 64-bit adder has 115 levels with it and 22 with the delay recipe), so it overstates arithmetic paths. The delay recipe keeps fast adders but restructures other logic less. The lower value is the better estimate of what a synthesis tool can reach.

| Block | Area recipe | Delay recipe | Lower value |
|---|---:|---:|---:|
| m_vlsit_dsig_harb | 4 | 8 | 4 |
| m_vlsit_sha_keccak (019) | 10 | 11 | 10 |
| m_vlsit_dsig_buf | 14 | 10 | 10 |
| m_vlsit_dsig_rng | not run | 21 | 21 |
| m_vlsit_dsig_key | 26 | 22 | 22 |
| m_vlsit_dsig_axi | 33 | 34 | 33 |
| m_vlsit_sha_core256 (019) | 74 | 41 | 41 |
| m_vlsit_dsig_hfeed | 42 | 54 | 42 |
| m_vlsit_sha_core512 (019) | 138 | 49 | 49 |
| m_vlsit_dsig_ctl | 69 | 70 | 69 |
| m_vlsit_dsig_hbs | 113 | did not finish | 113 |
| m_vlsit_dsig_lat, `PARA_PIPE` 0 (RTL of 95145f2) | 236 | 157 | 157 |
| m_vlsit_dsig_lat, `PARA_PIPE` 1 (working tree of 2026-12-27) | 91 | 20 | 20 |
| m_vlsit_dsig_csadd (new, `PARA_PIPE` 1) | 63 | 19 | 19 |
| m_vlsit_dsig_ppa, `PARA_XW` 64 (new, `PARA_PIPE` 1) | 19 | 17 | 17 |
| m_vlsit_dsig_mmulp, `PARA_MUL_W` 32, 64 and 128 (new, `PARA_PIPE` 1) | 64 (width 64) | 20, 20, 20 | 20 |
| m_vlsit_dsig_ecp, without the multiplier and the hash feeder (new, `PARA_PIPE` 1) | 64 | 20 | 20 |

With `PARA_PIPE` 1 the area recipe still gives 91 levels, because it builds the 32-bit adders and the final adder of the multiplier as ripple chains. The value 20 therefore needs a synthesis tool that builds fast adders. The word memory of the lattice engine is cut out as before: its read address comes straight from a register, its write port from registers through a few gates, and its read data goes to a second register, so the memory macro has a cycle of its own.

No number: `m_vlsit_dsig_mmul` (yosys did not finish in 15 minutes) and `m_vlsit_dsig_ec`, which contains it; `m_vlsit_dsig_hseq` (the built-in reader does not accept its syntax, and a run with the slang reader did not finish); the CSR (the run failed at elaboration).

The cores of 019 are those that this IP was tested with, not the current working tree of 019. `docs/DEPTH.md` gives 75 to 77 levels for the control block, because it uses another synthesis script.
