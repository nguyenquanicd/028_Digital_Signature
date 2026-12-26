# Injected faults for the tests written for code coverage

`verification/env/misc/run_mutants.py M25 ... M82`: each fault is put into a copy of the RTL; its test must fail. Runs of 2026-12-23, 2026-12-24 and 2026-12-26.

| Fault | File | Test | Result | First failing check |
|---|---|---|---|---|
| M25 | m_vlsit_dsig_rng.sv | rng_drbg/abort | caught | FAIL: request 0: stop in a state: idle, no request, pool 0 |
| M26 | m_vlsit_dsig_key.sv | key_rng/r | caught | FAIL: clear right after the start: no done, no request (time 133426000) |
| M27 | m_vlsit_dsig_ec.sv | isa_ec/r | caught | FAIL program 0: no activity after a stop |
| M28 | m_vlsit_dsig_lat.sv | lat/abort | caught | ALG 15: err 0 flags 0 activity 0 (algorithm 15 not refused) |
| M29 | m_vlsit_dsig_hbs.sv | hbs/abort | caught | ALG 15: err 0 flags 0 activity 1 (algorithm 15 not refused) |
| M30 | m_vlsit_dsig_hbs.sv | hbs/place | caught | VEC 0 FAIL cycles=2200074 |
| M31 | m_vlsit_dsig_lat.sv | lat/place | caught | VEC 0 FAIL cycles=937929 vas=0 clear=32769 |
| M32 | m_vlsit_dsig_ctl.sv | p1sets/v | caught | CHECK FAIL @554496000 [TEST-010 ERR-006 DEC-060 region lengths of every hash-based parameter set]: no error fl |
| M33 | m_vlsit_dsig_hseq.sv | hash_ext/r | caught | FAIL: digest equal to hashlib, unused bytes 0 (time 150356000) |
| M34 | m_vlsit_dsig_bwr.sv | helpers/s5 | caught | FAIL: writer changes exactly the addressed bytes (time 916000) |
| M35 | m_vlsit_dsig_harb.sv | helpers/s5 | caught | FAIL: grant (time 268496000) |
| M36 | m_vlsit_dsig_ctl.sv | top_cfg/s1 | caught | FAIL: operation counter stops at its maximum (time 8998226000) |
| M37 | m_vlsit_dsig_axi.sv | axi_wide/r | caught | FAIL: read: data of the beat (time 2206000) |
| M38 | m_vlsit_dsig_ctl.sv | top_rev/t8 | caught |   REQUIRE FAIL: idle and not busy in reset |
| M39 | csr/m_vlsit_csr_dsig.sv | csr/s1 | caught | FAIL read data: register 0 offset 0000 (time 14396000) |
| M40 | csr/m_vlsit_csr_dsig.sv | csr/s1 | caught | FAIL hardware set wins over a software clear of the same cycle: register 27 offset 0078 (time 593910000) |
| M41 | m_vlsit_dsig_ctl.sv | top_if/s1 | caught | FAIL: message outside the buffer: one length or region flag, r 00000001 (time 1498496000) |
| M42 | m_vlsit_dsig_ctl.sv | top_if/s1 | caught | FAIL: held value kept after the lock, r 000038ce (time 34854896000) |
| M43 | m_vlsit_dsig_mmul.sv | mmul/r | caught | FAIL vector 133: r fe0001fffdfe0dfd expected ffff0000fffe0001, 10 cycles (expected 10) |
| M44 | m_vlsit_dsig_hfeed.sv | hfeed_wide/r | caught | FAIL vec 130 mode 11 outlen 64 hl 255 ta 74433 tl 792 ta2 407015 tl2 2699 |
| M45 | m_vlsit_dsig_hbs.sv | isa_hbs/r | caught | FAIL program 0: register 2 |
| M46 | m_vlsit_dsig_lat.sv | isa_lat/r | caught | FAIL program 8: register 2 |
| M47 | m_vlsit_dsig_ec.sv | isa_ec/r | caught | FAIL program 0: register 7 |
| M48 | m_vlsit_dsig_ec.sv | isa_ec/r | caught | FAIL program 4: flags |
| M49 | m_vlsit_dsig_lat.sv | isa_lat/r | caught | FAIL program 0: illegal state goes to idle in one cycle |
| M50 | m_vlsit_dsig_axi.sv | axi/r | caught | FAIL: read: data of the beat (time 2206000) |
| M51 | m_vlsit_dsig_ctl.sv | top_rev/t7 | caught | CONTROL FAIL: clear finished |
| M52 | m_vlsit_dsig_top.sv | top_if/s1 | caught | FAIL: strobe low with i_slverr_en 0: whole-word write, r 00000000 (time 35842726000) |
| M53 | m_vlsit_dsig_ec.sv | isa_ec/pb18 | caught | FAIL program 5: buffer |
| M54 | m_vlsit_dsig_ctl.sv | top_rev/t10 | caught | REQUIRE FAIL: clear in the middle of an agreement: secret wiped when busy falls |
| M55 | m_vlsit_dsig_ctl.sv | top_rev/t10 | caught | REQUIRE FAIL: clear in the middle of an agreement: secret wiped when busy falls |
| M56 | m_vlsit_dsig_ctl.sv | top_rev/t10 | caught | REQUIRE FAIL: the cleared operation gives no done event |
| M57 | m_vlsit_dsig_ctl.sv | top_rev/t11 | caught | REQUIRE FAIL: ERR-007: dsig_irq_raw.err is set, no other event |
| M58 | m_vlsit_dsig_rst.sv | top_rev/t12 | caught | REQUIRE FAIL: core reset is released with the core clock |
| M59 | m_vlsit_dsig_rst.sv | top_rev/t12 | caught | REQUIRE FAIL: AXI and APB accesses right after the release are answered |
| M60 | m_vlsit_dsig_rst.sv | top_rev/t12 | caught | REQUIRE FAIL: AXI and APB accesses right after the release are answered |
| M61 | m_vlsit_dsig_axi.sv | axi_aw32/r | caught | FAIL: write: bresp |
| M62 | m_vlsit_dsig_axi.sv | axi_aw32/r | caught | FAIL: read: rresp |
| M63 | m_vlsit_dsig_buf.sv | top_rev_nowin/t13 | caught | REQUIRE FAIL: a window write does not change the buffer |
| M64 | m_vlsit_dsig_buf.sv | top_rev_nowin/t13 | caught | REQUIRE FAIL: a window read gives 0 |
| M65 | m_vlsit_dsig_buf.sv | top_rev_nowin/t13 | caught | REQUIRE FAIL: the window address ignores a write |
| M66 | m_vlsit_dsig_axi.sv | axi/r | caught | FAIL: buffer content equals the shadow after the whole test (time 118556000) |
| M67 | m_vlsit_dsig_axi.sv | axi/r | caught | FAIL: burst length mismatch: SLVERR (time 108766000) |
| M68 | m_vlsit_dsig_axi.sv | axi/r | caught | FAIL: burst length mismatch: SLVERR (time 103016000) |
| M69 | m_vlsit_dsig_axi.sv | axi/r | caught | FAIL: write: bresp (time 97786000) |
| M70 | m_vlsit_dsig_axi.sv | axi/r | caught | FAIL: read: rresp (time 97816000) |
| M71 | m_vlsit_dsig_buf.sv | axi/r | caught | FAIL: buffer content equals the shadow after the whole test (time 140116000) |
| M72 | m_vlsit_dsig_top.sv | top_rev/t14 | caught | REQUIRE FAIL: every AXI beat is in the buffer |
| M73 | m_vlsit_dsig_ctl.sv | top_rev/t16 | caught | REQUIRE FAIL: and is not taken later |
| M74 | m_vlsit_dsig_ctl.sv | top_rev/t16 | caught | REQUIRE FAIL: the start is refused with busycmd |
| M75 | m_vlsit_dsig_ctl.sv | top_rev/t15 | caught | REQUIRE FAIL: signing in the prehash form gives opuns |
| M76 | m_vlsit_dsig_ctl.sv | top_rev/t15 | caught | CONTROL FAIL: key generation has no message and works with either form |
| M77 | m_vlsit_dsig_top.sv | top_rev_ed/t17 | caught | REQUIRE FAIL: only the SHA-512 core is built |
| M78 | m_vlsit_dsig_axi.sv | axi/r | caught | FAIL: write: bresp (time 123146000) |
| M79 | m_vlsit_dsig_axi.sv | axi/r | caught | FAIL: read: rresp (time 123206000) |
| M80 | m_vlsit_dsig_axi.sv | axi/r | caught | FAIL: read: rresp (time 122826000) |
| M81 | m_vlsit_dsig_axi.sv | axi/r | caught | FAIL: write: bresp (time 586000) |
| M82 | m_vlsit_dsig_top.sv | top_rev/t18 | caught | REQUIRE FAIL: a non-secure read gives SLVERR and zero data |

58 of 58 caught. M78 to M82 concern the protection check of the AXI4 port (DEC-077); M78 and M79 restore the RTL without the check on one channel. M66 to M77 put single faults into the corrections of PB-12 to PB-15, F-07 and of a start with a clear. Two first forms were not caught: M67 (a late WLAST without an error) needs a burst of AWLEN + 257 beats, which `tb_axi` now has; M72 (AXI4 before the window in the buffer) has no effect on any output, because `WREADY` is 0 in the cycle of a window write, and was replaced by a missing ready connection in the top. M10 of the earlier list was adapted to the new RTL and is caught. M58 to M65 put single faults into the corrections of F-01, PB-11 and F-02. The first form of M64 (window read event not masked) was not caught and was replaced: with the window address held at 0 this event has no effect on any output. M54 to M57 put single faults into the corrections of PB-07 and PB-08. M51 to M53 are the RTL before the corrections of PB-16 to PB-18; M25 to M50 ran on the RTL before these corrections. The parity test `tb_par` and the illegal state tests inject their faults themselves.
