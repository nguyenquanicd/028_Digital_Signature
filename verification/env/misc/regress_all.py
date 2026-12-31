"""Full regression of the digital signature IP on the current RTL: every test of verification/ in one run, logs at fixed
places, then the requirement coverage matrix (docs/COVERAGE_MATRIX.md) from those logs.

Waves (at most about 12 simulator processes at a time):
  1  phase 1 (CSR, control block, buffer; three builds), hash stack, AXI4, key and random, Hash_DRBG, parameter elaboration
  2  elliptic-curve engine: all sets (with +CT for the constant-time set), then the blinded build
  3  lattice engine (ML-DSA, HashML-DSA), hash-based engine (SLH-DSA, LMS, XMSS, HashSLH-DSA)
  4  top tests
  5  code coverage: every bench of run_codecov.py with the coverage counters, including the tests that exist only there (abort and
     reset sweeps, placed vectors, configuration variants, tb_top_cfg); it uses the vector files that waves 1 to 4 make
Usage: python regress_all.py [wave ...]   (default: 1 2 3 4 5)"""
import os
import subprocess
import sys
import time

V = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')).replace(chr(92), '/')
S = V + '/sim'
PY = sys.executable
ENV0 = dict(os.environ)


def job(name, cmd, env=None):
    e = dict(ENV0)
    e.update(env or {})
    log = open('%s/final_%s.txt' % (S, name), 'w')
    return name, subprocess.Popen(cmd, cwd=V, env=e, stdout=log, stderr=subprocess.STDOUT), log, time.time()


def gen_or_keep(cmd, keep):
    """Run a vector generator; when it fails because the standards text (RFC 8032, RFC 6979) is not installed and the files of
    the earlier run exist, use those files (they were written by the same generator on 2026-11-26)."""
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        if os.path.exists(keep):
            print('NOTE: %s failed (standards text not installed); the files of the earlier run in %s are used' % (os.path.basename(cmd[1]), keep), flush=True)
        else:
            raise SystemExit(r.stderr[-1500:])


def wait(jobs):
    rc = 0
    for name, p, log, t0 in jobs:
        r = p.wait()
        log.close()
        rc |= r
        print('%-14s exit %d  %4.0f s' % (name, r, time.time() - t0), flush=True)
    return rc


def wave1():
    ivl = dict(PATH='C:/Tools/oss-cad-suite/bin;C:/Tools/oss-cad-suite/lib;' + ENV0.get('PATH', ''), TMP='C:/tmp_ivl', TEMP='C:/tmp_ivl')
    os.makedirs('C:/tmp_ivl', exist_ok=True)
    subprocess.run([PY, V + '/models/hash/gen_hfeed_vec.py', S + '/hfeed_final.txt'], check=True)
    subprocess.run([PY, V + '/models/hash/gen_hseq_vec.py', S + '/hseq_final.txt'], check=True)
    subprocess.run([PY, V + '/models/rng/gen_drbg_vec.py', S + '/drbg_vec.txt'], check=True)
    jobs = [job('p1', [PY, 'env/dsig_p1/run_regress.py', '--n', '200', '--seeds', '1,2,3'], ivl),
            # PARA_PIPE 1 (DEC-083): control block, buffer, AXI4 port, key block; APB clock with the ratio 600 MHz to 800 MHz (DEC-085)
            job('p1_pipe', [PY, 'env/dsig_p1/run_regress.py', '--n', '200', '--seeds', '1,2,3', '--pipe'], ivl),
            job('axi_pipe', [PY, 'env/misc/run_unit.py', 'axi'], {'UNIT_TAG': '_pipe', 'UNIT_DEFS': '-DTB_PIPE=1'}),
            job('key_rng_pipe', [PY, 'env/misc/run_unit.py', 'key_rng'], {'UNIT_TAG': '_pipe', 'UNIT_DEFS': '-DTB_PIPE=1'}),
            job('hfeed', [PY, 'env/misc/run_unit.py', 'hfeed', '+VEC=' + S + '/hfeed_final.txt'], {'UNIT_TAG': '_final'}),
            job('hseq', [PY, 'env/misc/run_unit.py', 'hseq', '+VEC=' + S + '/hseq_final.txt'], {'UNIT_TAG': '_final'}),
            # PARA_PIPE 1 (DEC-083): the hash path; +STALL stops the streams in random cycles
            job('hfeedp', [PY, 'env/misc/run_unit.py', 'hfeed', '+VEC=' + S + '/hfeed_final.txt', '+STALL'], {'UNIT_TAG': '_pipe', 'UNIT_DEFS': '-DTB_HPIPE'}),
            job('hseqp', [PY, 'env/misc/run_unit.py', 'hseq', '+VEC=' + S + '/hseq_final.txt'], {'UNIT_TAG': '_pipe', 'UNIT_DEFS': '-DTB_HPIPE'}),
            job('rng_drbgp', [PY, 'env/misc/run_unit.py', 'rng_drbg', '+VEC=' + S + '/drbg_vec.txt'], {'UNIT_TAG': '_pipe', 'UNIT_DEFS': '-DTB_HPIPE'}),
            job('rng_katfailp', [PY, 'env/misc/run_unit.py', 'rng_drbg', '+VEC=' + S + '/drbg_vec.txt', '+KATFAIL'], {'UNIT_TAG': '_katfailp', 'UNIT_DEFS': '-DTB_HPIPE'}),
            job('axi', [PY, 'env/misc/run_unit.py', 'axi'], {'UNIT_TAG': '_final'}),
            job('mul32', [PY, 'env/misc/run_unit.py', 'mul32'], {'UNIT_TAG': '_final'}),
            job('key_rng', [PY, 'env/misc/run_unit.py', 'key_rng'], {'UNIT_TAG': '_final'}),
            job('rng_drbg', [PY, 'env/misc/run_unit.py', 'rng_drbg', '+VEC=' + S + '/drbg_vec.txt'], {'UNIT_TAG': '_final'}),
            job('rng_katfail', [PY, 'env/misc/run_unit.py', 'rng_drbg', '+VEC=' + S + '/drbg_vec.txt', '+KATFAIL'], {'UNIT_TAG': '_katfail'}),
            job('formal', [PY, 'env/misc/run_formal.py']),
            job('sdc', [PY, 'env/misc/check_sdc.py']),
            job('check_csr', [PY, 'env/misc/check_csr.py']),
            job('params', [PY, 'env/misc/run_params.py'])]
    subprocess.run([PY, V + '/models/ec/gen_mmul_vec.py', S + '/mmul_vec.txt'], check=True)
    jobs += [job('mmul%d' % w, [PY, 'env/misc/run_unit.py', 'mmul', '+VEC=' + S + '/mmul_vec.txt'],
                 {'UNIT_TAG': '_w%d' % w, 'UNIT_DEFS': '-DTB_W=%d' % w}) for w in (32, 64, 128)]
    # PARA_PIPE 1 (DEC-083): the multi-cycle multiplier with the same vectors
    jobs += [job('mmul%d_pipe' % w, [PY, 'env/misc/run_unit.py', 'mmul', '+VEC=' + S + '/mmul_vec.txt'],
                 {'UNIT_TAG': '_pw%d' % w, 'UNIT_DEFS': '-DTB_W=%d -DTB_PIPE=1' % w}) for w in (32, 64, 128)]
    return wait(jobs)


def wave2():
    rc = wait([job('ec', [PY, 'env/ec/run_ec.py', 'ed25519', 'ed448', 'edvar', 'det', 'ct', 'p256', 'p384', 'p521', 'k256', 'sha3', 'prehash', 'p384full',
                    'p521full', 'ecdh', 'xdh', 'ctkex'], {'EC_TAG': 'ec_final'})])
    rc |= wait([job('ec_dpa', [PY, 'env/ec/run_ec.py', 'ct', 'det', 'ed25519', 'ed448', 'p256', 'k256', 'ecdh', 'xdh', 'ctkex'],
                    {'EC_TAG': 'ec_final_dpa', 'EC_DPA': '1'})])
    # timing option PARA_PIPE_ROM 1 (DEC-057): the same results, +1 cycle per instruction (check_pipe.py compares with the model)
    rc |= wait([job('ec_pipe', [PY, 'env/ec/run_ec.py', 'ecdh', 'xdh', 'p256', 'ed25519'], {'EC_TAG': 'ec_final_pipe', 'EC_PIPE': '1'})])
    subprocess.run([PY, V + '/env/misc/check_pipe.py'])
    # PARA_PIPE 1 of the elliptic-curve engine (DEC-083): all sets again, then the blinded build and the other multiplier widths.
    # The large sets use the model ppa_model.sv for the array of products; the set quick and the unit tests use the real array.
    rc |= wait([job('ec_mc', [PY, 'env/ec/run_ec.py', 'ed25519', 'ed448', 'edvar', 'det', 'ct', 'p256', 'p384', 'p521', 'k256', 'sha3', 'prehash',
                    'p384full', 'p521full', 'ecdh', 'xdh', 'ctkex'], {'EC_TAG': 'ec_final_mc', 'EC_PIPE': '2', 'EC_FASTMUL': '1'})])
    rc |= wait([job('ec_mc_dpa', [PY, 'env/ec/run_ec.py', 'ct', 'det', 'ed25519', 'ed448', 'p256', 'k256', 'ecdh', 'xdh', 'ctkex'],
                    {'EC_TAG': 'ec_final_mc_dpa', 'EC_PIPE': '2', 'EC_FASTMUL': '1', 'EC_DPA': '1'})])
    rc |= wait([job('ec_mc_w%d' % w, [PY, 'env/ec/run_ec.py', 'quick'], {'EC_TAG': 'ec_final_mc_w%d' % w, 'EC_PIPE': '2', 'EC_MULW': str(w)})
                for w in (32, 64, 128)])
    return rc


def wave3():
    # PARA_PIPE 1 of the lattice engine (DEC-083): the same vectors with the execution in several short cycles
    rc = wait([job('lat_pipe', [PY, 'env/lat/run_lat.py', 'all', 'prehash', 'hedged'], {'UNIT_TAG': '_pipe', 'LAT_SET_TAG': '_pipe', 'UNIT_DEFS': '-DTB_PIPE=1 -DTB_HPIPE'}),
               job('lat_pipe_dpa', [PY, 'env/lat/run_lat.py', 'all', 'prehash'], {'UNIT_TAG': '_pipe_dpa', 'LAT_SET_TAG': '_pipe_dpa', 'UNIT_DEFS': '-DTB_PIPE=1 -DTB_HPIPE -DTB_DPA=1'})])
    rc |= wait([job('hbs_pipe', [PY, 'env/hbs/run_hbs.py', 'slh', 'lms', 'xmss', 'xmssmt', 'xmssmk', 'prehash', 'rfc8554'], {'HBS_PIPE': '1'})])
    return rc | wait([job('lat', [PY, 'env/lat/run_lat.py', 'all', 'prehash', 'hedged'], {'UNIT_TAG': '_final'}),
                 job('hbs', [PY, 'env/hbs/run_hbs.py', 'slh', 'lms', 'xmss', 'xmssmt', 'xmssmk', 'prehash', 'rfc8554'], {'UNIT_TAG': '_final'}),
                 job('lat_dpa', [PY, 'env/lat/run_lat.py', 'all', 'prehash'], {'UNIT_TAG': '_dpa', 'LAT_SET_TAG': '_dpa', 'UNIT_DEFS': '-DTB_DPA=1'})])


def wave4():
    t = 'env/misc/run_unit.py'
    jobs = [('top_ec_quick', [PY, t, 'top_ec', '+VEC=' + S + '/quick.hex', '+NVEC=10'], {'UNIT_TAG': '_fq'}),
            ('top_ec_quick_pipe', [PY, t, 'top_ec', '+VEC=' + S + '/quick.hex', '+NVEC=10'], {'UNIT_TAG': '_fqp', 'UNIT_DEFS': '-DTB_PIPE=2'}),
            ('top_ec_kecdh_pipe', [PY, t, 'top_ec', '+VEC=' + S + '/ecdh.hex', '+NVEC=22'], {'UNIT_TAG': '_fkcp', 'UNIT_DEFS': '-DTB_PIPE=2'}),
            ('top_ec_edvar', [PY, t, 'top_ec', '+VEC=' + S + '/top_edvar.hex', '+NVEC=68'], {'UNIT_TAG': '_fe'}),
            ('top_ec_det', [PY, t, 'top_ec', '+VEC=' + S + '/det.hex', '+NVEC=26'],
                {'UNIT_TAG': '_fd', 'UNIT_DEFS': '-DTB_RNG_SRC=1 -DTB_DPA_EC=1'}),
            ('top_ec_kecdh', [PY, t, 'top_ec', '+VEC=' + S + '/ecdh.hex', '+NVEC=22'], {'UNIT_TAG': '_fkc'}),
            ('top_ec_kxdh', [PY, t, 'top_ec', '+VEC=' + S + '/xdh.hex', '+NVEC=21'], {'UNIT_TAG': '_fkx'}),
            ('top_ec_kecdh_dpa', [PY, t, 'top_ec', '+VEC=' + S + '/ecdh.hex', '+NVEC=22'],
                {'UNIT_TAG': '_fkcd', 'UNIT_DEFS': '-DTB_RNG_SRC=1 -DTB_DPA_EC=1'}),
            ('top_ec_kxdh_dpa', [PY, t, 'top_ec', '+VEC=' + S + '/xdh.hex', '+NVEC=21'],
                {'UNIT_TAG': '_fkxd', 'UNIT_DEFS': '-DTB_RNG_SRC=1 -DTB_DPA_EC=1'}),
            ('top_ec_dpa_ed', [PY, t, 'top_ec', '+VEC=' + S + '/top_edvar.hex', '+NVEC=20'],
                {'UNIT_TAG': '_fde', 'UNIT_DEFS': '-DTB_RNG_SRC=1 -DTB_DPA_EC=1'}),
            ('top_pq_lat', [PY, t, 'top_pq', '+DIR=' + S + '/lat_all', '+KIND=lat', '+NVEC=25'], {'UNIT_TAG': '_fl'}),
            ('top_pq_latpre', [PY, t, 'top_pq', '+DIR=' + S + '/lat_prehash', '+KIND=lat', '+NVEC=16'], {'UNIT_TAG': '_flp'}),
            ('top_pq_lat_pipe', [PY, t, 'top_pq', '+DIR=' + S + '/lat_all', '+KIND=lat', '+NVEC=25'], {'UNIT_TAG': '_flq', 'UNIT_TMO': '12000', 'UNIT_DEFS': '-DTB_PIPE=1'}),
            ('top_pq_hbs', [PY, t, 'top_pq', '+DIR=' + S + '/hbs_quick', '+KIND=hbs', '+NVEC=19'], {'UNIT_TAG': '_fh'}),
            ('top_pq_hbs_pipe', [PY, t, 'top_pq', '+DIR=' + S + '/hbs_quick', '+KIND=hbs', '+NVEC=19'], {'UNIT_TAG': '_fhq', 'UNIT_DEFS': '-DTB_PIPE=1'}),
            ('top_ec_det_pipe', [PY, t, 'top_ec', '+VEC=' + S + '/det.hex', '+NVEC=26'],
                {'UNIT_TAG': '_fdp', 'UNIT_TMO': '12000', 'UNIT_DEFS': '-DTB_PIPE=2 -DTB_RNG_SRC=1 -DTB_DPA_EC=1'}),
            ('top_pq_hbspre', [PY, t, 'top_pq', '+DIR=' + S + '/hbs_prehash', '+KIND=hbs', '+NVEC=12'], {'UNIT_TAG': '_fhp'}),
            ('top_pq_lat_dpa', [PY, t, 'top_pq', '+DIR=' + S + '/lat_all', '+KIND=lat', '+NVEC=25'],
             {'UNIT_TAG': '_fld', 'UNIT_DEFS': '-DTB_DPA_PQ=1'}),
            ('top_ec_prehash', [PY, t, 'top_ec', '+VEC=' + S + '/prehash.hex', '+NVEC=89'], {'UNIT_TAG': '_fph'}),
            ('top_rev_1', [PY, t, 'top_rev', '+T=1'], {'UNIT_TAG': '_fr1'}),
            ('top_rev_2', [PY, t, 'top_rev', '+T=2'], {'UNIT_TAG': '_fr2', 'UNIT_DEFS': '-DCFG_RNG'}),
            ('top_rev_3', [PY, t, 'top_rev', '+T=3'], {'UNIT_TAG': '_fr3'}),
            ('top_rev_4', [PY, t, 'top_rev', '+T=4'], {'UNIT_TAG': '_fr4'}),
            ('top_rev_5', [PY, t, 'top_rev', '+T=5'], {'UNIT_TAG': '_fr5'}),
            ('top_rev_6', [PY, t, 'top_rev'], {'UNIT_TAG': '_fr6', 'UNIT_DEFS': '-DCFG_LAT'}),
            ('top_rev_7', [PY, t, 'top_rev', '+T=7'], {'UNIT_TAG': '_fr7'}),
            ('top_rev_9', [PY, t, 'top_rev', '+T=9'], {'UNIT_TAG': '_fr9'}),
            ('top_rev_9a', [PY, t, 'top_rev', '+T=9'], {'UNIT_TAG': '_fr9a', 'UNIT_DEFS': '-DCFG_ACSR'}),
            ('top_rev_9r', [PY, t, 'top_rev', '+T=9'], {'UNIT_TAG': '_fr9r', 'UNIT_DEFS': '-DCFG_RNG'}),
            ('top_rev_10', [PY, t, 'top_rev', '+T=10'], {'UNIT_TAG': '_fr10'}),
            ('top_rev_10a', [PY, t, 'top_rev', '+T=10'], {'UNIT_TAG': '_fr10a', 'UNIT_DEFS': '-DCFG_ACSR'}),
            ('top_rev_11', [PY, t, 'top_rev', '+T=11'], {'UNIT_TAG': '_fr11'}),
            ('top_rev_12', [PY, t, 'top_rev', '+T=12'], {'UNIT_TAG': '_fr12'}),
            ('top_rev_12a', [PY, t, 'top_rev', '+T=12'], {'UNIT_TAG': '_fr12a', 'UNIT_DEFS': '-DCFG_ACSR'}),
            ('top_rev_13', [PY, t, 'top_rev', '+T=13'], {'UNIT_TAG': '_fr13', 'UNIT_DEFS': '-DCFG_NOWIN'}),
            ('top_rev_14', [PY, t, 'top_rev', '+T=14'], {'UNIT_TAG': '_fr14'}),
            ('top_rev_14a', [PY, t, 'top_rev', '+T=14'], {'UNIT_TAG': '_fr14a', 'UNIT_DEFS': '-DCFG_ACSR'}),
            ('top_rev_15', [PY, t, 'top_rev', '+T=15'], {'UNIT_TAG': '_fr15'}),
            ('top_rev_16', [PY, t, 'top_rev', '+T=16'], {'UNIT_TAG': '_fr16'}),
            ('top_rev_16a', [PY, t, 'top_rev', '+T=16'], {'UNIT_TAG': '_fr16a', 'UNIT_DEFS': '-DCFG_ACSR'}),
            ('top_rev_17', [PY, t, 'top_rev', '+T=17'], {'UNIT_TAG': '_fr17', 'UNIT_DEFS': '-DCFG_ED'}),
            ('top_rev_18', [PY, t, 'top_rev', '+T=18'], {'UNIT_TAG': '_fr18'}),
            ('top_rev_18a', [PY, t, 'top_rev', '+T=18'], {'UNIT_TAG': '_fr18a', 'UNIT_DEFS': '-DCFG_ACSR'}),
            ('top_rev_19', [PY, t, 'top_rev', '+T=19'], {'UNIT_TAG': '_fr19'}),
            ('top_rev_19p', [PY, t, 'top_rev', '+T=19'], {'UNIT_TAG': '_fr19p', 'UNIT_DEFS': '-DTB_PIPE=1'}),
            ('top_rev_19pa', [PY, t, 'top_rev', '+T=19'], {'UNIT_TAG': '_fr19pa', 'UNIT_DEFS': '-DTB_PIPE=1 -DCFG_ACSR -DCFG_A600'}),
            ('top_rev_9pa', [PY, t, 'top_rev', '+T=9'], {'UNIT_TAG': '_fr9pa', 'UNIT_DEFS': '-DTB_PIPE=1 -DCFG_ACSR -DCFG_A600'}),
            ('top_rev_10pa', [PY, t, 'top_rev', '+T=10'], {'UNIT_TAG': '_fr10pa', 'UNIT_DEFS': '-DTB_PIPE=1 -DCFG_ACSR -DCFG_A600'}),
            ('top_rev_18p', [PY, t, 'top_rev', '+T=18'], {'UNIT_TAG': '_fr18p', 'UNIT_DEFS': '-DTB_PIPE=1'}),
            ('top_err_pipe', [PY, t, 'top_err'], {'UNIT_TAG': '_frp', 'UNIT_DEFS': '-DTB_PIPE=1'}),
            ('top_sys_pipe', [PY, t, 'top_sys', '+DIR=' + S + '/sys'], {'UNIT_TAG': '_fsp', 'UNIT_DEFS': '-DTB_PIPE=1'}),
            ('axi_aw32', [PY, t, 'axi'], {'UNIT_TAG': '_aw32', 'UNIT_DEFS': '-DTB_AW=32'}),
            ('top_err', [PY, t, 'top_err'], {'UNIT_TAG': '_fr'}),
            ('top_sys', [PY, t, 'top_sys', '+DIR=' + S + '/sys'], {'UNIT_TAG': '_fs'})]
    rc = 0
    for i in range(0, len(jobs), 3):      # 10 top builds at once ran out of memory: batches of 3
        rc |= wait([job(*j) for j in jobs[i:i + 3]])
    return rc


def wave5():
    gen = [[PY, 'models/hash/gen_hash_ext_vec.py', S + '/hash_ext.txt'], [PY, 'models/hash/gen_hfeed_vec.py', S + '/hfeed_wide.txt', 'wide'],
           [PY, 'models/csr/gen_tb_csr.py', V + '/tests/csr/tb_csr.sv']]
    gen += [[PY, 'models/hbs/gen_hbs_vec.py', S + '/hbs_' + k, k] for k in ('place', 'slh', 'lms', 'xmss', 'prehash')]
    gen += [[PY, 'models/lat/gen_lat_vec.py', S + '/lat_' + k, k] for k in ('place', 'all', 'prehash')]
    gen += [[PY, 'models/ec/gen_ec_vec.py', k, S + '/%s.hex' % k, S + '/%s.txt' % k] for k in ('p256', 'p384', 'p521', 'sha3', 'edvar')]
    gen += [[PY, 'models/isa/gen_isa_vec.py', u, n, sd, S + '/isa_%s.txt' % f] + x for u, n, sd, f, x in (('lat', '40', '11', 'lat', []), ('hbs', '60', '12', 'hbs', []),
            ('ec', '36', '13', 'ec', []), ('ec', '18', '14', 'ec2', []), ('ec', '9', '1', 'ec_pb18', ['pb18']))]
    for g in gen:
        subprocess.run(g, cwd=V, check=True)
    for k in ('ed25519', 'ed448'):
        gen_or_keep([PY, V + '/models/ec/gen_ec_vec.py', k, S + '/%s.hex' % k, S + '/%s.txt' % k], S + '/%s.hex' % k)
    return wait([job('codecov', [PY, 'env/misc/run_codecov.py', '--jobs', '3'])])


def main(waves):
    subprocess.run([PY, V + '/models/ec/gen_ec_vec.py', 'quick', S + '/quick.hex', S + '/quick.txt'], check=True)
    subprocess.run([PY, V + '/models/ec/gen_ec_vec.py', 'edvar', S + '/top_edvar.hex', S + '/top_edvar.txt'], check=True)
    subprocess.run([PY, V + '/models/ec/gen_ec_vec.py', 'det', S + '/det.hex', S + '/det.txt'], check=True)
    subprocess.run([PY, V + '/models/ec/gen_ec_vec.py', 'ecdh', S + '/ecdh.hex', S + '/ecdh.txt'], check=True)
    subprocess.run([PY, V + '/models/ec/gen_ec_vec.py', 'xdh', S + '/xdh.hex', S + '/xdh.txt'], check=True)
    subprocess.run([PY, V + '/models/ec/gen_ec_vec.py', 'prehash', S + '/prehash.hex', S + '/prehash.txt'], check=True)
    gen_or_keep([PY, V + '/models/top/gen_sys_vec.py', S + '/sys'], S + '/sys/sys_ed.hex')
    gen_or_keep([PY, V + '/models/hbs/gen_hbs_vec.py', S + '/hbs_quick', 'quick'], S + '/hbs_quick')
    rc = 0
    for w in waves:
        print('wave', w, flush=True)
        rc |= {'1': wave1, '2': wave2, '3': wave3, '4': wave4, '5': wave5}[w]()
    subprocess.run([PY, V + '/env/misc/coverage_matrix.py'])
    print('RESULT: %s' % ('all jobs exited 0' if rc == 0 else 'some jobs failed; see the matrix and the logs'))
    return rc


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:] or ['1', '2', '3', '4', '5']))
