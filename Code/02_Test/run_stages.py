#!/usr/bin/env python3
"""Build test-only scoped probes, measure all 18 cases, retain paired samples.

Generated C copies live only under build/. Maintained crypto source is neither
modified nor duplicated. Every insertion is asserted and recorded in a diff.
"""
from pathlib import Path
import argparse
import difflib
import hashlib
import json
import math
import platform
import random
import re
import statistics
import subprocess
import os
import time
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent.parent
TEST = ROOT / '02_测试验证'
BUILD = ROOT / '05_构建与依赖/build/stages'
RESULTS = ROOT / '03_实验结果/stages'
OPENSSL = ROOT / '05_构建与依赖/openssl'
SIZES = [0, 64, 1024, 16384, 65536, 1048576]
MODES = ['concat', 'nested', 'fused']


def run(args, log):
    log.write('COMMAND: ' + ' '.join(str(x) for x in args) + '\n'); log.flush()
    subprocess.run([str(x) for x in args], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def generated_sources():
    targets = {
        'experiment_matrix.c': {
            'generate': 'SP_TRADITIONAL', 'traditional': 'SP_TRADITIONAL',
            'rsa_normal': 'SP_TRADITIONAL', 'pss_salt': 'SP_TRADITIONAL',
            'pss_fixed': 'SP_TRADITIONAL', 'pq': 'SP_POST_QUANTUM',
            'kwon_sign': 'SP_TRADITIONAL', 'kwon_salt': 'SP_OTHER'},
        'ec_schnorr.c': {name: 'SP_TRADITIONAL' for name in
                         ['hs_ec_init', 'hs_ec_nonce', 'hs_ec_response', 'hs_ec_recover', 'hs_ec_clear']},
        'common.c': {'hs_ecdsa_sign': 'SP_TRADITIONAL', 'hs_ecdsa_verify': 'SP_TRADITIONAL'},
        'fused.c': {'make_mu': 'SP_POST_QUANTUM', 'hs_mldsa_mu': 'SP_POST_QUANTUM'},
    }
    diffs, metadata = [], {}
    for filename, functions in targets.items():
        source = ROOT / '01_实现代码/hybrid' / filename
        old = source.read_text()
        new = '#include "stage_profile.h"\n' + old
        for name, stage in functions.items():
            pattern = r'(?m)^((?:static\s+)?[\w *]+\b' + name + r'\s*\([^;{}]*\)\s*\{)'
            new, count = re.subn(pattern, lambda m: m[0] + '\n    SP_SCOPE(' + stage + ');', new)
            assert count == 1, (filename, name, count)
        if filename == 'experiment_matrix.c':
            for expression in ['EVP_PKEY_generate(ctx,&k->q)',
                               'falcon_keygen_make(&r,9,k->fsk,FSK,k->fpk,FPK,work,FALCON_TMPSIZE_KEYGEN(9))']:
                assert new.count(expression) == 1
                new = new.replace(expression, 'SP_CALL(SP_POST_QUANTUM,' + expression + ')')
            new = new.replace('"../vendor/falcon/falcon.h"', '"falcon.h"').replace('"../vendor/falcon/inner.h"', '"inner.h"')
        path = BUILD / filename
        path.write_text(new)
        diffs.extend(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                     fromfile=str(source.relative_to(ROOT)), tofile=str(path.relative_to(ROOT))))
        metadata[filename] = {'original_sha256': sha(source), 'instrumented_sha256': sha(path), 'functions': functions}
    (RESULTS / 'instrumentation.diff').write_text(''.join(diffs))
    return metadata


def build():
    BUILD.mkdir(parents=True, exist_ok=True); RESULTS.mkdir(parents=True, exist_ok=True)
    metadata = generated_sources()
    common = ['cc', '-O2', '-g', '-std=c11', '-Wall', '-Wextra', '-Wpedantic',
              '-D_POSIX_C_SOURCE=200809L', '-D_DARWIN_C_SOURCE', '-I' + str(OPENSSL / 'include'),
              '-I' + str(ROOT / '01_实现代码/hybrid'), '-I' + str(ROOT / '01_实现代码/shared'),
              '-I' + str(ROOT / '01_实现代码/vendor/falcon'), '-I' + str(TEST)]
    link = ['-L' + str(OPENSSL / 'lib'), '-Wl,-rpath,' + str(OPENSSL / 'lib'), '-lcrypto', '-lm']
    objects = []
    falcon_objects = sorted((ROOT / '05_构建与依赖/build/falcon').glob('falcon_*.o'))
    assert len(falcon_objects) == 10
    with (TEST / 'logs/stages-build.log').open('w') as log:
        for name in ['common', 'concat', 'nested', 'ec_schnorr', 'fused', 'experiment_matrix']:
            source = BUILD / (name + '.c') if name + '.c' in metadata else ROOT / '01_实现代码/hybrid' / (name + '.c')
            obj = BUILD / (name + '.o')
            run(common + ['-c', source, '-o', obj], log); objects.append(obj)
        run(common + [TEST / 'benchmark_stages.c', TEST / 'stage_profile.c'] + objects + falcon_objects + link + ['-o', BUILD / 'benchmark_stages'], log)
        run(common + [TEST / 'benchmark_stages.c', TEST / 'stage_profile.c', ROOT / '05_构建与依赖/build/libmatrix.a'] + link + ['-o', BUILD / 'verify_stages'], log)
        run(common + [TEST / 'test_matrix.c', TEST / 'stage_profile.c'] + objects + falcon_objects + link + ['-o', BUILD / 'test_matrix'], log)
    return metadata


def summarize():
    cases = []
    for pair in 'ABCDEF':
        for mode in MODES:
            prefix = RESULTS / (pair + '_' + mode)
            path = Path(str(prefix) + '.samples.ndjson')
            records = [json.loads(line) for line in path.read_text().splitlines()]
            assert records[0]['type'] == 'start' and records[-1]['type'] == 'complete'
            assert records[-1]['checks_passed'] == 162
            samples = [row for row in records if row['type'] == 'sample']
            assert len(samples) == 903
            for row in samples:
                for kind in ['wall', 'cpu']:
                    stages = row[kind + '_us']; total = row['total_' + kind + '_us']
                    assert all(math.isfinite(x) and x >= -1e-5 for x in stages)
                    assert total > 0 and abs(sum(stages) - total) < 1e-6
            def stats(operation, size):
                subset = [r for r in samples if r['operation'] == operation and (operation == 'keygen' or r['message_bytes'] == size)]
                assert len(subset) == (3 if operation == 'keygen' else 75)
                assert {(r['key_index'], r['round']) for r in subset} == {(k, r) for k in range(3) for r in range(1 if operation == 'keygen' else 25)}
                result = {'sample_count': len(subset)}
                for kind in ['wall', 'cpu']:
                    values = [r['total_' + kind + '_us'] for r in subset]
                    result[kind] = {'traditional_us': statistics.mean(r[kind + '_us'][0] for r in subset),
                                    'post_quantum_us': statistics.mean(r[kind + '_us'][1] for r in subset),
                                    'other_us': statistics.mean(r[kind + '_us'][2] for r in subset),
                                    'total_us': statistics.mean(values),
                                    'median_batch_mean_us': statistics.median(values)}
                return result
            case = {'pair': pair, 'mode': mode, 'started_utc': records[0]['started_utc'],
                    'completed_utc': records[-1]['completed_utc'], 'checks_passed': records[-1]['checks_passed'],
                    'peak_rss_bytes': records[-1]['peak_rss_bytes'], 'samples_file': str(path.relative_to(ROOT)),
                    'samples_sha256': sha(path), 'signature_bytes': Path(str(prefix) + '.signature.bin').stat().st_size,
                    'public_key_bytes': Path(str(prefix) + '.public_key.bin').stat().st_size,
                    'keygen': stats('keygen', 0),
                    'results': [{'message_bytes': size, 'sign': stats('sign', size), 'verify': stats('verify', size)} for size in SIZES]}
            cases.append(case)
    result = {'statistic': 'arithmetic mean of paired batch means; same operations for complete and components',
              'case_count': len(cases), 'message_sizes': SIZES, 'functional_checks': sum(c['checks_passed'] for c in cases), 'cases': cases}
    (RESULTS / 'stage_summary.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('PASS: 18 cases, 108 message configurations, 16254 paired samples; all component sums reconcile', flush=True)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--summarize-only', action='store_true')
    args = parser.parse_args()
    if args.summarize_only:
        summarize(); return
    metadata = build()
    sources = {str(p.relative_to(ROOT)): sha(p) for base in [ROOT / '01_实现代码', TEST] for p in base.rglob('*')
               if p.is_file() and p.suffix in ['.c', '.h', '.py']}
    order = [(p, m) for p in 'ABCDEF' for m in MODES]
    random.Random(20261130).shuffle(order)
    methodology = {'started_utc': datetime.now(timezone.utc).isoformat(), 'platform': platform.platform(),
                   'openssl': subprocess.check_output([OPENSSL / 'bin/openssl', 'version'], text=True).strip(),
                   'compiler': subprocess.check_output(['cc', '--version'], text=True).splitlines()[0],
                   'keys_per_case': 3, 'samples_per_key': 25, 'batch_size': 10, 'warmup_rounds': 5,
                   'message_sizes': SIZES, 'stage_order': ['traditional', 'post_quantum', 'other'],
                   'timing': 'CLOCK_MONOTONIC wall; CLOCK_THREAD_CPUTIME_ID CPU; scopes are exclusive, nested times subtracted',
                   'keygen': 'one measured generation per independent key (3 per case), repeated across message groups; destruction excluded',
                   'sign_verify': '75 paired batch means per operation and message size, 10 operations each; sign includes output destruction',
                   'processes': 'one fresh process per pair/mode; all cases sequential; shuffled with seed 20261130',
                   'component_boundaries': {
                       'traditional': 'EC/RSA operations and preparation; Kwon signing except nested Falcon/AES mapping; Schnorr commitment/response/recovery',
                       'post_quantum': 'native ML-DSA/Falcon signing and verification; Silithium make_mu; native component key generation',
                       'other': 'remaining protocol hashes, transcript/encoding, allocation outside components, bookkeeping and timing overhead'},
                   'limitations': 'instrumented timings contain probe overhead; no cross-process confidence intervals; component stages are not separate standalone baselines',
                   'instrumentation': metadata, 'source_sha256': sources, 'case_order': order}
    (RESULTS / 'methodology.json').write_text(json.dumps(methodology, ensure_ascii=False, indent=2) + '\n')
    with (TEST / 'logs/stages-regression.log').open('w') as log:
        run([BUILD / 'test_matrix'], log)
    for i, (pair, mode) in enumerate(order, 1):
        prefix = RESULTS / (pair + '_' + mode)
        with Path(str(prefix) + '.run.log').open('w') as log:
            run([BUILD / 'benchmark_stages', pair, mode, prefix], log)
            run([BUILD / 'verify_stages', '--verify', pair, mode, prefix], log)
        print('Completed %d/18: %s/%s' % (i, pair, mode), flush=True)
    summarize()
    methodology['completed_utc'] = datetime.now(timezone.utc).isoformat()
    assert all(sha(ROOT / rel) == value for rel, value in sources.items())
    (RESULTS / 'methodology.json').write_text(json.dumps(methodology, ensure_ascii=False, indent=2) + '\n')



# Self-contained canonical-app builder, mirrored from the audited key100
# build-only helper. Kept here so reproduction never depends on temporary C
# or Python files. It compiles the existing app/core and temporary probe copies.
_KEY100_BUILD_SOURCE = r'''#!/usr/bin/env python3
"""Build the shared100key native/profile workers from the canonical app.

No measurement entry point. Private keys arrive from the C manager through
anonymous pipes; no worker generates formal keys. --build only compiles.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from datetime import datetime, timezone

HERE = __key100_workdir
PROJECT = __key100_project
HYBRID = PROJECT / '01_实现代码/hybrid'
FALCON = PROJECT / '01_实现代码/vendor/falcon'
DRIVER = PROJECT / '01_实现代码/apps/benchmark_matrix.c'
SSL = PROJECT / '05_构建与依赖/openssl'
LOCK = __key100_lock
PROFILE_POLICY = {
    'traditional': 'Existing generate/RSA/PSS/traditional/Kwon-sign/ECDSA/EC helper guards; materialize_traditional imports fresh RSA/EC key state. EC init/clear can include case-cache preparation.',
    'pq': 'KeyGen native generate; pq(), hs_mldsa_mu(), C/E make_mu(); materialize_post_quantum includes ML-DSA expanded-secret/public import and its real public-reconstruction/consistency-check costs, or Falcon byte state preparation.',
    'other': 'Unguarded setup/allocation/shared hashes; kwon_salt and Kwon verify mapping/reassembly; exclusive root remainder.',
    'meaning': 'Whole-batch exclusive root. Each of100 shared component keys per pair has its own private/public state per mode/message/operation. Its first of100 measured native calls imports/prepares state; following99 reuse it; final call frees state in timer. Pool100keys*100calls=10000calls per endpoint. The separate same-key auxiliary warm states are destroyed before measurement. Preparation/import/consistency checks and final destruction are included once per key, not hidden in warm-up. Not a minimal kernel or separately executed component baseline; immutable compiled tables are not artificially regenerated.'}


def stamp(): return datetime.now(timezone.utc).isoformat()
def load(p): return json.loads(p.read_text())
def sha(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for data in iter(lambda: f.read(1 << 20), b''): h.update(data)
    return h.hexdigest()
def encode(v): return json.dumps(v, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
def atomic(p, value):
    tmp = p.with_suffix(p.suffix + '.tmp')
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + '\n')
    os.replace(tmp, p)


@contextlib.contextmanager
def serial_lock():
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    with LOCK.open('a+') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0); f.truncate(); f.write(encode({'owner': 'steady_runner', 'pid': os.getpid(), 'utc': stamp()})); f.flush()
        try: yield f
        finally: fcntl.flock(f, fcntl.LOCK_UN)


def production_hashes():
    paths = [PROJECT / 'Makefile', DRIVER] + sorted(HYBRID.glob('*.c')) + sorted(HYBRID.glob('*.h')) + sorted(FALCON.glob('*.c')) + sorted(FALCON.glob('*.h'))
    return {str(p.relative_to(PROJECT)): sha(p) for p in paths}


def embedded_hash(part):
    data = DRIVER.read_bytes()
    start = ('/* HYBRID_KEY100_' + part + '_BEGIN */\n').encode()
    end = ('/* HYBRID_KEY100_' + part + '_END */').encode()
    assert data.count(start) == data.count(end) == 1
    return hashlib.sha256(data.split(start, 1)[1].split(end, 1)[0]).hexdigest()


def inject(text, name, stage):
    pattern = r'(^[^\n;{}()]*\b' + re.escape(name) + r'\([^;{}]*\)\s*\{)'
    result, count = re.subn(pattern, lambda m: m.group(1) + '\n    SP_SCOPE(' + stage + ');', text, flags=re.MULTILINE)
    assert count == 1, (name, count)
    return result


def build():
    with serial_lock():
        sources = production_hashes()
        source_id = hashlib.sha256(encode(sources).encode()).hexdigest()
        inputs = {'production_sources': sources, 'source_set_sha256': source_id,
                  'driver_sha256': sha(DRIVER), 'canonical_app': str(DRIVER),
                  'canonical_app_sha256': sha(DRIVER), 'worker_sha256': embedded_hash('WORKER'),
                  'manager_sha256': embedded_hash('MANAGER'), 'legacy_sha256': embedded_hash('LEGACY'),
                  'runner_sha256': sha(Path(__file__).resolve()),
                  'stage_header_sha256': sha(PROJECT / '02_测试验证/stage_profile.h'),
                  'stage_tls_sha256': sha(PROJECT / '02_测试验证/stage_profile.c'),
                  'libcrypto_sha256': sha(SSL / 'lib/libcrypto.3.dylib'),
                  'compiler': subprocess.check_output(['cc', '--version'], text=True).splitlines()[0],
                  'optimization': '-O2 -g -std=c11 -Wall -Wextra -Wpedantic; Falcon objects shared between native/profile',
                  'timing_lock': str(LOCK),
                  'crypto_environment': {k: os.environ.get(k) for k in ('OPENSSL_CONF', 'OPENSSL_MODULES', 'OPENSSL_armcap', 'OPENSSL_ia32cap')}}
        identifier = hashlib.sha256(encode(inputs).encode()).hexdigest()[:20]
        folder = HERE / 'build' / identifier
        manifest_path = folder / 'build.json'
        if manifest_path.exists():
            manifest = load(manifest_path)
            assert manifest.get('status') == 'compiled' and manifest.get('id') == identifier and manifest.get('inputs') == inputs, 'Cached build manifest identity mismatch'
            for domain in ('primary', 'profile'):
                for field in ('binary', 'archive'):
                    assert sha(Path(manifest['domains'][domain][field])) == manifest['domains'][domain][field + '_sha256']
            assert sha(Path(manifest['manager']['binary'])) == manifest['manager']['binary_sha256']
            atomic(HERE / 'steady_build.json', manifest)
            return manifest
        folder.mkdir(parents=True, exist_ok=True)
        commands = []
        log = (folder / 'build.log').open('w')
        def call(command):
            command = list(map(str, command)); commands.append(command)
            log.write('$ ' + repr(command) + '\n'); log.flush()
            subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=True)
        native = folder / 'native_core'
        call(['make', '-C', PROJECT, 'OUT=' + str(native), 'CC=cc',
              'CFLAGS=-O2 -g -std=c11 -Wall -Wextra -Wpedantic', native / 'libmatrix.a', '-j1'])
        profile = folder / 'profile_core'
        shutil.copytree(HYBRID, profile / 'src/hybrid', dirs_exist_ok=True)
        shutil.copytree(FALCON, profile / 'src/vendor/falcon', dirs_exist_ok=True)
        (profile / 'include').mkdir(parents=True, exist_ok=True)
        for name in ('stage_profile.h', 'stage_profile.c'): shutil.copy2(PROJECT / '02_测试验证' / name, profile / 'include' / name)
        targets = {
            'experiment_matrix.c': {'generate': 'SP_TRADITIONAL', 'rsa_normal': 'SP_TRADITIONAL', 'pss_salt': 'SP_TRADITIONAL', 'pss_fixed': 'SP_TRADITIONAL', 'pq': 'SP_POST_QUANTUM', 'traditional': 'SP_TRADITIONAL', 'kwon_salt': 'SP_OTHER', 'kwon_sign': 'SP_TRADITIONAL', 'materialize_traditional': 'SP_TRADITIONAL', 'materialize_post_quantum': 'SP_POST_QUANTUM'},
            'ec_schnorr.c': {n: 'SP_TRADITIONAL' for n in ('hs_ec_clear', 'hs_ec_init', 'hs_ec_nonce', 'hs_ec_response', 'hs_ec_recover')},
            'common.c': {'hs_ecdsa_sign': 'SP_TRADITIONAL', 'hs_ecdsa_verify': 'SP_TRADITIONAL'},
            'fused.c': {'hs_mldsa_mu': 'SP_POST_QUANTUM', 'make_mu': 'SP_POST_QUANTUM'}}
        for name, functions in targets.items():
            destination = profile / 'src/hybrid' / name
            text = destination.read_text()
            for function, stage in functions.items(): text = inject(text, function, stage)
            if name == 'experiment_matrix.c':
                for expression in ('falcon_keygen_make(&r,9,k->fsk,FSK,k->fpk,FPK,work,FALCON_TMPSIZE_KEYGEN(9))', 'EVP_PKEY_generate(ctx,&k->q)'):
                    assert text.count(expression) == 1
                    text = text.replace(expression, 'SP_CALL(SP_POST_QUANTUM,' + expression + ')')
            destination.write_text('#include "stage_profile.h"\n' + text)
        flags = ['cc', '-O2', '-g', '-std=c11', '-Wall', '-Wextra', '-Wpedantic', '-D_POSIX_C_SOURCE=200809L', '-D_DARWIN_C_SOURCE', '-I' + str(SSL / 'include')]
        objects = []
        for name in ('common', 'concat', 'nested', 'ec_schnorr', 'fused', 'experiment_matrix'):
            obj = profile / (name + '.o')
            call(flags + ['-I' + str(profile / 'include'), '-I' + str(profile / 'src/hybrid'), '-c', profile / 'src/hybrid' / (name + '.c'), '-o', obj])
            objects.append(obj)
        tls = profile / 'stage_profile.o'
        call(flags + ['-I' + str(profile / 'include'), '-c', profile / 'include/stage_profile.c', '-o', tls]); objects.append(tls)
        objects += sorted((native / 'falcon').glob('*.o'))
        assert len(objects) == 17
        call(['ar', 'rcs', profile / 'libmatrix.a'] + objects)
        domains = {}
        for domain, archive in (('primary', native / 'libmatrix.a'), ('profile', profile / 'libmatrix.a')):
            obj, binary = folder / (domain + '_steady.o'), folder / (domain + '_steady')
            extra = ['-DBENCH_SOURCE_SHA256="' + source_id + '"']
            if domain == 'profile': extra += ['-DBENCH_PROFILE', '-I' + str(profile / 'include')]
            call(flags + extra + ['-DBENCH_WORKER', '-I' + str(HYBRID), '-c', DRIVER, '-o', obj])
            undefined = subprocess.check_output(['nm', '-u', str(obj)], text=True)
            for symbol in ('mx_sign', 'mx_verify', 'mx_keygen', 'mx_key_materialize_for_case', 'mx_key_snapshot_receive', 'mx_key_snapshot_create', 'mx_key_snapshot_create_public'): assert '_' + symbol in undefined
            (folder / (domain + '_undefined.txt')).write_text(undefined)
            call(['cc', obj, archive, '-L' + str(SSL / 'lib'), '-Wl,-rpath,' + str(SSL / 'lib'), '-lcrypto', '-lm', '-o', binary])
            domains[domain] = {'binary': str(binary), 'binary_sha256': sha(binary), 'archive': str(archive), 'archive_sha256': sha(archive)}
        manager_obj, manager_binary = folder / 'manager.o', folder / 'key100_manager'
        call(flags + ['-DBENCH_MANAGER', '-I' + str(HYBRID), '-I' + str(profile / 'include'),
                      '-c', DRIVER, '-o', manager_obj])
        undefined = subprocess.check_output(['nm', '-u', str(manager_obj)], text=True)
        for symbol in ('mx_keygen', 'mx_key_snapshot_send', 'mx_key_snapshot_create_public'):
            assert '_' + symbol in undefined
        (folder / 'manager_undefined.txt').write_text(undefined)
        call(['cc', manager_obj, profile / 'libmatrix.a', '-L' + str(SSL / 'lib'),
              '-Wl,-rpath,' + str(SSL / 'lib'), '-lcrypto', '-lm', '-o', manager_binary])
        manager = {'binary': str(manager_binary), 'path': str(manager_binary), 'binary_sha256': sha(manager_binary),
                   'archive': str(profile / 'libmatrix.a'), 'archive_sha256': sha(profile / 'libmatrix.a'),
                   'cli': 'PRIMARY_BINARY PROFILE_BINARY OUT KIND PRIMARY_BIN_SHA PRIMARY_ARCHIVE_SHA PROFILE_BIN_SHA PROFILE_ARCHIVE_SHA [PAIR=all|A|C] [--global-warm-calls N] [--warm-min-cpu-seconds N]',
                   'lock': 'Manager holds the timing lock, inherited by child; launcher must not acquire the same lock around manager.'}
        assert production_hashes() == sources, 'Production changed during build'
        log.close()
        manifest = {'status': 'compiled', 'built_utc': stamp(), 'id': identifier, 'inputs': inputs,
                    'domains': domains, 'manager': manager, 'commands': commands, 'profile_policy': PROFILE_POLICY,
                    'no_production_source_changed': True}
        atomic(manifest_path, manifest); atomic(HERE / 'steady_build.json', manifest)
        return manifest


def current_build():
    manifest = load(HERE / 'steady_build.json')
    assert manifest['status'] == 'compiled'
    assert manifest['id'] == hashlib.sha256(encode(manifest['inputs']).encode()).hexdigest()[:20], 'Build manifest identity/content mismatch'
    assert manifest['inputs']['production_sources'] == production_hashes(), 'Production changed: explicitly rebuild before a NEW run'
    assert manifest['inputs']['driver_sha256'] == sha(DRIVER)
    assert manifest['inputs']['worker_sha256'] == embedded_hash('WORKER')
    assert manifest['inputs']['manager_sha256'] == embedded_hash('MANAGER')
    assert manifest['inputs']['legacy_sha256'] == embedded_hash('LEGACY')
    assert manifest['inputs']['runner_sha256'] == sha(Path(__file__).resolve())
    assert manifest['inputs']['stage_header_sha256'] == sha(PROJECT / '02_测试验证/stage_profile.h')
    assert manifest['inputs']['stage_tls_sha256'] == sha(PROJECT / '02_测试验证/stage_profile.c')
    assert manifest['inputs']['libcrypto_sha256'] == sha(SSL / 'lib/libcrypto.3.dylib')
    assert manifest['inputs']['crypto_environment'] == {k: os.environ.get(k) for k in manifest['inputs']['crypto_environment']}
    for domain in ('primary', 'profile'):
        for name in ('binary', 'archive'): assert sha(Path(manifest['domains'][domain][name])) == manifest['domains'][domain][name + '_sha256']
    assert sha(Path(manifest['manager']['binary'])) == manifest['manager']['binary_sha256']
    return manifest


'''


def _key100_build_namespace(workdir, lockfile):
    namespace = {'__name__': 'hybrid_key100_builder', '__file__': str(Path(__file__).resolve()),
                 '__key100_workdir': workdir, '__key100_project': ROOT,
                 '__key100_lock': lockfile}
    exec(compile(_KEY100_BUILD_SOURCE, str(Path(__file__).resolve()) + '::<key100-builder>', 'exec'), namespace)
    return namespace


def _key100_conditions_utc():return datetime.now(timezone.utc).isoformat()
def _key100_conditions_command(args):
    try:
        p=subprocess.run(args,text=True,capture_output=True,timeout=5,check=False)
        out=(p.stdout or '')[:4000];err=(p.stderr or '')[:2000]
        failed=p.returncode!=0 or bool(re.search(r'(?i)(?:\berror:|\bfailed\b|\boperation not permitted\b|\bpermission denied\b)',out+'\n'+err))
        return dict(returncode=p.returncode,stdout=out,stderr=err,error=(err.strip() or out.strip() or 'probe failed') if failed else None)
    except (OSError,subprocess.TimeoutExpired) as e:return dict(returncode=None,stdout='',stderr='',error=repr(e))
def _key100_parse_vm_stat(raw):
    if raw['error']:return None
    m=re.search(r'page size of (\d+) bytes',raw['stdout'])
    values={k.strip(' \"'):int(v) for k,v in re.findall(r'^([^:\n]+):\s*([0-9]+)\.?\s*$',raw['stdout'],re.M)}
    if not m or not values:
        raw['error']='vm_stat page size or numeric counters could not be parsed';return None
    page_size=int(m.group(1))
    cumulative=('Decompressions','Compressions','Pageins','Pageouts','Swapins','Swapouts')
    gauge_names=('Pages free','Pages active','Pages inactive','Pages speculative','Pages throttled','Pages wired down','Pages purgeable','File-backed pages','Anonymous pages','Pages stored in compressor','Pages occupied by compressor')
    gauges={k:values[k] for k in gauge_names if k in values}
    return dict(page_size_bytes=page_size,gauge_pages=gauges,cumulative_page_counters={k:values.get(k) for k in cumulative},scope='Current system-wide page gauges and cumulative since-boot page counters. High cumulative totals alone are not current activity or a cause of timing changes.')
def _key100_vm_delta(previous,current,seconds):
    if previous is None or current is None or seconds<=0:return None
    result={}
    for k,v in current['cumulative_page_counters'].items():
        old=previous['cumulative_page_counters'].get(k)
        if v is None or old is None or v<old:
            result[k]=dict(delta_pages=None,pages_per_second=None,error='Counter unavailable or decreased; no negative-rate inference')
        else:result[k]=dict(delta_pages=v-old,pages_per_second=(v-old)/seconds,error=None)
    return dict(interval_seconds=seconds,counters=result,scope='Differences between successful observations, system-wide; no process attribution or causal claim.')
def key100_observe_conditions(phase,previous=None):
    power=_key100_conditions_command(['/usr/bin/pmset','-g','ps']);custom=_key100_conditions_command(['/usr/bin/pmset','-g','custom']);thermal=_key100_conditions_command(['/usr/bin/pmset','-g','therm'])
    power_value=None
    if not power['error']:
        m=re.search(r"Now drawing from '([^']+)'",power['stdout']);b=re.search(r'(\d+)%;',power['stdout'])
        state=re.search(r'\d+%;\s*([^;\n]+)',power['stdout'])
        if m:power_value=dict(source=m.group(1),battery_percent=int(b.group(1)) if b else None,battery_state=state.group(1).strip() if state else None)
        else:power['error']='Power source could not be parsed'
    low_value=None
    if not custom['error'] and power_value is not None:
        heading=power_value['source']+':';active=False
        for line in custom['stdout'].splitlines():
            if line and not line[0].isspace():active=line.strip()==heading
            if active:
                m=re.match(r'\s*lowpowermode\s+(\d+)\s*$',line)
                if m:low_value=int(m.group(1));break
        if low_value is None:custom['error']='Active-power lowpowermode could not be parsed'
    thermal_value=None
    if not thermal['error']:
        values={k:int(v) for k,v in re.findall(r'(CPU_Speed_Limit|CPU_Scheduler_Limit|CPU_Available_CPUs|ThermalWarningLevel)\s*=\s*(\d+)',thermal['stdout'])}
        if values:thermal_value=values
        else:thermal['error']='No recognized current performance/thermal fields; not interpreted as normal'
    def item(raw,value):return dict(value=value,returncode=raw['returncode'],error=raw['error'])
    try:load=dict(value=list(os.getloadavg()),error=None,scope='OS load averages; not CPU utilization or proof of zero competition')
    except OSError as e:load=dict(value=None,error=repr(e),scope='OS load averages unavailable')
    vm_raw=_key100_conditions_command(['/usr/bin/vm_stat']);vm=_key100_parse_vm_stat(vm_raw);now=time.monotonic_ns()
    old_vm=previous.get('virtual_memory',{}).get('value') if previous else None
    elapsed=(now-previous['monotonic_ns'])/1e9 if previous else 0
    return dict(phase=phase,utc=_key100_conditions_utc(),monotonic_ns=now,power=item(power,power_value),low_power_mode=item(custom,low_value),thermal_report=item(thermal,thermal_value),load_average=load,virtual_memory=item(vm_raw,vm),virtual_memory_delta=_key100_vm_delta(old_vm,vm,elapsed),scope='Current read-only observations only; no historical backfill, process intervention, effective QoS/core/frequency inference, or extra acceptance threshold.')


def _key100_quality_describe(v):
    """The predeclared100-key common-factor diagnostic, not mode inference."""
    if len(v)!=100 or not all(math.isfinite(x) and x>0 for x in v):
        raise ValueError('Quality diagnostic requires100 finite positive chronological key factors')
    avg=lambda z:math.fsum(z)/len(z)
    a,b=avg(v[:25]),avg(v[75:]);change=b/a-1;lr=math.log(b/a)
    var=lambda z:math.fsum((x-avg(z))**2 for x in z)/(len(z)-1)
    ordinary=math.sqrt(var(v[:25])/(25*a*a)+var(v[75:])/(25*b*b))
    z=[-4*(x-a)/a for x in v[:25]]+[0.]*50+[4*(x-b)/b for x in v[75:]]
    ss=math.fsum(x*x for x in z);lag=math.fsum(z[i]*z[i-1] for i in range(1,100))
    hac=math.sqrt(max(0,ss+lag)/9900);se=max(ordinary,hac)
    return dict(first25_mean=a,last25_mean=b,last25_vs_first25_change=change,
        auxiliary_ci95_low=math.exp(lr-2.0638985616280205*se)-1,
        auxiliary_ci95_high=math.exp(lr+2.0638985616280205*se)-1,
        auxiliary_log_ordinary_se=ordinary,auxiliary_log_hac_lag1_se=hac,
        chronological_20bins_mean=[avg(v[i:i+5])for i in range(0,100,5)],
        status='PASS' if abs(change)<=.05+1e-12 else 'FAIL',point_limit=.05)


def _key100_quality_vectors(rows,meta,domain):
    """Fail closed on the selected A/C formal100key×100call endpoint schema."""
    pair=meta.get('selected_pair','C')
    if pair not in ('A','C'):raise ValueError('Quality replay supports selected A or C only')
    order=meta['key_processing_order']
    if len(order)!=100 or sorted(order)!=list(range(100)):
        raise ValueError('Quality replay requires exactly100 unique chronological key IDs')
    modes=('concat','nested','fused','weak') if pair=='A' else ('concat','nested','fused')
    expected={(m,n,o)for m in modes for n in (64,1024,16384,65536,1048576)for o in ('sign','verify')}
    acc={};last_rank=-1
    for r in rows:
        if r['phase'] not in ('warm_global','warm_key','measure'):raise ValueError('Unknown sample phase')
        if r['measurement_domain']!=domain or r['run_kind']!='formal' or r['pair']!=pair:raise ValueError('Wrong sample domain/kind/pair')
        if r['phase']!='measure':continue
        e=(r['mode'],int(r['message_bytes']),r['operation']);k=int(r['key_index']);rank=int(r['order_index'])
        if e not in expected or not 0<=rank<100 or order[rank]!=k or rank<last_rank or int(r['epoch'])!=(rank>=50):
            raise ValueError('Wrong endpoint or chronological key identity')
        last_rank=rank;s=acc.setdefault(e+(k,),[0,0]);before=s[1]
        n,cpu,wall=int(r['native_count']),int(r['cpu_ns_total']),int(r['wall_ns_total'])
        if n!=5 or int(r['successes'])!=5 or cpu<=0 or wall<=0 or before>=100 or int(r['batch'])!=before//5 or int(r['endpoint_calls_before'])!=before or int(r['prepare_count'])!=(before==0) or int(r['free_count'])!=(before==95):
            raise ValueError('Formal replay requires20 successful batches5, once prepare/free and no missing/duplicate native calls')
        s[0]+=cpu;s[1]+=n
    if len(acc)!=100*len(expected) or any(n!=100 for _,n in acc.values()):raise ValueError('Incomplete selected endpoints×100 keys×100calls')
    return {e:[acc[e+(k,)][0]/100000 for k in order]for e in sorted(expected)}


def key100_check_run_quality(run):
    """Read-only replay; never builds, generates keys, or measures an operation.

    Count/domain/key-schema validation is limited to this time-quality replay;
    it does not replace the complete functional/NIST/source validation suite.
    """
    import csv
    run=Path(run)
    load=lambda p:json.loads(p.read_text())
    complete=load(run/'manager_complete.json')
    pair=complete.get('selected_pair')
    if pair not in ('A','C') or (complete.get('status'),complete.get('kind'),complete.get('formal_keygen_calls'),complete.get('keypairs_per_combination'),complete.get('active_pair_count'),complete.get('same_formal_key_material_in_both_domains'))!=('PASS','formal',100,100,1,True):
        raise ValueError('Replay requires completed A/C formal manager with100 shared component keysets')
    endpoints=40 if pair=='A' else 30
    per_operation=endpoints//2
    with (run/'keygen.csv').open(newline='')as f:kg=list(csv.DictReader(f))
    if len(kg)!=100 or [int(r['key_index'])for r in kg]!=list(range(100)) or any(r['pair']!=pair or r['measured_keygen_calls']!='1'for r in kg) or len({r['component_sha256']for r in kg})!=100:
        raise ValueError('Incomplete or duplicated100-key component generation receipt')
    components=[dict(key_index=int(r['key_index']),pair=pair,sha256=r['component_sha256'])for r in kg]
    results={};metas={};avg=lambda v:math.fsum(v)/len(v)
    for domain in ('primary','profile'):
        meta=load(run/domain/'metadata.json');metas[domain]=meta
        exact=dict(status='complete',kind='formal',selected_pair=pair,measurement_domain=domain,formal_keys_per_pair=100,formal_keygen_calls=0,endpoint_count=endpoints,native_per_batch=5,batches_per_key_endpoint=20,measured_native_per_key_endpoint=100,measured_native_per_endpoint=10000,measured_sign_calls=per_operation*10000,measured_verify_calls=per_operation*10000,formal_prepare_sign=per_operation*100,formal_prepare_verify=per_operation*100,formal_free_sign=per_operation*100,formal_free_verify=per_operation*100)
        if any(meta.get(k)!=v for k,v in exact.items()) or meta.get('warmup_gate',{}).get('status')!='PASS' or meta.get('formal_component_sha256')!=components:
            raise ValueError('Incomplete domain metadata, preREADY gate or shared component identities')
        with (run/domain/'samples.csv').open(newline='')as f:vectors=_key100_quality_vectors(csv.DictReader(f),meta,domain)
        means={e:avg(v)for e,v in vectors.items()}
        common=[math.exp(avg([math.log(v[i]/means[e])for e,v in vectors.items()]))for i in range(100)]
        r=_key100_quality_describe(common);r.update(key_processing_order=meta['key_processing_order'],normalized_common_factor_100=common);results[domain]=r
    if metas['primary']['key_processing_order']!=metas['profile']['key_processing_order'] or metas['primary']['source_set_sha256']!=metas['profile']['source_set_sha256']:
        raise ValueError('Measurement domains disagree on key order or measured source identity')
    return dict(status='PASS'if all(x['status']=='PASS'for x in results.values())else'FAIL',
        completed_utc=datetime.now(timezone.utc).isoformat(),domains=results,
        measured_source_set_sha256=metas['primary']['source_set_sha256'],postprocessor_sha256=sha(Path(__file__).resolve()),
        selected_pair=pair,endpoint_count=endpoints,
        scope=f'Predeclared {pair}/formal operational post-run quality only.100 chronological keys, each{endpoints} endpoints×100calls. Equal-weight geometric common CPU factor normalized by each endpoint100-key mean; last25/first25 arithmetic means ratio, abs<=5%. Auxiliary delta-log/t24 max ordinary/NWlag1 intervals and20 bins of5 keys are descriptive, not paired-mode CIs. No causal attribution, sample correction/exclusion or direction-based repeat; not complete NIST/functional/source validation.')


def key100_quality_replay_main(argv):
    p=argparse.ArgumentParser(description='Read-only A/C formal time-quality replay; no build or performance run')
    p.add_argument('--check-run-quality',type=Path,required=True);a=p.parse_args(argv)
    report=key100_check_run_quality(a.check_run_quality)
    print(json.dumps(report,ensure_ascii=False,indent=2,allow_nan=False))
    return 0 if report['status']=='PASS'else 4


def key100_main(argv=None):
    """Explicit new protocol; legacy main() and its no-flag behavior stay intact."""
    import os
    import signal
    parser = argparse.ArgumentParser(description='Canonical 19-case shared100key benchmark. Default output/build support stays in /private/tmp. Each formal endpoint =100 keys x100 real calls. No private keys are written.')
    parser.add_argument('--key100', action='store_true', required=True)
    parser.add_argument('--kind', choices=('smoke', 'diagnostic', 'formal'), default='smoke')
    parser.add_argument('--pair', choices=('all', 'A', 'C'), default='all', help='Restrict to A (all4 modes) or C (all3 modes), or retain all19 cases (default)')
    parser.add_argument('--global-warm-calls', type=int, default=None, help='Calls per endpoint before READY; default1000 (smoke10)')
    parser.add_argument('--warm-min-cpu-seconds', type=int, default=0, help='Enable pre-READY fixed-budget stability gate and require this total thread CPU time; default0 disables gate')
    parser.add_argument('--workdir', type=Path, default=Path('/private/tmp/hybrid_key100'))
    parser.add_argument('--lock-file', type=Path, default=Path(os.environ.get('HYBRID_BENCH_LOCK_FILE') or '/private/tmp/hybrid_key100_cpu_timing.lock'), help='Shared CPU lock, also passed to manager; do not wrap manager in the same flock')
    parser.add_argument('--out', type=Path, help='New non-existing result directory; default WORKDIR/runs/KIND_UTC')
    parser.add_argument('--build-only', action='store_true', help='Compile only: no warmup, key generation or timing')
    parser.add_argument('--status', action='store_true', help='Read existing build manifest only; no build or measurements')
    args = parser.parse_args(argv)
    if args.status and (args.build_only or args.out): parser.error('--status cannot be combined with --build-only or --out')
    if args.build_only and args.out: parser.error('--out is for runs, not --build-only')
    if args.global_warm_calls is not None and not 1 <= args.global_warm_calls <= 1000000:
        parser.error('global-warm-calls outside1..1000000')
    if not 0 <= args.warm_min_cpu_seconds <= 86400:
        parser.error('warm-min-cpu-seconds outside0..86400')
    effective_warm_calls = args.global_warm_calls if args.global_warm_calls is not None else (10 if args.kind == 'smoke' else 1000)
    native_batch = 1 if args.kind == 'smoke' else 5
    if effective_warm_calls % native_batch:
        parser.error('global-warm-calls must be divisible by the native batch')
    if args.warm_min_cpu_seconds and (effective_warm_calls < 100*native_batch or effective_warm_calls % (100*native_batch)):
        parser.error('enabled warm gate requires100 equal mixed-workload windows')
    quality_enabled = args.kind == 'formal' and args.pair in ('A','C') and args.warm_min_cpu_seconds > 0
    if args.out is not None and args.out.expanduser().resolve().exists():
        raise FileExistsError('Refusing to overwrite result directory: ' + str(args.out.expanduser().resolve()))
    if quality_enabled and args.out is not None and args.out.expanduser().resolve().with_name(args.out.name + '_conditions.jsonl').exists():
        raise FileExistsError('Refusing to overwrite existing conditions sidecar')
    workdir, lockfile = args.workdir.expanduser().resolve(), args.lock_file.expanduser().resolve()
    if args.status:
        path = workdir / 'steady_build.json'
        print(path.read_text() if path.exists() else '{"status":"not_built"}')
        return
    builder = _key100_build_namespace(workdir, lockfile)
    manifest = builder['build']()
    # Recheck source, environment and all three executable/archive hashes before
    # either returning the built artifact or executing a manager.
    manifest = builder['current_build']()
    if args.build_only:
        print(json.dumps(manifest, ensure_ascii=False, indent=2)); return
    run_id = args.kind + '_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    out = args.out.expanduser().resolve() if args.out else workdir / 'runs' / run_id
    if out.exists(): raise FileExistsError('Refusing to overwrite result directory: ' + str(out))
    out.parent.mkdir(parents=True, exist_ok=True)
    logdir = workdir / 'run_logs'; logdir.mkdir(parents=True, exist_ok=True)
    logpath = logdir / (run_id + '.log')
    primary, profile = manifest['domains']['primary'], manifest['domains']['profile']
    command = [manifest['manager']['binary'], primary['binary'], profile['binary'], str(out), args.kind,
               primary['binary_sha256'], primary['archive_sha256'], profile['binary_sha256'], profile['archive_sha256']]
    if args.pair != 'all': command.append(args.pair)
    if args.global_warm_calls is not None:
        command += ['--global-warm-calls', str(args.global_warm_calls)]
    if args.warm_min_cpu_seconds: command += ['--warm-min-cpu-seconds', str(args.warm_min_cpu_seconds)]
    if quality_enabled: command = ['/usr/bin/caffeinate', '-i'] + command
    selected_pairs = 'ABCDEF' if args.pair == 'all' else args.pair
    env = os.environ.copy(); env['HYBRID_BENCH_LOCK_FILE'] = str(lockfile)
    launch = {'status': 'prepared', 'kind': args.kind, 'command': command, 'result_directory': str(out),
              'log': str(logpath), 'build_id': manifest['id'], 'source_set_sha256': manifest['inputs']['source_set_sha256'],
              'private_material': 'RAM and anonymous pipes only; no worker formal KeyGen',
              'selected_pair': args.pair, 'selected_pairs': list(selected_pairs),
              'global_warm_calls_per_endpoint': args.global_warm_calls if args.global_warm_calls is not None else (10 if args.kind == 'smoke' else 1000),
              'warm_min_cpu_seconds': args.warm_min_cpu_seconds,
              'formal_protocol': str(100*len(selected_pairs)) + ' shared component-key generations; 100 keys/pair x100 calls/configuration/size/operation; two serial measurement domains',
              'lock_file': str(lockfile), 'started_utc': datetime.now(timezone.utc).isoformat()}
    conditions_path = out.with_name(out.name + '_conditions.jsonl') if quality_enabled else None
    if quality_enabled:
        launch.update(quality_policy='C/formal100key commonCPU abs<=5%; auxiliary CI/bins; not complete functional/source validation',
                      quality_postprocessor_sha256=sha(Path(__file__).resolve()), conditions_file=str(conditions_path),
                      conditions_interval_seconds=60)
    launchpath = logdir / (run_id + '.json')
    builder['atomic'](launchpath, launch)
    def terminate_as_interrupt(signum, frame):
        del signum, frame
        raise KeyboardInterrupt
    previous = signal.signal(signal.SIGTERM, terminate_as_interrupt)
    child = None; conditions = None; previous_observation = None
    print('Running ' + args.kind + '; results: ' + str(out) + '; log: ' + str(logpath), flush=True)
    try:
        with logpath.open('x') as log:
            def observe(phase):
                nonlocal previous_observation
                previous_observation = key100_observe_conditions(phase, previous_observation)
                conditions.write(json.dumps(previous_observation, ensure_ascii=False) + '\n'); conditions.flush()
            if quality_enabled:
                conditions = conditions_path.open('x'); observe('before_sampling')
            popen_options = {'start_new_session': True} if quality_enabled else {}
            child = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=env, **popen_options)
            try:
                if quality_enabled:
                    next_probe = time.monotonic() + 60
                    while True:
                        try: code = child.wait(timeout=max(.001, next_probe-time.monotonic())); break
                        except subprocess.TimeoutExpired:
                            observe('during_sampling'); next_probe += 60
                    observe('after_sampling')
                else: code = child.wait()
            except BaseException:
                if quality_enabled:
                    # wait() may already have reaped caffeinate before a final
                    # observation failed. Never signal a completed/reused PGID.
                    if child.poll() is None:
                        try: os.killpg(child.pid, signal.SIGTERM)
                        except ProcessLookupError: pass
                        try: child.wait(timeout=30)
                        except subprocess.TimeoutExpired:
                            if child.poll() is None:
                                try: os.killpg(child.pid, signal.SIGKILL)
                                except ProcessLookupError: pass
                            child.wait()
                else:
                    child.terminate()
                    try: child.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        child.kill(); child.wait()
                raise
            finally:
                if conditions is not None: conditions.close(); conditions = None
        launch.update(status='validating' if code == 0 else 'failed', returncode=code,
                      completed_utc=datetime.now(timezone.utc).isoformat())
        builder['atomic'](launchpath, launch)
        if code: raise subprocess.CalledProcessError(code, command)
        complete = json.loads((out / 'manager_complete.json').read_text())
        expected = {'smoke': 2, 'diagnostic': 5, 'formal': 100}[args.kind] * len(selected_pairs)
        if complete.get('status') != 'PASS' or complete.get('formal_keygen_calls') != expected or complete.get('selected_pair') != args.pair:
            raise AssertionError('Manager completion/count mismatch')
        if quality_enabled:
            quality = key100_check_run_quality(out)
            quality_path = out / 'post_run_quality.json'
            if quality_path.exists(): raise FileExistsError('Refusing to overwrite time-quality report')
            builder['atomic'](quality_path, quality)
            launch.update(quality_status=quality['status'], quality_file=str(quality_path),
                          quality_sha256=sha(quality_path), conditions_sha256=sha(conditions_path))
            if quality['status'] != 'PASS':
                launch.update(status='complete_quality_failed', publication_status='diagnostic_only_run_quality')
                builder['atomic'](launchpath, launch)
                raise SystemExit(4)
        launch['status'] = 'complete'
        builder['atomic'](launchpath, launch)
        print(json.dumps({'status': 'PASS', 'kind': args.kind, 'result_directory': str(out),
                          'formal_keygen_calls': expected, 'build_id': manifest['id']}, ensure_ascii=False))
    except BaseException:
        if launch['status'] in ('prepared', 'validating'):
            launch.update(status='interrupted_or_failed', completed_utc=datetime.now(timezone.utc).isoformat())
            builder['atomic'](launchpath, launch)
        raise
    finally:
        if conditions is not None: conditions.close()
        signal.signal(signal.SIGTERM, previous)

def management_selftest():
    """Management-unit regression with test doubles; no crypto/build/timing run."""
    import contextlib
    import copy
    import io
    import os
    import sys
    import tempfile
    import unittest
    from unittest import mock
    module = sys.modules[__name__]
    real_namespace = _key100_build_namespace

    class ManagementCLI(unittest.TestCase):
        def setUp(self):
            self.folder = tempfile.TemporaryDirectory(prefix='hybrid-management-', dir='/private/tmp')
            self.addCleanup(self.folder.cleanup)
            self.base = Path(self.folder.name)
            self.calls, self.receipts, self.commands = [], [], []
            self.manifest = {'status': 'compiled', 'id': 'unit-only', 'inputs': {'source_set_sha256': 'unit-only'},
                'domains': {d: {'binary': d, 'binary_sha256': 'a'*64, 'archive_sha256': 'b'*64} for d in ('primary', 'profile')},
                'manager': {'binary': 'unit-only-manager'}}
            self.receipt_mode = 'valid'
            self.quality_status = 'PASS'; self.quality_calls = 0
            self.after_probe_interrupt = False
            self.interrupt = None
            self.terminated = self.killed = False
        def namespace(self, work, lock):
            self.calls.append(('namespace', str(work), str(lock)))
            def build():self.calls.append(('build',));return self.manifest
            def current():self.calls.append(('current',));return self.manifest
            def atomic(path,value):
                self.receipts.append(copy.deepcopy(value));path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(value))
            return {'build':build,'current_build':current,'atomic':atomic}
        def popen(self, command, **kwargs):
            self.commands.append((list(command),kwargs));owner=self
            if command[:2] == ['/usr/bin/caffeinate','-i']: command = command[2:]
            out=Path(command[3]);out.mkdir();pair=next((p for p in ('A','C') if p in command[9:]),'all');count={'smoke':2,'diagnostic':5,'formal':100}[command[4]]*(1 if pair!='all' else 6)
            if self.receipt_mode!='missing':
                receipt={'status':'PASS','kind':command[4],'formal_keygen_calls':count,'selected_pair':pair}
                if self.receipt_mode=='bad_count':receipt['formal_keygen_calls']+=1
                if self.receipt_mode=='bad_pair':receipt['selected_pair']='all' if pair=='C' else 'C'
                (out/'manager_complete.json').write_text(json.dumps(receipt))
            class Child:
                waits=0
                pid=123456  # test double only; killpg is mocked in group tests
                done=False
                def wait(self,timeout=None):
                    self.waits+=1
                    if owner.interrupt and self.waits==1:raise KeyboardInterrupt
                    if owner.interrupt=='timeout' and self.waits==2:raise subprocess.TimeoutExpired(command,timeout)
                    self.done=True
                    return 7 if owner.receipt_mode=='exit7' else 0
                def poll(self):return 0 if self.done else None
                def terminate(self):owner.terminated=True
                def kill(self):owner.killed=True
            return Child()
        def quality(self, path):
            self.quality_calls += 1
            return {'status':self.quality_status,'scope':'unit test double only'}
        def observation(self,phase,previous=None):
            if phase=='after_sampling' and self.after_probe_interrupt:raise KeyboardInterrupt
            return dict(phase=phase)
        def run_cli(self,extra):
            args=['--key100','--workdir',str(self.base/'work'),'--lock-file',str(self.base/'lock')]+extra
            with mock.patch.object(module,'_key100_build_namespace',side_effect=self.namespace),mock.patch.object(subprocess,'Popen',side_effect=self.popen),mock.patch.object(module,'key100_check_run_quality',side_effect=self.quality),mock.patch.object(module,'key100_observe_conditions',side_effect=self.observation),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
                return key100_main(args)
        def rejected_before_build(self,extra):
            with self.assertRaises(SystemExit) as cm:self.run_cli(extra)
            self.assertEqual(cm.exception.code,2);self.assertEqual(self.calls,[]);self.assertEqual(self.commands,[])
        def test_illegal_selector_and_kind(self):
            for extra in (['--pair','Z'],['--kind','unknown']):
                with self.subTest(args=extra):self.rejected_before_build(extra)
        def test_warm_numeric_boundaries_even_build_only(self):
            for extra in (['--global-warm-calls','0'],['--global-warm-calls','1000001'],['--warm-min-cpu-seconds','-1'],['--warm-min-cpu-seconds','86401']):
                with self.subTest(args=extra):self.rejected_before_build(['--build-only']+extra)
        def test_equal_window_and_batch_boundaries(self):
            for extra in (['--kind','formal','--global-warm-calls','1001'],['--kind','formal','--global-warm-calls','1005','--warm-min-cpu-seconds','1'],['--kind','smoke','--global-warm-calls','99','--warm-min-cpu-seconds','1']):
                with self.subTest(args=extra):self.rejected_before_build(extra)
        def test_conflicting_modes(self):
            for extra in (['--status','--build-only'],['--status','--out',str(self.base/'out')],['--build-only','--out',str(self.base/'out')]):
                with self.subTest(args=extra):self.rejected_before_build(extra)
        def test_no_overwrite_before_build(self):
            out=self.base/'existing';out.mkdir();(out/'keep').write_text('original')
            with self.assertRaises(FileExistsError):self.run_cli(['--out',str(out)])
            self.assertEqual(self.calls,[]);self.assertEqual((out/'keep').read_text(),'original');self.assertFalse(self.commands)
        def test_build_only_never_launches(self):
            self.run_cli(['--build-only']);self.assertEqual([x[0]for x in self.calls],['namespace','build','current']);self.assertFalse(self.commands)
        def test_status_never_builds_or_launches(self):
            self.run_cli(['--status']);self.assertEqual(self.calls,[]);self.assertEqual(self.commands,[])
        def test_default_all_receipt_and_no_pair_override(self):
            self.run_cli(['--out',str(self.base/'out')]);self.assertEqual(len(self.commands[0][0]),9);self.assertEqual(self.receipts[-1]['status'],'complete');self.assertEqual(self.receipts[-1]['selected_pair'],'all');self.assertEqual(self.quality_calls,0)
        def test_C_and_warm_forwarding(self):
            self.run_cli(['--pair','C','--kind','formal','--global-warm-calls','20000','--warm-min-cpu-seconds','300','--out',str(self.base/'out')]);cmd,kw=self.commands[0];self.assertEqual(cmd[:2],['/usr/bin/caffeinate','-i']);self.assertEqual(cmd[11:],['C','--global-warm-calls','20000','--warm-min-cpu-seconds','300']);self.assertEqual(kw['env']['HYBRID_BENCH_LOCK_FILE'],str(self.base/'lock'));self.assertTrue(kw['start_new_session']);self.assertEqual(self.receipts[-1]['status'],'complete');self.assertEqual(self.quality_calls,1)
        def test_A_four_modes_and_warm_forwarding(self):
            self.run_cli(['--pair','A','--kind','formal','--global-warm-calls','20000','--warm-min-cpu-seconds','300','--out',str(self.base/'out')])
            cmd,kw=self.commands[0]
            self.assertEqual(cmd[:2],['/usr/bin/caffeinate','-i'])
            self.assertEqual(cmd[11:],['A','--global-warm-calls','20000','--warm-min-cpu-seconds','300'])
            self.assertTrue(kw['start_new_session']);self.assertEqual(self.receipts[-1]['selected_pair'],'A');self.assertEqual(self.quality_calls,1)
        def test_A_quality_failure_never_complete(self):
            self.quality_status='FAIL'
            with self.assertRaises(SystemExit)as cm:
                self.run_cli(['--pair','A','--kind','formal','--warm-min-cpu-seconds','300','--out',str(self.base/'out')])
            self.assertEqual(cm.exception.code,4);self.assertEqual(self.receipts[-1]['status'],'complete_quality_failed')
        def test_A_smoke_no_formal_quality_claim(self):
            self.run_cli(['--pair','A','--kind','smoke','--out',str(self.base/'out')])
            cmd,kw=self.commands[0];self.assertEqual(cmd[9:],['A']);self.assertEqual(self.quality_calls,0)
        def test_C_quality_failure_never_complete_or_PASS(self):
            self.quality_status='FAIL'
            with self.assertRaises(SystemExit)as cm:self.run_cli(['--pair','C','--kind','formal','--warm-min-cpu-seconds','300','--out',str(self.base/'out')])
            self.assertEqual(cm.exception.code,4);self.assertEqual(self.receipts[-1]['status'],'complete_quality_failed');self.assertEqual(self.receipts[-1]['publication_status'],'diagnostic_only_run_quality')
        def test_C_cancel_only_owned_new_process_group(self):
            import signal
            for how in ('interrupt','timeout'):
                self.interrupt=how;signals=[]
                with mock.patch.object(os,'killpg',side_effect=lambda pid,sig:signals.append((pid,sig))),self.assertRaises(KeyboardInterrupt):
                    self.run_cli(['--pair','C','--kind','formal','--warm-min-cpu-seconds','300','--out',str(self.base/('cancel_'+how))])
                self.assertEqual(signals,[(123456,signal.SIGTERM)]+([(123456,signal.SIGKILL)]if how=='timeout'else[]));self.assertEqual(self.receipts[-1]['status'],'interrupted_or_failed')
        def test_C_completed_child_after_probe_interrupt_never_signals(self):
            self.after_probe_interrupt=True
            with mock.patch.object(os,'killpg')as killpg,self.assertRaises(KeyboardInterrupt):
                self.run_cli(['--pair','C','--kind','formal','--warm-min-cpu-seconds','300','--out',str(self.base/'after_probe')])
            killpg.assert_not_called();self.assertEqual(self.receipts[-1]['status'],'interrupted_or_failed')
        def test_C_disappeared_group_preserves_original_interrupt(self):
            self.interrupt='interrupt'
            with mock.patch.object(os,'killpg',side_effect=ProcessLookupError),self.assertRaises(KeyboardInterrupt):
                self.run_cli(['--pair','C','--kind','formal','--warm-min-cpu-seconds','300','--out',str(self.base/'gone_group')])
            self.assertEqual(self.receipts[-1]['status'],'interrupted_or_failed')
        def test_conditions_no_overwrite_before_build(self):
            (self.base/'out_conditions.jsonl').write_text('keep')
            with self.assertRaises(FileExistsError):self.run_cli(['--pair','C','--kind','formal','--warm-min-cpu-seconds','300','--out',str(self.base/'out')])
            self.assertEqual(self.calls,[]);self.assertEqual((self.base/'out_conditions.jsonl').read_text(),'keep')
        def test_bad_count_never_complete(self):
            self.receipt_mode='bad_count'
            with self.assertRaises(AssertionError):self.run_cli(['--pair','C','--out',str(self.base/'out')])
            self.assertEqual(self.receipts[-1]['status'],'interrupted_or_failed')
        def test_bad_pair_never_complete(self):
            self.receipt_mode='bad_pair'
            with self.assertRaises(AssertionError):self.run_cli(['--pair','C','--out',str(self.base/'out')])
            self.assertEqual(self.receipts[-1]['status'],'interrupted_or_failed')
        def test_missing_completion_never_complete(self):
            self.receipt_mode='missing'
            with self.assertRaises(FileNotFoundError):self.run_cli(['--out',str(self.base/'out')])
            self.assertEqual(self.receipts[-1]['status'],'interrupted_or_failed')
        def test_nonzero_exit_never_complete(self):
            self.receipt_mode='exit7'
            with self.assertRaises(subprocess.CalledProcessError):self.run_cli(['--out',str(self.base/'out')])
            self.assertEqual(self.receipts[-1]['status'],'failed')
        def test_cancel_terminates_and_waits(self):
            self.interrupt='interrupt'
            with self.assertRaises(KeyboardInterrupt):self.run_cli(['--out',str(self.base/'out')])
            self.assertTrue(self.terminated);self.assertFalse(self.killed);self.assertEqual(self.receipts[-1]['status'],'interrupted_or_failed')
        def test_cancel_timeout_escalates_to_kill(self):
            self.interrupt='timeout'
            with self.assertRaises(KeyboardInterrupt):self.run_cli(['--out',str(self.base/'out')])
            self.assertTrue(self.terminated and self.killed)

    class ManifestGuards(unittest.TestCase):
        def setUp(self):
            self.folder=tempfile.TemporaryDirectory(prefix='hybrid-manifest-',dir='/private/tmp');self.addCleanup(self.folder.cleanup);self.base=Path(self.folder.name)
            self.ns=real_namespace(self.base,self.base/'lock');self.ns['PROJECT']=self.base;self.ns['SSL']=self.base/'ssl';self.ns['DRIVER']=self.base/'driver.c';self.ns['DRIVER'].write_text('unit fixture, not C')
            (self.base/'02_测试验证').mkdir();(self.base/'02_测试验证/stage_profile.h').write_text('unit-header');(self.base/'02_测试验证/stage_profile.c').write_text('unit-TLS')
            (self.base/'ssl/lib').mkdir(parents=True);(self.base/'ssl/lib/libcrypto.3.dylib').write_bytes(b'unit-library')
            sources={'unit-crypto.c':'source-hash'};self.ns['production_hashes']=lambda:sources.copy();self.ns['embedded_hash']=lambda part:part
            sh=self.ns['sha'];inputs=dict(production_sources=sources.copy(),driver_sha256=sh(self.ns['DRIVER']),worker_sha256='WORKER',manager_sha256='MANAGER',legacy_sha256='LEGACY',runner_sha256=sh(Path(__file__).resolve()),stage_header_sha256=sh(self.base/'02_测试验证/stage_profile.h'),stage_tls_sha256=sh(self.base/'02_测试验证/stage_profile.c'),libcrypto_sha256=sh(self.base/'ssl/lib/libcrypto.3.dylib'),crypto_environment={'HYBRID_MANAGEMENT_UNIT_TEST_UNSET_ENV':None})
            domains={}
            for d in ('primary','profile'):
                domains[d]={}
                for f in ('binary','archive'):
                    path=self.base/(d+'_'+f);path.write_bytes((d+f).encode());domains[d][f]=str(path);domains[d][f+'_sha256']=sh(path)
            binary=self.base/'manager';binary.write_bytes(b'unit-manager')
            self.manifest=dict(status='compiled',id=hashlib.sha256(self.ns['encode'](inputs).encode()).hexdigest()[:20],inputs=inputs,domains=domains,manager={'binary':str(binary),'binary_sha256':sh(binary)})
            self.write()
        def write(self):self.ns['atomic'](self.base/'steady_build.json',self.manifest)
        def test_valid_manifest(self):self.assertEqual(self.ns['current_build']()['id'],self.manifest['id'])
        def test_manifest_identity_tamper(self):
            self.manifest['id']='wrong';self.write()
            with self.assertRaises(AssertionError):self.ns['current_build']()
        def test_current_source_change(self):
            self.ns['production_hashes']=lambda:{'unit-crypto.c':'changed'}
            with self.assertRaises(AssertionError):self.ns['current_build']()
        def test_driver_change(self):
            self.ns['DRIVER'].write_text('changed')
            with self.assertRaises(AssertionError):self.ns['current_build']()
        def test_stage_header_change(self):
            (self.base/'02_测试验证/stage_profile.h').write_text('changed')
            with self.assertRaises(AssertionError):self.ns['current_build']()
        def test_stage_TLS_change(self):
            (self.base/'02_测试验证/stage_profile.c').write_text('changed')
            with self.assertRaises(AssertionError):self.ns['current_build']()
        def test_dynamic_library_change(self):
            (self.base/'ssl/lib/libcrypto.3.dylib').write_bytes(b'changed')
            with self.assertRaises(AssertionError):self.ns['current_build']()
        def test_native_binary_change(self):
            Path(self.manifest['domains']['primary']['binary']).write_bytes(b'changed')
            with self.assertRaises(AssertionError):self.ns['current_build']()
        def test_profile_archive_change(self):
            Path(self.manifest['domains']['profile']['archive']).write_bytes(b'changed')
            with self.assertRaises(AssertionError):self.ns['current_build']()
        def test_manager_binary_change(self):
            Path(self.manifest['manager']['binary']).write_bytes(b'changed')
            with self.assertRaises(AssertionError):self.ns['current_build']()
        def test_crypto_environment_change(self):
            with mock.patch.dict(os.environ,{'HYBRID_MANAGEMENT_UNIT_TEST_UNSET_ENV':'changed'}):
                with self.assertRaises(AssertionError):self.ns['current_build']()

    class QualityReplay(unittest.TestCase):
        def test_exact100_factors(self):
            for v in ([1.]*99,[1.]*101,[1.]*99+[0.],[1.]*99+[float('nan')]):
                with self.assertRaises(ValueError):_key100_quality_describe(v)
        def test_flat_point_and_auxiliary_interval(self):
            r=_key100_quality_describe([1.]*100);self.assertEqual(r['status'],'PASS');self.assertEqual(r['auxiliary_ci95_low'],0);self.assertEqual(r['auxiliary_ci95_high'],0);self.assertEqual(len(r['chronological_20bins_mean']),20)
        def test_fixed5pct_boundary(self):
            for ratio,expected in ((1.05,'PASS'),(.95,'PASS'),(1.0501,'FAIL'),(.9499,'FAIL')):
                self.assertEqual(_key100_quality_describe([1.]*75+[ratio]*25)['status'],expected)
        def rows(self,mutate=None,pair='C'):
            for k in range(100):
                for m in (('concat','nested','fused','weak')if pair=='A'else('concat','nested','fused')):
                    for n in (64,1024,16384,65536,1048576):
                        for o in ('sign','verify'):
                            for b in range(20):
                                r=dict(phase='measure',measurement_domain='primary',run_kind='formal',pair=pair,mode=m,message_bytes=n,operation=o,key_index=k,order_index=k,epoch=int(k>=50),native_count=5,cpu_ns_total=5000+k,wall_ns_total=6000+k,successes=5,batch=b,endpoint_calls_before=5*b,prepare_count=int(b==0),free_count=int(b==19))
                                if mutate is not None:r=mutate(r)
                                if r is not None:yield r
        def test_complete_vectors(self):
            v=_key100_quality_vectors(self.rows(),dict(key_processing_order=list(range(100))),'primary');self.assertEqual(len(v),30);self.assertTrue(all(len(x)==100 for x in v.values()))
        def test_A_requires_all40_endpoints(self):
            v=_key100_quality_vectors(self.rows(pair='A'),dict(selected_pair='A',key_processing_order=list(range(100))),'primary')
            self.assertEqual(len(v),40);self.assertIn(('weak',1048576,'verify'),v)
        def test_A_missing_weak_rejected(self):
            with self.assertRaises(ValueError):
                _key100_quality_vectors(self.rows(lambda r:None if r['mode']=='weak'else r,pair='A'),dict(selected_pair='A',key_processing_order=list(range(100))),'primary')
        def test_A_C_pair_mismatch_rejected(self):
            with self.assertRaises(ValueError):
                _key100_quality_vectors(self.rows(pair='A'),dict(selected_pair='C',key_processing_order=list(range(100))),'primary')
        def test_incomplete_endpoint_rejected(self):
            with self.assertRaises(ValueError):_key100_quality_vectors(self.rows(lambda r:None if r['key_index']==99 and r['batch']==19 else r),dict(key_processing_order=list(range(100))),'primary')
        def test_wrong_count_phase_rank_and_state(self):
            for field,v in [('native_count',4),('successes',4),('run_kind','smoke'),('measurement_domain','profile'),('phase','other'),('pair','A'),('key_index',99),('endpoint_calls_before',5),('prepare_count',0),('cpu_ns_total',0)]:
                with self.subTest(field=field),self.assertRaises(ValueError):
                    _key100_quality_vectors(self.rows(lambda r:dict(r,**{field:v})),dict(key_processing_order=list(range(100))),'primary')
        def test_duplicate_key_order_rejected(self):
            with self.assertRaises(ValueError):_key100_quality_vectors(iter([]),dict(key_processing_order=[0]*100),'primary')
        def test_rc0_probe_error_null(self):
            done=type('P',(),dict(returncode=0,stdout='Error: unavailable',stderr=''))()
            with mock.patch.object(subprocess,'run',return_value=done):self.assertIsNotNone(_key100_conditions_command(['test'])['error'])
        def test_vm_counter_delta_not_cumulative(self):
            raw=dict(error=None,stdout='Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:23.\nCompressions:100.\n',returncode=0);v=_key100_parse_vm_stat(raw);w=copy.deepcopy(v);w['cumulative_page_counters']['Compressions']=110
            self.assertEqual(_key100_vm_delta(v,w,5)['counters']['Compressions']['pages_per_second'],2)
            w['cumulative_page_counters']['Compressions']=1;self.assertIsNone(_key100_vm_delta(v,w,5)['counters']['Compressions']['delta_pages'])

    suite=unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (ManagementCLI,ManifestGuards,QualityReplay)])
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({'scope':'management unit regression with test doubles; no cryptographic validation or performance samples','tests_run':result.testsRun,'success':result.wasSuccessful()}))
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    import sys
    if '--check-run-quality' in sys.argv[1:]:
        raise SystemExit(key100_quality_replay_main(sys.argv[1:]))
    elif '--self-test-management' in sys.argv[1:]:
        if sys.argv[1:] != ['--self-test-management']:
            raise SystemExit('--self-test-management is a standalone unit-test entry')
        raise SystemExit(management_selftest())
    elif '--key100' in sys.argv[1:]:
        key100_main()
    else:
        main()
