#!/usr/bin/env python3
"""Validate current-format or preserved historical measurement records.

Historical records keep their original source hashes. Path/entry consolidation
is tracked separately rather than pretending those records measured new code.
"""
from pathlib import Path
import hashlib
import json
import math

ROOT = Path(__file__).resolve().parent.parent
SIZES = [0, 64, 1024, 16384, 65536, 1048576]
OPS = {'sign', 'verify', 'reject_changed_traditional', 'reject_changed_pq'}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_sources(data, record_path):
    expected = data['source_sha256']
    if all((ROOT / p).is_file() and digest(ROOT / p) == h for p, h in expected.items()):
        return 'current-source-match'
    migration = json.loads((ROOT / '05_构建与依赖/源码迁移映射.json').read_text())
    assert migration['raw_records'][record_path.relative_to(ROOT).as_posix()] == digest(record_path)
    for old, value in expected.items():
        entry = migration['families']['hybrid'][old]
        assert entry['original_sha256'] == value, old
        current = ROOT / entry['current_path']
        assert current.is_file() and digest(current) == entry['current_sha256'], str(current)
    return 'historical-source-verified-before-reorganization; current-path-adapted-source-verified-separately'


def check_series(s, keys, rounds):
    rows = s['samples']
    assert len(rows) == keys * rounds
    assert {(x['key_index'], x['round']) for x in rows} == {(k, r) for k in range(keys) for r in range(rounds)}
    values = sorted(x['mean_us'] for x in rows)
    assert all(math.isfinite(x) and x > 0 for x in values)
    assert all(math.isfinite(x['cpu_us']) and x['cpu_us'] >= 0 for x in rows)
    result = {'mean_us': sum(values) / len(values),
              'median_batch_mean_us': values[math.ceil(len(values) / 2) - 1],
              'p95_batch_mean_us': values[math.ceil(.95 * len(values)) - 1],
              'cpu_mean_us': sum(x['cpu_us'] for x in rows) / len(rows)}
    for key, value in result.items():
        assert abs(s[key] - value) < 1.1e-6, key


def check_case(data, keys, rounds):
    check_series(data['key_generation'], keys, 1)
    assert data['process_peak_rss_bytes'] > 0
    assert [r['message_bytes'] for r in data['results']] == SIZES
    pair, mode = data['pair'], data['mode']
    size = {'A': 2816, 'B': 1062, 'C': 2496, 'D': 742, 'E': 2496, 'F': 742}[pair]
    if mode == 'fused' and pair in 'CDEF':
        size -= 32
    public = {'A': 1768, 'B': 1331, 'C': 1437, 'D': 1000, 'E': 1437, 'F': 1000}[pair]
    for row in data['results']:
        assert row['signature_bytes'] == size and row['public_key_bytes'] == public
        assert set(row['timings']) == OPS
        for s in row['timings'].values():
            check_series(s, keys, rounds)


def parse_fields(raw):
    rest, fields = raw[4:], []
    for _ in range(2):
        assert len(rest) >= 4
        n = int.from_bytes(rest[:4], 'big')
        assert n <= len(rest) - 4
        fields.append(rest[4:4+n]); rest = rest[4+n:]
    assert not rest
    return raw[:4], fields


def lp(value):
    return len(value).to_bytes(4, 'big') + value


def check_pair_vector(prefix, pair, mode):
    def read(suffix):
        return Path(str(prefix) + '.' + suffix).read_bytes()
    pk, sig, message, transcript = (read(x) for x in ['public_key.bin', 'signature.bin', 'message.bin', 'transcript.bin'])
    suite = (0x10000000 + (ord(pair) - ord('A')) * 16 + ['concat', 'nested', 'fused'].index(mode)).to_bytes(4, 'big')
    assert parse_fields(pk)[0] == parse_fields(sig)[0] == suite
    t_size = 384 if pair in 'AB' else 64
    q_size = 2420 if pair in 'ACE' else 666
    if mode == 'fused' and pair in 'CDEF':
        t_size = 72 if pair == 'D' else 32
        if pair == 'D':
            q_size = 626
    assert len(parse_fields(sig)[1][0]) == t_size
    assert len(parse_fields(sig)[1][1]) == q_size
    assert message == b'\x5a' * 1024
    assert transcript == b'HybridMatrix\x01' + suite + b'\x01' + lp(b'hybrid-review') + lp(b'benchmark') + lp(pk) + message


def main():
    summary = {'matrix_cells': 0, 'ab_cases': 0, 'df_cases': 0, 'configurations': 0, 'source_verification': []}
    path = ROOT / '03_实验结果/matrix/matrix_benchmark.json'
    if path.exists():
        data = json.loads(path.read_text())
        summary['source_verification'].append(check_sources(data, path))
        assert {(c['pair'], c['mode']) for c in data['cells']} == {(p, m) for p in 'ABCDEF' for m in ['concat', 'nested', 'fused']}
        config = data['methodology']
        assert config['shared_kernel_cells'] == ['C/fused', 'E/fused']
        for case in data['cells']:
            assert case['available']
            check_case(case, config['keys_per_case'], config['samples_per_key'])
        summary['matrix_cells'] = 18; summary['configurations'] += 108
    for group, pairs in [('ab', 'AB'), ('df', 'DF')]:
        folder = ROOT / '03_实验结果' / group
        if not folder.exists():
            continue
        for pair in pairs:
            for mode in ['concat', 'nested', 'fused']:
                prefix = folder / (pair + '_' + mode)
                path = Path(str(prefix) + '.result.json')
                data = json.loads(path.read_text())
                assert (data['pair'], data['mode']) == (pair, mode)
                summary['source_verification'].append(check_sources(data, path))
                config = data['methodology']
                check_case(data, config['keys_per_case'], config['samples_per_key'])
                assert data['checks_passed'] == 54 * config['keys_per_case']
                check_pair_vector(prefix, pair, mode)
                assert 'PASS: %s/%s;' % (pair, mode) in Path(str(prefix) + '.run.log').read_text()
                summary[group + '_cases'] += 1; summary['configurations'] += 6
    (ROOT / '02_测试验证/logs/records-validation.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n')
    print('PASS: %(matrix_cells)d matrix cells, %(ab_cases)d A/B and %(df_cases)d D/F cases; %(configurations)d configurations, batch statistics and public transcripts' % summary)
    print('PASS: historical source provenance retained; current layout verified separately')


if __name__ == '__main__':
    main()
