#!/usr/bin/env python3
"""Validate experiment records against public reference bytes and recorded sources."""
import hashlib
import json
import math
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SIZES = [0, 64, 1024, 16384, 65536, 1048576]
SUITES = {
    0x10001: ('HybridConcat', 'HSC1-ECDSA-P256-SHA256-P1363-MLDSA44-DIRECT'),
    0x10002: ('HybridNested', 'HSN1-ECDSA-P256-SHA256-P1363-MLDSA44-DIRECT'),
    0x20001: ('HybridConcat', 'HSC1-SCHNORR-P256-SHAKE256-MLDSA44-DIRECT'),
    0x20002: ('HybridNested', 'HSN1-SCHNORR-P256-SHAKE256-MLDSA44-DIRECT'),
    0x20003: ('HybridFusion', ''),
}
NAMES = ['ECDSA-P256-SHA256-P1363', 'EC-Schnorr-P256-SHAKE256', 'ML-DSA-44']


def sha(data):
    return hashlib.sha256(data).hexdigest()


def u32(n):
    return struct.pack('>I', n)


def lp(data):
    return u32(len(data)) + data


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, n):
        assert self.pos + n <= len(self.data)
        out = self.data[self.pos:self.pos+n]
        self.pos += n
        return out

    def integer(self):
        return struct.unpack('>I', self.take(4))[0]

    def field(self):
        return self.take(self.integer())


def reference():
    data = (ROOT/'02_测试验证/vectors/single/reference.bin').read_bytes()
    manifest = json.loads((ROOT/'02_测试验证/vectors/single/reference_manifest.json').read_text())
    assert sha(data) == manifest['vector_sha256']
    assert sha((ROOT/'02_测试验证/reference_probe.c').read_bytes()) == manifest['probe_sha256']
    assert manifest['reference_unchanged'] is True and manifest['case_count'] == 30
    r = Reader(data)
    assert r.take(8) == b'SAALIGN1' and r.integer() == 30
    ctx, app = r.field(), r.field()
    assert ctx == b'benchmark' and app == b'hybrid-review'
    out = {}
    for _ in range(30):
        suite, size = r.integer(), r.integer()
        context, pk, sig = r.field(), r.field(), r.field()
        t_hash, pq_hash, mu = r.take(32), r.take(32), r.field()
        assert suite in SUITES and size in SIZES and (suite, size) not in out
        domain, expected_context = SUITES[suite]
        assert context.decode() == expected_context and len(pk) == 1437
        s = Reader(sig)
        assert s.integer() == suite
        trad, pq = s.field(), s.field()
        assert s.pos == len(sig) and len(pq) == 2420
        assert len(trad) == (32 if suite == 0x20003 else 64)
        message = b'\x5a' * size
        t = domain.encode() + b'\x01' + u32(suite) + b'\x01' + lp(app) + lp(ctx) + lp(pk) + message
        nested = domain == 'HybridNested'
        qinput = mu if suite == 0x20003 else lp(t)+lp(trad) if nested else t
        assert len(t) == size+1489
        assert sha(t) == t_hash.hex() and sha(qinput) == pq_hash.hex()
        assert len(mu) == (64 if suite == 0x20003 else 0)
        out[suite, size] = (t, qinput, expected_context)
    assert r.pos == len(data)
    assert set(out) == {(suite, size) for suite in SUITES for size in SIZES}
    return out


def check_series(series, keys, rounds):
    samples = series['samples']
    assert len(samples) == keys*rounds
    assert {(s['key_index'], s['round']) for s in samples} == {
        (key, rnd) for key in range(keys) for rnd in range(rounds)}
    values = sorted(s['mean_us'] for s in samples)
    assert all(math.isfinite(v) and v > 0 for v in values)
    expected = {
        'mean_us': sum(values)/len(values),
        'median_batch_mean_us': values[math.ceil(len(values)*.5)-1],
        'p95_batch_mean_us': values[math.ceil(len(values)*.95)-1],
    }
    for name, value in expected.items():
        assert abs(series[name]-value) <= 1.1e-6, (name, series[name], value)


def main():
    refs = reference()
    data = json.loads((ROOT/'03_实验结果/single/single_benchmark.json').read_text())
    parameters = json.loads((ROOT/'03_实验结果/single/parameters.json').read_text())
    assert data['parameters'] == parameters
    assert parameters['message_sizes'] == SIZES and parameters['message_fill_byte'] == 90
    assert parameters['curve']['order_n'] == 'FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551'
    expected_mldsa = dict(n=256, q=8380417, zeta=1753, d=13, k=4, l=4, eta=2, tau=39,
                         beta=78, gamma1=131072, gamma2=95232, omega=80,
                         signature_bytes=2420, public_key_raw_bytes=1312, external_mu_bytes=64)
    assert all(parameters['mldsa44'][k] == v for k, v in expected_mldsa.items())
    assert [x['spki_bytes'] for x in parameters['actual_key_encodings']] == [91, 91, 1334]
    for name, expected in data['source_sha256'].items():
        assert sha((ROOT/name).read_bytes()) == expected, 'source changed since run: '+name
    method = data['methodology']
    keys, rounds = method['keys_per_profile_per_size'], method['samples_per_key']
    assert set(data['key_generation']) == set(NAMES)
    for record in data['key_generation'].values():
        check_series(record, 1, rounds)
    assert [record['message_bytes'] for record in data['results']] == SIZES
    total_profiles = 0
    for result in data['results']:
        size = result['message_bytes']
        profiles = result['profiles']
        assert len(profiles) == 12 and len({p['id'] for p in profiles}) == 12
        seen = set()
        for p in profiles:
            alg, suite = p['algorithm'], p['reference_suite_id']
            assert alg in NAMES and (alg, suite) not in seen
            seen.add((alg, suite))
            if not suite:
                expected_input = b'\x5a'*size
                kind, source = 'M', 0
                context = SUITES[0x20001][1] if alg == NAMES[2] else ''
            else:
                t, qinput, native = refs[suite, size]
                if alg == NAMES[2]:
                    expected_input, context = qinput, native
                    kind = 'external_mu' if suite == 0x20003 else 'nested_outer' if SUITES[suite][0] == 'HybridNested' else 'T'
                else:
                    assert suite != 0x20003
                    assert alg == NAMES[0 if suite < 0x20000 else 1]
                    expected_input, context, kind = t, '', 'T'
                source = len(t)
            assert p['input_sha256'] == sha(expected_input)
            assert p['input_bytes'] == len(expected_input) and p['input_kind'] == kind
            assert p['native_context'] == context and p['source_t_bytes'] == source
            assert p['signature_bytes'] == (2420 if alg == NAMES[2] else 64)
            assert p['public_key_spki_bytes'] == (1334 if alg == NAMES[2] else 91)
            assert set(p['timings']) == {'sign', 'verify', 'verify_invalid'}
            for series in p['timings'].values():
                check_series(series, keys, rounds)
        expected_pairs = {(a, 0) for a in NAMES} | {(NAMES[2], s) for s in SUITES}
        expected_pairs |= {(NAMES[0 if s < 0x20000 else 1], s) for s in SUITES if s != 0x20003}
        assert seen == expected_pairs
        total_profiles += len(profiles)
    print(f'PASS: {total_profiles} profiles; input bytes/hashes, 30 reference cases, contexts, encodings, ML-DSA parameters and source hashes match')
    print(f'PASS: {keys*rounds} batch means per profile/operation; finite positive timings, exact key/round coverage, means and quantiles checked')
    print('PASS: three separate KeyGen series; parameters.json equals embedded parameters')


if __name__ == '__main__':
    main()
