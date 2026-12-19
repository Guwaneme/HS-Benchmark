#!/usr/bin/env python3
"""Independent test-only P-256 arithmetic + hashlib + OpenSSL CLI external-mu.

Cross-checks C -> Python and Python -> C. The fixed EC secret/nonce below are
public test values only. Real signing uses BN_priv_rand_range_ex in C.
"""
import argparse
import hashlib
import subprocess
import tempfile
from pathlib import Path

P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
SUITE = (0x00020003).to_bytes(4, 'big')
DOMAIN = b'HybridFusion'
M, CTX, APP = bytes.fromhex('0001ff80434a5300'), bytes.fromhex('ff0001'), bytes.fromhex('690064')


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x, y = a
    u, v = b
    if x == u and (y + v) % P == 0:
        return None
    slope = ((3*x*x - 3)*pow(2*y, -1, P) if a == b else (v-y)*pow(u-x, -1, P)) % P
    z = (slope*slope - x - u) % P
    return z, (slope*(x-z) - y) % P


def mul(k, point=G):
    result = None
    while k:
        if k & 1:
            result = add(result, point)
        point = add(point, point)
        k >>= 1
    return result


def compressed(point):
    assert point is not None
    return bytes([2 | (point[1] & 1)]) + point[0].to_bytes(32, 'big')


def lp(x):
    return len(x).to_bytes(4, 'big') + x


def transcript(pk):
    return DOMAIN + b'\x01' + SUITE + b'\x01' + lp(APP) + lp(CTX) + lp(pk) + M


def fields(data):
    assert data[:4] == SUITE
    n = int.from_bytes(data[4:8], 'big')
    a = data[8:8+n]
    i = 8+n
    m = int.from_bytes(data[i:i+4], 'big')
    b = data[i+4:i+4+m]
    assert len(data) == i+4+m
    return a, b


def run(command):
    r = subprocess.run(command, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(' '.join(str(x) for x in command) + '\n' + r.stderr + r.stdout)
    return r.stdout


def mu_for(point, raw_pq, r, t):
    tr = hashlib.shake_256(compressed(point) + raw_pq).digest(64)
    return hashlib.shake_256(tr + compressed(r) + t).digest(64)


def main():
    global SUITE, DOMAIN
    parser = argparse.ArgumentParser()
    parser.add_argument('--openssl', required=True)
    parser.add_argument('--interop', required=True)
    parser.add_argument('--matrix-profile', choices=['C', 'E'])
    args = parser.parse_args()
    profile_args = []
    if args.matrix_profile:
        pair = ord(args.matrix_profile) - ord('A')
        SUITE = (0x10000000 + pair * 16 + 2).to_bytes(4, 'big')
        DOMAIN = b'HybridMatrix'
        profile_args = [args.matrix_profile]
    openssl, interop = str(Path(args.openssl).resolve()), str(Path(args.interop).resolve())
    with tempfile.TemporaryDirectory(prefix='hs-reference-') as folder:
        folder = Path(folder)
        cdir, pdir = folder/'c', folder/'python'
        run([interop, 'generate', str(cdir)] + profile_args)
        pk = (cdir/'pk.bin').read_bytes()
        t = transcript(pk)
        assert t == (cdir/'input.bin').read_bytes()
        ec_der, pq_der = fields(pk)
        assert len(ec_der) == 91 and len(pq_der) == 1334
        point_raw = ec_der[-65:]
        assert point_raw[0] == 4
        point = (int.from_bytes(point_raw[1:33], 'big'), int.from_bytes(point_raw[33:], 'big'))
        assert (point[1]**2 - point[0]**3 + 3*point[0] - B) % P == 0
        x, qsig = fields((cdir/'sig.bin').read_bytes())
        scalar = int.from_bytes(x, 'big')
        assert len(x) == 32 and len(qsig) == 2420 and scalar < N
        challenge = int.from_bytes(qsig[:32], 'big')
        r = add(mul(scalar), mul((-challenge) % N, point))
        (cdir/'mu.bin').write_bytes(mu_for(point, pq_der[-1312:], r, t))
        (cdir/'q.bin').write_bytes(qsig)
        run([openssl, 'pkeyutl', '-verify', '-pubin', '-inkey', str(cdir/'pq.der'), '-keyform', 'DER',
             '-rawin', '-in', str(cdir/'mu.bin'), '-sigfile', str(cdir/'q.bin'), '-pkeyopt', 'mu:1'])
        print('PASS: C signature verified by independent Python EC/hash and native ML-DSA external-mu')

        pdir.mkdir()
        private = pdir/'pq.pem'
        run([openssl, 'genpkey', '-algorithm', 'ML-DSA-44', '-out', str(private)])
        run([openssl, 'pkey', '-in', str(private), '-pubout', '-outform', 'DER', '-out', str(pdir/'pq.der')])
        pq_der = (pdir/'pq.der').read_bytes()
        # EC test secret = 1, test nonce = 7; never used by production signing.
        ec_der = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d030107034200') + b'\x04' + G[0].to_bytes(32, 'big') + G[1].to_bytes(32, 'big')
        pk = SUITE + lp(ec_der) + lp(pq_der)
        t = transcript(pk)
        (pdir/'pk.bin').write_bytes(pk)
        (pdir/'input.bin').write_bytes(t)
        (pdir/'mu.bin').write_bytes(mu_for(G, pq_der[-1312:], mul(7), t))
        run([openssl, 'pkeyutl', '-sign', '-inkey', str(private), '-rawin', '-in', str(pdir/'mu.bin'),
             '-out', str(pdir/'q.bin'), '-pkeyopt', 'mu:1', '-pkeyopt', 'deterministic:1'])
        qsig = (pdir/'q.bin').read_bytes()
        x = ((7 + int.from_bytes(qsig[:32], 'big')) % N).to_bytes(32, 'big')
        (pdir/'sig.bin').write_bytes(SUITE + lp(x) + lp(qsig))
        run([interop, 'verify', str(pdir)] + profile_args)
        print('PASS: independently generated Python/native-ML-DSA signature verified by C')
    print('PASS: %s two-way reference check; no private test keys retained' % (args.matrix_profile or 'legacy'))


if __name__ == '__main__':
    main()
