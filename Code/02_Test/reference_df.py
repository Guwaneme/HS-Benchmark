#!/usr/bin/env python3
"""Verify D/F public vectors without calling mx_verify or its hash helpers.

ECDSA and the public AES mapping use the OpenSSL CLI; Schnorr recovery uses
test-only Python P-256 arithmetic. Falcon uses only the raw vendor API.
"""
import argparse
import hashlib
import subprocess
import tempfile
from pathlib import Path
from check_records import ROOT, lp, parse_fields
from reference_fused import P, N, B, add, mul, compressed


def shake(value, length):
    return hashlib.shake_256(value).digest(length)


def command(args, expected=0):
    result = subprocess.run([str(x) for x in args], capture_output=True)
    assert result.returncode == expected, (args, result.returncode, result.stderr.decode(errors='replace'))
    return result


def der_integer(value):
    raw = value.to_bytes(32, 'big').lstrip(b'\0') or b'\0'
    if raw[0] & 0x80:
        raw = b'\0' + raw
    return b'\x02' + bytes([len(raw)]) + raw


def ecdsa_signature(raw):
    assert len(raw) == 64
    r, s = int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big')
    assert 0 < r < N and 0 < s < N
    body = der_integer(r) + der_integer(s)
    return b'\x30' + bytes([len(body)]) + body


def recover(point, response, challenge):
    assert len(response) == len(challenge) == 32
    x, c = int.from_bytes(response, 'big'), int.from_bytes(challenge, 'big')
    assert x < N
    r = add(mul(x), mul((-c) % N, point))
    assert r is not None
    return compressed(r)


def verify_case(folder, pair, mode, openssl, falcon, work):
    prefix = folder / (pair + '_' + mode)
    def read(suffix):
        return Path(str(prefix) + '.' + suffix).read_bytes()
    def save(name, value):
        path = work / name
        path.write_bytes(value)
        return path
    pk, sig, message, t = (read(x) for x in ['public_key.bin', 'signature.bin', 'message.bin', 'transcript.bin'])
    suite, (ec_der, raw_fpk) = parse_fields(pk)
    sig_suite, (traditional, pq) = parse_fields(sig)
    assert suite == sig_suite == (0x10000000 + (ord(pair)-ord('A'))*16 + ['concat', 'nested', 'fused'].index(mode)).to_bytes(4, 'big')
    assert t.startswith(b'HybridMatrix\x01' + suite + b'\x01')
    rest = t[18:]
    def field():
        nonlocal rest
        assert len(rest) >= 4
        length = int.from_bytes(rest[:4], 'big')
        assert len(rest) >= 4 + length
        value, rest = rest[4:4+length], rest[4+length:]
        return value
    app, context, encoded_pk = field(), field(), field()
    assert encoded_pk == pk and rest == message
    assert t == b'HybridMatrix\x01' + suite + b'\x01' + lp(app) + lp(context) + lp(pk) + message
    assert len(message) == 1024
    assert len(ec_der) == 91 and len(raw_fpk) == 897
    point_raw = ec_der[-65:]
    assert point_raw[0] == 4
    point = (int.from_bytes(point_raw[1:33], 'big'), int.from_bytes(point_raw[33:], 'big'))
    assert all(0 <= v < P for v in point)
    assert (point[1]**2 - point[0]**3 + 3*point[0] - B) % P == 0
    q_message = lp(t) + lp(traditional) if mode == 'nested' else t
    legacy_q_message = None
    if pair == 'D':
        if mode == 'fused':
            assert len(traditional) == 72 and len(pq) == 626
            shared = save('shared.bin', traditional[:40])
            salt = work / 'salt.bin'
            command([openssl, 'enc', '-aes-256-ctr', '-K', '00'*32, '-iv', '00'*16,
                     '-nosalt', '-in', shared, '-out', salt])
            assert salt.stat().st_size == 40
            pq = pq[:1] + salt.read_bytes() + pq[1:]
            traditional = traditional[:32] + traditional[40:]
        public_file = save('ec.der', ec_der)
        sig_file = save('ecdsa.der', ecdsa_signature(traditional))
        message_file = save('t.bin', t)
        base = [openssl, 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', public_file,
                '-rawin', '-digest', 'sha256', '-in', message_file, '-sigfile', sig_file]
        command(base)
        message_file.write_bytes(t + b'!')
        command(base, expected=1)
        traditional_check = 'native ECDSA/SHA-256'
    elif mode == 'fused':
        assert len(traditional) == 32
        challenge = shake(b'BoP2/H3' + pq, 32)
        r = recover(point, traditional, challenge)
        # Figure 6's single message oracle; T canonically contains both keys.
        q_message = shake(b'BoP2/H2' + t + r, 64)
        legacy_q_message = shake(b'BoP2/H2' + shake(b'BoP2/H1' + t, 64) + r, 64)
        traditional_check = 'independent Figure-6 BoP-2 recovery and direct SHAKE binding'
    else:
        assert len(traditional) == 64
        challenge, response = traditional[:32], traditional[32:]
        r = recover(point, response, challenge)
        assert challenge == shake(compressed(point) + r + t, 32)
        assert challenge != shake(compressed(point) + r + t + b'!', 32)
        traditional_check = 'independent Schnorr equation and challenge'
    assert len(pq) == 666
    pub_file, pq_file, input_file = save('falcon.pk', raw_fpk), save('falcon.sig', pq), save('falcon.msg', q_message)
    base = [falcon, pub_file, pq_file, input_file]
    command(base)
    if legacy_q_message is not None:
        input_file.write_bytes(legacy_q_message)
        command(base, expected=1)
    input_file.write_bytes(q_message + b'!')
    command(base, expected=1)
    input_file.write_bytes(q_message)
    damaged = bytearray(pq); damaged[-1] ^= 1
    pq_file.write_bytes(damaged)
    command(base, expected=1)
    print('PASS: %s/%s: %s; raw Falcon verify; changed-input/signature rejection' % (pair, mode, traditional_check))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--openssl', required=True)
    parser.add_argument('--falcon', required=True)
    parser.add_argument('--folder', help='Explicit historical public-vector folder; old F/prehash vectors are expected to fail the current construction')
    parser.add_argument('--interop', help='Current interop_all executable; otherwise compile a temporary generator against the Falcon helper sibling libmatrix.a')
    args = parser.parse_args()
    if args.folder and args.interop:
        parser.error('--folder and --interop are alternatives')
    openssl, falcon = Path(args.openssl).resolve(), Path(args.falcon).resolve()
    with tempfile.TemporaryDirectory(prefix='hybrid-df-reference-') as temp:
        work = Path(temp)
        if args.folder:
            folder = Path(args.folder).resolve()
        else:
            interop = Path(args.interop).resolve() if args.interop else work/'interop_all'
            if not args.interop:
                prefix = openssl.parent.parent
                library = falcon.parent/'libmatrix.a'
                assert library.is_file(), 'Supply --interop or place the current libmatrix.a beside the Falcon helper'
                command(['cc', '-O2', '-std=c11', '-D_POSIX_C_SOURCE=200809L', '-D_DARWIN_C_SOURCE',
                         '-I'+str(prefix/'include'), '-I'+str(ROOT/'01_实现代码/hybrid'), '-I'+str(ROOT/'01_实现代码/shared'),
                         ROOT/'02_测试验证/interop_all.c', library, '-L'+str(prefix/'lib'), '-Wl,-rpath,'+str(prefix/'lib'),
                         '-lcrypto', '-lm', '-o', interop])
            folder = work/'current_vectors'
            folder.mkdir()
            for pair in 'DF':
                for mode in ['concat', 'nested', 'fused']:
                    generated = work/(pair+'_'+mode)
                    command([interop, 'generate', pair, mode, generated, 1024])
                    for old, new in [('pk.bin','public_key.bin'), ('sig.bin','signature.bin'),
                                     ('message.bin','message.bin'), ('input.bin','transcript.bin')]:
                        Path(str(folder/(pair+'_'+mode))+'.'+new).write_bytes((generated/old).read_bytes())
        for pair in 'DF':
            for mode in ['concat', 'nested', 'fused']:
                verify_case(folder, pair, mode, openssl, falcon, work)
    print('PASS: six D/F public vectors independently checked; no hybrid verifier linked into Falcon helper')


if __name__ == '__main__':
    main()
