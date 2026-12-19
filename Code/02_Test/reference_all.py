#!/usr/bin/env python3
"""Independent reconstruction and two-way checks for all 19 local profiles.

Only component primitives call OpenSSL/Falcon. No MX or HS transcript/hash
routine is used in the Python reference. Fixed EC d=1 and nonce=7 below are
public test constants, never used in the production implementation.
"""
from pathlib import Path
import argparse
import hashlib
import json
import subprocess
import tempfile
from datetime import datetime, timezone
from check_records import ROOT, lp, parse_fields
from reference_fused import P, N, B, G, add, mul, compressed
from reference_df import ecdsa_signature, recover

SIZES = [0, 64, 1024, 16384, 65536, 1048576]
MODES = ['concat', 'nested', 'fused']
CTX, APP = bytes([0, 255, 1]), bytes([105, 0, 100])
EC_DER = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d030107034200') + b'\x04' + G[0].to_bytes(32, 'big') + G[1].to_bytes(32, 'big')
COUNTS = {'native_component_verifications': 0, 'native_negative_checks': 0, 'C_negative_checks': 0}


def shake(data, size):
    return hashlib.shake_256(data).digest(size)


def run(args, expected=0):
    result = subprocess.run([str(x) for x in args], capture_output=True)
    assert result.returncode == expected, (args, result.returncode, result.stdout.decode(errors='replace'), result.stderr.decode(errors='replace'))
    return result.stdout


def save(folder, name, data):
    path = folder / name
    path.write_bytes(data)
    return path


def suite(pair, mode):
    return (0x10000000 + (ord(pair)-65)*16 + ['concat','nested','fused','weak'].index(mode)).to_bytes(4, 'big')


def transcript(pk, message, context=CTX, app=APP):
    return b'HybridMatrix\x01' + pk[:4] + b'\x01' + lp(app) + lp(context) + lp(pk) + message


def pack(identifier, first, second):
    return identifier + lp(first) + lp(second)


def der_items(data, tag=0x30):
    def take(data):
        assert len(data) >= 2
        tag, length, offset = data[0], data[1], 2
        if length & 128:
            count = length & 127
            assert 0 < count <= 4 and len(data) >= 2+count
            length = int.from_bytes(data[2:2+count], 'big'); offset += count
        assert len(data) >= offset+length
        return tag, data[offset:offset+length], data[offset+length:]
    actual, body, remaining = take(data)
    assert actual == tag and not remaining
    items = []
    while body:
        child, value, body = take(body); items.append((child, value))
    return items


def raw_public(der):
    children = der_items(der)
    assert len(children) == 2 and children[1][0] == 3 and children[1][1][0] == 0
    return children[1][1][1:]


def rsa_parameters(der):
    values = der_items(raw_public(der))
    assert len(values) == 2 and all(t == 2 for t, _ in values)
    n, e = (int.from_bytes(v, 'big') for _, v in values)
    assert n.bit_length() == 3072 and e >= 3 and e % 2
    return n, e


def mgf(seed, size):
    return b''.join(hashlib.sha256(seed+i.to_bytes(4, 'big')).digest() for i in range((size+31)//32))[:size]


def pss_salt(public, signature):
    n, e = rsa_parameters(public)
    value = int.from_bytes(signature, 'big')
    assert len(signature) == 384 and value < n
    em = pow(value, e, n).to_bytes(384, 'big')
    assert em[-1] == 0xbc and not em[0] & 128
    db = bytearray(x ^ y for x, y in zip(em[:351], mgf(em[351:383], 351)))
    db[0] &= 127
    assert db[:319] == b'\0'*318 + b'\1'
    return bytes(db[-32:])


def pss_encode(message, salt):
    h = hashlib.sha256(b'\0'*8 + hashlib.sha256(message).digest() + salt).digest()
    db = b'\0'*318 + b'\1' + salt
    masked = bytearray(x ^ y for x, y in zip(db, mgf(h, 351))); masked[0] &= 127
    return bytes(masked) + h + b'\xbc'


class Native:
    def __init__(self, openssl, falcon, folder):
        self.openssl, self.falcon, self.folder = openssl, falcon, folder

    def aes(self, shared):
        source = save(self.folder, 'aes.in', shared); output = self.folder/'aes.out'
        run([self.openssl, 'enc', '-aes-256-ctr', '-K', '00'*32, '-iv', '00'*16, '-nosalt', '-in', source, '-out', output])
        return output.read_bytes()

    def verify(self, public, message, signature, algorithm, context=None, mu=False, expected=0):
        pk = save(self.folder, 'primitive.pk', public)
        msg = save(self.folder, 'primitive.msg', message)
        sig = save(self.folder, 'primitive.sig', signature)
        if algorithm == 'Falcon':
            command = [self.falcon, pk, sig, msg]
        else:
            command = [self.openssl, 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', pk, '-rawin', '-in', msg, '-sigfile', sig]
            if algorithm in ['RSA', 'ECDSA']:
                command += ['-digest', 'sha256']
            if algorithm == 'RSA':
                command += ['-pkeyopt', 'rsa_padding_mode:pss', '-pkeyopt', 'rsa_pss_saltlen:32', '-pkeyopt', 'rsa_mgf1_md:sha256']
            if context is not None:
                command += ['-pkeyopt', 'context-string:'+context]
            if mu:
                command += ['-pkeyopt', 'mu:1']
        run(command, expected)
        COUNTS['native_component_verifications' if expected == 0 else 'native_negative_checks'] += 1

    def sign(self, private, message, algorithm, context=None, mu=False, nonce=None, raw_rsa=False):
        msg = save(self.folder, 'sign.msg', message); output = self.folder/'sign.sig'
        if algorithm == 'Falcon':
            command = [self.falcon, 'sign', private, msg, output]
            if nonce is not None:
                command.append(save(self.folder, 'nonce.bin', nonce))
        else:
            command = [self.openssl, 'pkeyutl', '-sign', '-inkey', private, '-in', msg, '-out', output]
            if raw_rsa:
                # pkeyutl limits non-raw input to a digest-sized buffer. The
                # native raw-RSA CLI accepts the independently encoded 384 B EM.
                command = [self.openssl, 'rsautl', '-sign', '-raw', '-inkey', private, '-in', msg, '-out', output]
            else:
                command += ['-rawin']
                if algorithm == 'RSA':
                    command += ['-digest', 'sha256', '-pkeyopt', 'rsa_padding_mode:pss', '-pkeyopt', 'rsa_pss_saltlen:32', '-pkeyopt', 'rsa_mgf1_md:sha256']
                if context is not None:
                    command += ['-pkeyopt', 'context-string:'+context]
                if mu:
                    command += ['-pkeyopt', 'mu:1']
        run(command)
        return output.read_bytes()


def independent_verify(folder, pair, mode, native):
    pk, signature, message, context, app, supplied = ((folder/name).read_bytes() for name in ['pk.bin','sig.bin','message.bin','context.bin','app.bin','input.bin'])
    identifier, (tpk, qpk) = parse_fields(pk)
    sig_id, (traditional, quantum) = parse_fields(signature)
    assert identifier == sig_id == suite(pair, mode)
    t = transcript(pk, message, context, app); assert t == supplied
    q_message = lp(t) + lp(traditional) if mode == 'nested' else traditional if mode == 'weak' else t
    use_mu = False
    if pair in 'AB':
        t_message = t
        if mode == 'fused':
            salt = pss_salt(tpk, traditional)
            digest = shake(b'BoP3/H1'+t, 64)
            q_message = digest + salt
            t_message = shake(b'BoP3/H2'+digest+quantum+salt, 64)
        native.verify(tpk, t_message, traditional, 'RSA')
        native.verify(tpk, t_message+b'!', traditional, 'RSA', expected=1)
    else:
        point_raw = raw_public(tpk)
        assert len(point_raw) == 65 and point_raw[0] == 4
        point = (int.from_bytes(point_raw[1:33], 'big'), int.from_bytes(point_raw[33:], 'big'))
        assert all(0 <= v < P for v in point) and (point[1]**2-point[0]**3+3*point[0]-B) % P == 0
        if pair in 'CD' and not (pair == 'C' and mode == 'fused'):
            if mode == 'fused':
                assert len(traditional) == 72 and len(quantum) == 626
                quantum = quantum[:1] + native.aes(traditional[:40]) + quantum[1:]
                traditional = traditional[:32] + traditional[40:]
            der = ecdsa_signature(traditional)
            native.verify(tpk, t, der, 'ECDSA')
            native.verify(tpk, t+b'!', der, 'ECDSA', expected=1)
        elif mode == 'fused' and pair in 'CE':
            r = recover(point, traditional, quantum[:32])
            tr = shake(compressed(point)+raw_public(qpk), 64)
            q_message = shake(tr+r+t, 64); use_mu = True
        elif mode == 'fused':
            r = recover(point, traditional, shake(b'BoP2/H3'+quantum, 32))
            q_message = shake(b'BoP2/H2'+t+r, 64)
        else:
            assert len(traditional) == 64
            c, x = traditional[:32], traditional[32:]
            r = recover(point, x, c)
            assert shake(compressed(point)+r+t, 32) == c
            assert shake(compressed(point)+r+t+b'!', 32) != c
    algorithm = 'Falcon' if pair in 'BDF' else 'ML-DSA'
    context = None if algorithm == 'Falcon' or use_mu else f'HybridMatrix/{pair}/{["concat","nested","fused","weak"].index(mode)}'
    native.verify(qpk, q_message, quantum, algorithm, context, use_mu)
    if mode in ('nested','weak'):
        wrong_outer=traditional if mode=='nested' else lp(t)+lp(traditional)
        native.verify(qpk, wrong_outer, quantum, algorithm, context, use_mu, expected=1)
    bad = bytearray(q_message); bad[-1] ^= 1
    native.verify(qpk, bytes(bad), quantum, algorithm, context, use_mu, expected=1)
    bad = bytearray(quantum); bad[-1] ^= 1
    native.verify(qpk, q_message, bytes(bad), algorithm, context, use_mu, expected=1)


def reference_signature(folder, pair, mode, native):
    if pair in 'AB':
        secret = folder/'rsa.pem'; tpk_path = folder/'rsa.der'
        run([native.openssl, 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072', '-out', secret])
        secret.chmod(0o600)
        run([native.openssl, 'pkey', '-in', secret, '-pubout', '-outform', 'DER', '-out', tpk_path]); tpk=tpk_path.read_bytes()
    else:
        tpk=EC_DER; secret=None
    qsecret = folder/'quantum.key'; qpublic=folder/'quantum.der'
    falcon = pair in 'BDF'
    if falcon:
        run([native.falcon, 'keygen', qpublic, qsecret])
    else:
        run([native.openssl, 'genpkey', '-algorithm', 'ML-DSA-44', '-out', qsecret]); qsecret.chmod(0o600)
        run([native.openssl, 'pkey', '-in', qsecret, '-pubout', '-outform', 'DER', '-out', qpublic])
    qpk=qpublic.read_bytes(); pk=pack(suite(pair,mode),tpk,qpk)
    message=bytes((37*i+1024)&255 for i in range(1024));t=transcript(pk,message)
    algorithm='Falcon' if falcon else 'ML-DSA'
    qcontext=None if falcon else f'HybridMatrix/{pair}/{["concat","nested","fused","weak"].index(mode)}'
    r_point=compressed(mul(7))
    def ecdsa():
        r=mul(7)[0]%N;s=(pow(7,-1,N)*(int.from_bytes(hashlib.sha256(t).digest(),'big')+r))%N
        return r.to_bytes(32,'big')+s.to_bytes(32,'big')
    if mode != 'fused':
        if pair in 'AB':traditional=native.sign(secret,t,'RSA')
        elif pair in 'CD':traditional=ecdsa()
        else:
            c=shake(compressed(G)+r_point+t,32);traditional=c+((7+int.from_bytes(c,'big'))%N).to_bytes(32,'big')
        q_message=lp(t)+lp(traditional) if mode=='nested' else traditional if mode=='weak' else t
        quantum=native.sign(qsecret,q_message,algorithm,qcontext)
    elif pair in 'AB':
        salt=hashlib.sha256(('public-test-salt/'+pair).encode()).digest()
        digest=shake(b'BoP3/H1'+t,64);quantum=native.sign(qsecret,digest+salt,algorithm,qcontext)
        h=shake(b'BoP3/H2'+digest+quantum+salt,64)
        traditional=native.sign(secret,pss_encode(h,salt),'RSA',raw_rsa=True)
        assert pss_salt(tpk,traditional)==salt
    elif pair in 'CE':
        tr=shake(compressed(G)+raw_public(qpk),64)
        quantum=native.sign(qsecret,shake(tr+r_point+t,64),'ML-DSA',mu=True)
        traditional=((7+int.from_bytes(quantum[:32],'big'))%N).to_bytes(32,'big')
    elif pair == 'D':
        esig=ecdsa();shared=esig[:32]+b'REF-TAU!'
        qsig=native.sign(qsecret,t,'Falcon',nonce=native.aes(shared))
        traditional=shared+esig[32:];quantum=qsig[:1]+qsig[41:]
    else:
        quantum=native.sign(qsecret,shake(b'BoP2/H2'+t+r_point,64),'Falcon')
        traditional=((7+int.from_bytes(shake(b'BoP2/H3'+quantum,32),'big'))%N).to_bytes(32,'big')
    for name,value in [('pk.bin',pk),('sig.bin',pack(suite(pair,mode),traditional,quantum)),('message.bin',message),('context.bin',CTX),('app.bin',APP),('input.bin',t)]:save(folder,name,value)
    return qsecret, t, r_point


def legacy_fused_signature(qsecret, t, r_point, native):
    """Public d=1/k=7 test counterexample, NOT a production signing path.

    Sign the former H_msg(H_pre(T)||R) variant independently so the current
    Figure-6 C verifier must reject it despite valid raw Falcon/Schnorr parts.
    """
    old_message=shake(b'BoP2/H2'+shake(b'BoP2/H1'+t,64)+r_point,64)
    quantum=native.sign(qsecret,old_message,'Falcon')
    challenge=shake(b'BoP2/H3'+quantum,32)
    response=((7+int.from_bytes(challenge,'big'))%N).to_bytes(32,'big')
    assert recover(G,response,challenge)==r_point
    return pack(suite('F','fused'),response,quantum),old_message,quantum


def build(interop, falcon, openssl_prefix, undefined=False):
    interop.parent.mkdir(parents=True,exist_ok=True)
    flags=['cc','-O2','-g','-std=c11','-Wall','-Wextra','-Wpedantic','-D_POSIX_C_SOURCE=200809L','-D_DARWIN_C_SOURCE',
           '-I'+str(openssl_prefix/'include'),'-I'+str(ROOT/'01_实现代码/hybrid'),'-I'+str(ROOT/'01_实现代码/shared'),'-I'+str(ROOT/'01_实现代码/vendor/falcon')]
    link=['-L'+str(openssl_prefix/'lib'),'-Wl,-rpath,'+str(openssl_prefix/'lib'),'-lcrypto','-lm']
    if undefined:flags+=['-fsanitize=undefined','-fno-sanitize-recover=all']
    build_root=interop.parent
    run(flags+[ROOT/'02_测试验证/interop_all.c',build_root/'libmatrix.a']+link+['-o',interop])
    fobjects=sorted((build_root/'falcon').glob('falcon_*.o'));assert len(fobjects)==10
    run(flags+[ROOT/'02_测试验证/reference_falcon_bridge.c']+fobjects+link+['-o',falcon])


def pinned_openssl_prefix():
    import os
    prefix=(ROOT/'05_构建与依赖/openssl').resolve()
    override=os.environ.get('OPENSSL_PREFIX')
    if override and Path(override).resolve()!=prefix:
        raise ValueError('Reference/NIST tests pin the project OpenSSL prefix; refusing mixed backend: '+override)
    return prefix


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--build-dir',default='05_构建与依赖/build/revalidation')
    parser.add_argument('--report',type=Path,help='Optional explicit report path; use TMP for ad-hoc regression')
    parser.add_argument('--sanitize-undefined',action='store_true',help='Use with an independently UBSan-built archive; does not alter production builds')
    args=parser.parse_args();build_dir=(ROOT/args.build_dir).resolve()
    interop,falcon=build_dir/'interop_all',build_dir/'reference_falcon_bridge'
    openssl_prefix=pinned_openssl_prefix();build(interop,falcon,openssl_prefix,args.sanitize_undefined)
    report={'started_utc':datetime.now(timezone.utc).isoformat(),'cases':[]}
    with tempfile.TemporaryDirectory(prefix='hybrid-reference-all-') as temporary:
        base=Path(temporary);native=Native(openssl_prefix/'bin/openssl',falcon,base)
        rejected_folder=base/'unknown-mode-must-not-exist'
        rejected=subprocess.run([str(interop),'generate','A','typo-not-weak',str(rejected_folder),'64'],capture_output=True)
        assert rejected.returncode!=0 and not rejected_folder.exists(),'Unknown mode must fail before generating outputs'
        report['test_cli_unknown_mode_rejected_before_output']=True
        for pair in 'ABCDEF':
            for mode in MODES+(['weak'] if pair=='A' else []):
                for size in SIZES:
                    folder=base/'c';folder.mkdir(exist_ok=True)
                    run([interop,'generate',pair,mode,folder,size]);independent_verify(folder,pair,mode,native)
                folder=base/'reference';folder.mkdir(exist_ok=True)
                qsecret,t,r=reference_signature(folder,pair,mode,native)
                independent_verify(folder,pair,mode,native)
                run([interop,'verify',pair,mode,folder])
                signature=(folder/'sig.bin').read_bytes()
                bad=bytearray(signature);bad[-1]^=1;save(folder,'sig.bin',bad)
                run([interop,'verify',pair,mode,folder],expected=1);COUNTS['C_negative_checks']+=1
                save(folder,'sig.bin',signature)
                for name,original,changed in [('message.bin',(folder/'message.bin').read_bytes(),b'changed'),('context.bin',CTX,CTX+b'!'),('app.bin',APP,APP+b'!')]:
                    save(folder,name,changed)
                    pk=(folder/'pk.bin').read_bytes()
                    save(folder,'input.bin',transcript(pk,(folder/'message.bin').read_bytes(),(folder/'context.bin').read_bytes(),(folder/'app.bin').read_bytes()))
                    run([interop,'verify',pair,mode,folder],expected=1);COUNTS['C_negative_checks']+=1
                    save(folder,name,original)
                save(folder,'input.bin',t)
                if pair=='A' and mode in ('nested','weak'):
                    alternate='weak' if mode=='nested' else 'nested'
                    public=(folder/'pk.bin').read_bytes();alt_public=suite(pair,alternate)+public[4:]
                    save(folder,'pk.bin',alt_public);save(folder,'sig.bin',suite(pair,alternate)+signature[4:])
                    save(folder,'input.bin',transcript(alt_public,(folder/'message.bin').read_bytes(),CTX,APP))
                    run([interop,'verify',pair,alternate,folder],expected=1);COUNTS['C_negative_checks']+=1
                    save(folder,'pk.bin',public);save(folder,'sig.bin',signature);save(folder,'input.bin',t)
                if pair=='F' and mode=='fused':
                    legacy,old_message,q=legacy_fused_signature(qsecret,t,r,native)
                    native.verify((folder/'quantum.der').read_bytes(),old_message,q,'Falcon')
                    save(folder,'sig.bin',legacy)
                    run([interop,'verify',pair,mode,folder],expected=1)
                    COUNTS['C_negative_checks']+=1
                    save(folder,'sig.bin',signature)
                    report['F_fused_Figure6']={'extra_message_prehash':False,'direct_Figure6_reference_accepted':True,
                       'legacy_reference_Falcon_and_Schnorr_equation_checked':True,'legacy_extra_prehash_signature_rejected':True,
                       'local_profile':'H_msg(T||R), challenge=H_chal(sigmaQ); T canonically encodes both public keys and app/context',
                       'meaning':'Figure 6 message/challenge dependency with local P-256, encoding and domain parameters; old-prehash measurements are not current results'}
                report['cases'].append({'pair':pair,'mode':mode,'C_to_reference_message_sizes':SIZES,'reference_to_C':True})
                print('PASS: %s/%s; six C->reference lengths; independently generated reference->C signature; changed inputs rejected'%(pair,mode),flush=True)
    report.update(COUNTS);report['completed_utc']=datetime.now(timezone.utc).isoformat()
    report['C_to_reference_vectors']=114;report['reference_to_C_vectors']=19
    report['A_weak']={'traditional_RSA_verifies_T':True,'PQ_verifies_only_traditional_signature':True,'strong_outer_rejected_with_same_native_context':True,'cross_strong_weak_bundle_relabel_rejected_both_directions':True}
    report['shared_primitive_backends']='OpenSSL and original Falcon; independent combiner/parser/hash/EC arithmetic, not a second ML-DSA/Falcon implementation'
    report['openssl_prefix']=str(openssl_prefix)
    report['backend_library_sha256']=hashlib.sha256((openssl_prefix/'lib/libcrypto.3.dylib').read_bytes()).hexdigest()
    report['source_sha256']={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for base in [ROOT/'01_实现代码',ROOT/'02_测试验证'] for p in base.rglob('*') if p.is_file() and p.suffix in ['.c','.h','.py']}
    destination=args.report or ROOT/'02_测试验证/logs/revalidation-reference-all.json';destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
    print('PASS: 114 forward vectors and 19 reverse vectors; A/weak input binding, F/fused Figure-6 and legacy-prehash rejection',flush=True)



NIST_COMMIT = 'c719d09ba78c58c8a2083f0967c23fafb2e088bc'
NIST_FAMILIES = ['ML-DSA-keyGen-FIPS204', 'ML-DSA-sigGen-FIPS204', 'ML-DSA-sigVer-FIPS204', 'ECDSA-SigVer-FIPS186-5', 'ECDSA-KeyVer-FIPS186-5']
NIST_FILES = {'ML-DSA-keyGen-FIPS204/prompt.json': 'e452891e6849605ece0dedaf0d4cd216cda283abd950d7503921e7b46a3f7953', 'ML-DSA-sigGen-FIPS204/prompt.json': 'ac916a58f4db15d30684686deaec4426b8d713932f0389ff2728e93abd7f62d6', 'ML-DSA-sigGen-FIPS204/expectedResults.json': '17bf0355c6e30c58bf2947d01c1018c0290cb675faf1801a480ab2887e435261', 'ML-DSA-sigVer-FIPS204/prompt.json': 'c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb', 'ML-DSA-sigVer-FIPS204/expectedResults.json': '09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013', 'ECDSA-SigVer-FIPS186-5/prompt.json': '2547cabd9a6006943ff611d4990fad18162b51a614cd2d7986769a3e94dee7e3', 'ECDSA-SigVer-FIPS186-5/expectedResults.json': 'c4f2e21e9c6391a5349a81237b5c508466ce05f0d6eb6dbcecb17b458a6c5171', 'ECDSA-KeyVer-FIPS186-5/prompt.json': '066e3aef9fc8de4c4788d25759e5160fd59d70c1abc8ffcc766f1532cd2e32ab', 'ECDSA-KeyVer-FIPS186-5/expectedResults.json': '4f989d4daa195550adff96b1d06585b81947b3eb5f06bfa46f2764197faa8d82', 'ML-DSA-keyGen-FIPS204/expectedResults.json': '2de20e48f07d0e3895b84197917f564504670f17c368a36eae1eed4bc20dbf85', 'README.md': '46e2f346d7ba4755427bd34dac35b091567ebc6778838ab839565d5724525e39', '186-3rsatestvectors.zip': '8405aeb3572a4f98ed4b1a3ccb3f2f49e725462dd28ec4759d6a15d88855d19c'}
NIST_RSA_ZIP_URL = 'https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/dss/186-3rsatestvectors.zip'
NIST_FALCON_URL = 'https://falcon-sign.info/impl/Falcon-impl-20211101.zip'
NIST_FILES['Falcon-impl-20211101.zip'] = 'd9f982bd825b9903b57b686d6d26018dac173a1dff09f224cc39302f9d85a595'

# Official public ACVP sample data is a local correctness check, NOT CAVP/CMVP
# validation. Pinned upstream commit and file digests below are independent of
# this implementation. Downloaded samples, test keys and reports stay in TMP.
def nist_object(path):
    value=json.loads(path.read_text())
    return value[-1] if isinstance(value,list) else value


def nist_der(tag, data):
    size=len(data)
    length=bytes([size]) if size<128 else bytes([128+(size.bit_length()+7)//8])+size.to_bytes((size.bit_length()+7)//8,'big')
    return bytes([tag])+length+data


def nist_integer(value):
    number=int(value,16);raw=number.to_bytes(max(1,(number.bit_length()+7)//8),'big')
    return nist_der(2,(b'\0' if raw[0]&128 else b'')+raw)


def nist_download(cache, offline):
    from urllib.request import Request,urlopen
    import time
    records=[]
    for relative,expected in NIST_FILES.items():
        path=cache/relative;url=(NIST_FALCON_URL if relative=='Falcon-impl-20211101.zip' else NIST_RSA_ZIP_URL if relative.endswith('.zip') else 'https://raw.githubusercontent.com/usnistgov/ACVP-Server/'+NIST_COMMIT+('/' if relative=='README.md' else '/gen-val/json-files/')+relative)
        if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest()!=expected:
            if offline:raise ValueError('Missing or mismatched pinned NIST sample: '+str(path))
            last=None
            for attempt in range(3):
                try:
                    with urlopen(Request(url,headers={'User-Agent':'hybrid-local-acvp-regression'}),timeout=30) as response:raw=response.read(40*1024*1024+1)
                    assert len(raw)<=40*1024*1024 and hashlib.sha256(raw).hexdigest()==expected,('Official source SHA',relative)
                    
                    if relative.endswith('.json'):json.loads(raw)
                    path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw);last=None;break
                except Exception as exc:last=exc;time.sleep(.25)
            if last is not None:raise last
        records.append({'path':relative,'source_url':url,'sha256':expected,'bytes':path.stat().st_size})
    return records


def nist_falcon_upstream(cache, destination, undefined=False):
    """Official submission regression, not final FN-DSA/FIPS206 validation."""
    import fcntl,zipfile
    vendor=ROOT/'01_实现代码/vendor/falcon';files=sorted(p for p in vendor.iterdir() if p.is_file())
    assert len(files)==14
    with zipfile.ZipFile(cache/'Falcon-impl-20211101.zip') as archive:
        prefix='Falcon-impl-20211101/'
        for path in files:assert path.read_bytes()==archive.read(prefix+path.name),('Falcon vendor/upstream',path.name)
        source=archive.read(prefix+'test_falcon.c')
    assert hashlib.sha256(source).hexdigest()=='a1c5772cc6a6227c37f385313e020bc296243295e24a57f7b35e7b3241c64bdd'
    destination.mkdir(parents=True,exist_ok=True);test=destination/'test_falcon.c';test.write_bytes(source);binary=destination/'test_falcon'
    command=['cc','-O2','-std=c11','-Wall','-Wextra','-Wpedantic','-D_POSIX_C_SOURCE=200809L','-D_DARWIN_C_SOURCE','-I'+str(vendor),str(test)]+[str(p) for p in files if p.suffix=='.c']+['-lm','-o',str(binary)]
    if undefined:command[1:1]=['-fsanitize=undefined','-fno-sanitize-recover=all']
    with open('/private/tmp/hybrid_key100_cpu_timing.lock','a+') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        with (destination/'build.log').open('w') as output:subprocess.run(command,stdout=output,stderr=subprocess.STDOUT,check=True)
        with (destination/'test.log').open('w') as output:subprocess.run([str(binary)],stdout=output,stderr=subprocess.STDOUT,check=True)
    log=(destination/'test.log').read_text();expected=['a57400cbaee7109358859a56c735a3cf048a9da2','affdeb3aa83bf9a2039fa9c17d65fd3e3b9828e2']
    assert all(value in log for value in expected) and 'skipped' not in log.lower(),'Official Falcon complete tests/KAT'
    return {'status':'PASS','scope':'Upstream Falcon selftests and deterministic NIST-submission KAT512/KAT1024; not FIPS206 validation or a performance result','archive_url':NIST_FALCON_URL,'archive_sha256':NIST_FILES['Falcon-impl-20211101.zip'],'test_source_sha256':hashlib.sha256(source).hexdigest(),'all14_vendor_files_match':True,'vendor_sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in files},'expected_KAT512':expected[0],'expected_KAT1024':expected[1],'log_sha256':hashlib.sha256(log.encode()).hexdigest()}


def nist_main():
    import fcntl
    parser=argparse.ArgumentParser(description='Pinned official ACVP local capability-subset tests; no certification claim')
    parser.add_argument('--nist-acvp',action='store_true',required=True)
    parser.add_argument('--build-dir',type=Path,default=Path('/private/tmp/hybrid_nist_acvp/core'))
    parser.add_argument('--cache-dir',type=Path,default=Path('/private/tmp/hybrid_nist_acvp/cache'))
    parser.add_argument('--report',type=Path,default=Path('/private/tmp/hybrid_nist_acvp/result.json'))
    parser.add_argument('--offline',action='store_true')
    parser.add_argument('--sanitize-undefined',action='store_true',help='Check project/test/vendor C; the installed OpenSSL binary is not re-instrumented')
    args=parser.parse_args()
    openssl_prefix=pinned_openssl_prefix()
    for path in (args.build_dir,args.cache_dir,args.report):
        assert Path('/private/tmp') in path.resolve().parents,'NIST artifacts are restricted to /private/tmp'
    args.cache_dir.mkdir(parents=True,exist_ok=True);args.report.parent.mkdir(parents=True,exist_ok=True)
    sources=nist_download(args.cache_dir,args.offline)
    production={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT/'01_实现代码').rglob('*') if p.is_file() and p.suffix in ('.c','.h')}
    results=[];excluded=[]
    with open('/private/tmp/hybrid_key100_cpu_timing.lock','a+') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        interop=args.build_dir/'interop_all';falcon=args.build_dir/'reference_falcon_bridge'
        build(interop,falcon,openssl_prefix,args.sanitize_undefined)
        with tempfile.TemporaryDirectory(prefix='nist-acvp-',dir=args.report.parent) as temporary:
            folder=Path(temporary)
            def call(algorithm,operation,variant,fields):
                for p in folder.iterdir():p.unlink()
                for name,value in fields.items():(folder/name).write_bytes(value)
                run([interop,'--acvp',algorithm,operation,variant,folder])
                return (folder/'out.accepted').read_bytes()==b'1'
            for family in NIST_FAMILIES:
                prompt=nist_object(args.cache_dir/family/'prompt.json');expected=nist_object(args.cache_dir/family/'expectedResults.json')
                exp={(g['tgId'],t['tcId']):t for g in expected['testGroups'] for t in g['tests']}
                assert len(exp)==sum(len(g['tests']) for g in expected['testGroups'])
                for group in prompt['testGroups']:
                    ml=family.startswith('ML-DSA');ecdsa=family.startswith('ECDSA');rsa=family.startswith('RSA')
                    eligible=(group.get('parameterSet')=='ML-DSA-44' and group.get('preHash','pure')=='pure') if ml else group.get('curve')=='P-256' and group.get('hashAlg','SHA2-256')=='SHA2-256' if ecdsa else group.get('modulo')==3072 and group.get('sigType')=='pss' and group.get('hashAlg')=='SHA2-256' and group.get('saltLen')==32 and group.get('maskFunction','mgf1').lower()=='mgf1'
                    if not eligible:
                        excluded.append({'family':family,'tgId':group['tgId'],'cases':len(group['tests']),'status':'OUT_OF_DECLARED_PROFILE','reason':'Different parameter set, hash, signature encoding or prehash interface; not claimed by this fixed benchmark profile'})
                        continue
                    for case in group['tests']:
                        ident=(group['tgId'],case['tcId']);answer=exp[ident];fields={};operation=prompt['mode'].lower();variant='pure'
                        if ml:
                            if operation=='keygen':fields['key.bin']=bytes.fromhex(case['seed'])
                            else:
                                fields['key.bin']=bytes.fromhex(case['sk'] if operation=='siggen' else case['pk'])
                                variant='pure' if group['signatureInterface']=='external' else 'mu' if group.get('externalMu') else 'raw'
                                fields['message.bin']=bytes.fromhex(case['mu'] if variant=='mu' else case['message'])
                                fields['context.bin']=bytes.fromhex(case.get('context',''))
                                if 'rnd' in case:fields['rnd.bin']=bytes.fromhex(case['rnd'])
                                if operation=='sigver':fields['signature.bin']=bytes.fromhex(case['signature'])
                            accepted=call('ML-DSA-44',operation,variant,fields)
                            if operation=='keygen':assert accepted and (folder/'out.pk').read_bytes()==bytes.fromhex(answer['pk']) and (folder/'out.sk').read_bytes()==bytes.fromhex(answer['sk']),('Official MLDSA keygen',ident)
                            elif operation=='siggen':assert accepted and (folder/'out.signature').read_bytes()==bytes.fromhex(answer['signature']),('Official MLDSA siggen',ident,variant)
                            else:assert accepted is answer['testPassed'],('Official MLDSA sigver',ident,accepted,answer)
                        elif ecdsa:
                            coords=[int(case[f],16) for f in ('qx','qy')]
                            # Preserve out-of-range official negative coordinates;
                            # never truncate them into an apparently valid point.
                            point=b'\4'+b''.join(v.to_bytes(max(32,(v.bit_length()+7)//8),'big') for v in coords)
                            fields['key.bin']=nist_der(0x30,bytes.fromhex('301306072a8648ce3d020106082a8648ce3d030107')+nist_der(3,b'\0'+point))
                            if operation=='sigver':fields['message.bin']=bytes.fromhex(case['message']);fields['signature.bin']=nist_der(0x30,nist_integer(case['r'])+nist_integer(case['s']))
                            accepted=call('ECDSA-P256',operation,'pure',fields);assert accepted is answer['testPassed'],('Official ECDSA',operation,ident,accepted,answer)
                        else:
                            n,e=case.get('n',group['n']),case.get('e',group['e']);public=nist_der(0x30,nist_integer(n)+nist_integer(e));fields['key.bin']=nist_der(0x30,bytes.fromhex('300d06092a864886f70d0101010500')+nist_der(3,b'\0'+public))
                            fields['message.bin']=bytes.fromhex(case['message']);fields['signature.bin']=bytes.fromhex(case['signature'])
                            accepted=call('RSA-PSS','sigver','pure',fields);assert accepted is answer['testPassed'],('Official RSA-PSS',ident,accepted,answer)
                        results.append({'family':family,'tgId':ident[0],'tcId':ident[1],'operation':operation,'interface':variant,'deterministic':group.get('deterministic'),'official_expected_valid':answer.get('testPassed'),'status':'PASS'})
            # Exact profile-compatible published RSA-PSS vectors are in the
            # official CAVP SigGen answers. Current ACVP example registrations do
            # not include3072/SHA256/MGF1/salt32; do not invent expected answers.
            import zipfile
            with zipfile.ZipFile(args.cache_dir/'186-3rsatestvectors.zip') as archive:
                text=archive.read('SigGenPSS_186-3.rsp').decode('ascii')
            modulus=0;public_n=public_e=hash_name=None;message=None;rsa_count=0
            for line in text.splitlines():
                line=line.strip()
                if line.startswith('[mod = '):modulus=int(line.split('=')[1].rstrip(' ]'));continue
                if '=' not in line or line.startswith('#'):continue
                name,value=(x.strip() for x in line.split('=',1))
                if name=='n':public_n=value
                elif name=='e':public_e=value
                elif name=='SHAAlg':hash_name=value
                elif name=='Msg':message=bytes.fromhex(value)
                elif name=='S' and modulus==3072 and hash_name=='SHA256':
                    signature=bytes.fromhex(value);public=nist_der(0x30,nist_integer(public_n)+nist_integer(public_e));pk=nist_der(0x30,bytes.fromhex('300d06092a864886f70d0101010500')+nist_der(3,b'\0'+public))
                    salt=pss_salt(pk,signature);assert len(salt)==32
                    em=pow(int.from_bytes(signature,'big'),int(public_e,16),int(public_n,16)).to_bytes(384,'big')
                    assert pss_encode(message,salt)==em,'Independent Python PSS encoding versus official RSA answer'
                    fields={'key.bin':pk,'message.bin':message,'signature.bin':signature}
                    assert call('RSA-PSS','sigver','pure',fields),'Official RSA-PSS positive'
                    rsa_count+=1;results.append({'family':'RSA-PSS-3072-SHA256-CAVP-compatible','tcId':rsa_count,'operation':'sigver','official_expected_valid':True,'status':'PASS','source_member':'SigGenPSS_186-3.rsp','independent_EM_PSS_checked':True})
                    for changed in ('message','signature'):
                        bad=dict(fields);name=changed+'.bin';buf=bytearray(bad[name]);buf[0]^=1;bad[name]=bytes(buf)
                        assert not call('RSA-PSS','sigver','pure',bad),('RSA negative',rsa_count,changed)
                        results.append({'family':'RSA-PSS-local-negative-from-official','tcId':rsa_count,'changed':changed,'operation':'sigver','official_expected_valid':None,'status':'PASS','meaning':'Constructed negative; not an official CAVP/ACVP expected-result case'})
            assert rsa_count>0,'No exact3072/PSS/SHA256/salt32 official answers'
    falcon_result=nist_falcon_upstream(args.cache_dir,args.build_dir/'falcon_upstream',args.sanitize_undefined)
    after={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT/'01_实现代码').rglob('*') if p.is_file() and p.suffix in ('.c','.h')}
    assert after==production,'Production source changed during tests'
    from collections import Counter
    counts=dict(Counter(r['family'] for r in results))
    for family in NIST_FAMILIES:assert counts.get(family,0)>0,('No applicable official cases executed',family)
    report={'status':'PASS','scope':'Local official-sample capability subset, NOT CAVP algorithm validation or CMVP/FIPS140 module certification','official_repository':'https://github.com/usnistgov/ACVP-Server','official_commit':NIST_COMMIT,'source_files':sources,'counts':counts,'total_official_cases':sum(r['family']!='RSA-PSS-local-negative-from-official' for r in results),'additional_constructed_RSA_negatives':sum(r['family']=='RSA-PSS-local-negative-from-official' for r in results),'cases':results,'out_of_declared_profile':excluded,'Falcon_upstream':falcon_result,'production_source_sha256':production,'production_unchanged':True,'test_entropy_scope':'Only explicit interop_all --acvp entry, never linked into libmatrix or benchmarks','completed_utc':datetime.now(timezone.utc).isoformat()}
    report['test_harness_sha256']={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (Path(__file__),ROOT/'02_测试验证/interop_all.c')}
    report['backend_version']=run([ROOT/'05_构建与依赖/openssl/bin/openssl','version']).decode().strip()
    report['backend_library_sha256']=hashlib.sha256((ROOT/'05_构建与依赖/openssl/lib/libcrypto.3.dylib').read_bytes()).hexdigest()
    report['test_binary_sha256']=hashlib.sha256(interop.read_bytes()).hexdigest()
    report['production_archive_sha256']=hashlib.sha256((args.build_dir/'libmatrix.a').read_bytes()).hexdigest()
    report['UBSan_scope']='Project, test adapter and vendor C; installed OpenSSL backend is not instrumented' if args.sanitize_undefined else None
    args.report.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k in ('status','scope','official_commit','counts','total_official_cases')},indent=2))

if __name__=='__main__':
    import sys
    nist_main() if '--nist-acvp' in sys.argv else main()

