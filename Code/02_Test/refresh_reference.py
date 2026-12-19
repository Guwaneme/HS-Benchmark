#!/usr/bin/env python3
"""Read-only reference capture; no compilation or writes occur in the original tree."""
import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path


def snapshot(root):
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob('*') if p.is_file() and not any(x in {'build', 'openssl', '.deps'} for x in p.relative_to(root).parts)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--reference', type=Path, required=True)
    parser.add_argument('--openssl-prefix', type=Path, required=True)
    args = parser.parse_args()
    project = Path(__file__).resolve().parent.parent
    reference = args.reference.resolve()
    assert reference != project and reference not in project.parents
    before = snapshot(reference)
    target = project/'02_测试验证/vectors/single'
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='sa-reference-', dir='/private/tmp') as tmp:
        copied = Path(tmp)/'reference'
        shutil.copytree(reference, copied, ignore=shutil.ignore_patterns('build', '.DS_Store', '.deps', 'openssl'))
        modern = (copied/'01_实现代码/hybrid').is_dir()
        library = '05_构建与依赖/build/libhybrid.a' if modern else 'build/libhybrid.a'
        includes = ['-I01_实现代码/hybrid'] if modern else ['-Iinclude', '-Isrc']
        commands = [
            ['make', 'OPENSSL_PREFIX='+str(args.openssl_prefix), library],
            ['cc', '-std=c11', '-O2'] + includes + ['-I'+str(args.openssl_prefix/'include'),
             str(project/'02_测试验证/reference_probe.c'), library, '-L'+str(args.openssl_prefix/'lib'),
             '-Wl,-rpath,'+str(args.openssl_prefix/'lib'), '-lcrypto', '-o', str(Path(tmp)/'probe')],
            [str(Path(tmp)/'probe'), str(target/'reference.bin')],
        ]
        log = []
        for command in commands:
            r = subprocess.run(command, cwd=copied, capture_output=True, text=True)
            log.append(r.stdout+r.stderr)
            if r.returncode:
                raise RuntimeError('\n'.join(log))
    after = snapshot(reference)
    assert before == after, 'original reference tree was modified'
    manifest = {'reference_directory': str(reference), 'source_sha256': before,
                'vector_sha256': hashlib.sha256((target/'reference.bin').read_bytes()).hexdigest(),
                'probe_sha256': hashlib.sha256((project/'02_测试验证/reference_probe.c').read_bytes()).hexdigest(),
                'reference_unchanged': True, 'case_count': 30,
                'generation': 'temporary reference copy; no secret keys exported'}
    (target/'reference_manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2)+'\n')
    (target/'generation-log.txt').write_text('\n'.join(log))
    print('PASS: reference vectors captured; all', len(before), 'original source/data files unchanged')


if __name__ == '__main__':
    main()
