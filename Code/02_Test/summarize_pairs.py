#!/usr/bin/env python3
"""Describe selected pair records using the shared validator."""
import argparse
import json
from check_records import ROOT, check_sources


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--pairs', choices=['AB', 'DF'], required=True)
    parser.add_argument('--folder', choices=['ab', 'df'], required=True)
    args = parser.parse_args()
    assert args.folder == args.pairs.lower()
    folder = ROOT / '03_实验结果' / args.folder
    for pair in args.pairs:
        fusion = 'BoP-3' if pair in 'AB' else 'Kwon随机量合并' if pair == 'D' else 'BoP-2'
        labels = {'concat': '拼接', 'nested': '强嵌套', 'fused': '融合（%s）' % fusion}
        records = {}
        historical = False
        for mode in labels:
            p = folder / (pair + '_' + mode + '.result.json')
            records[mode] = json.loads(p.read_text())
            historical |= check_sources(records[mode], p) != 'current-source-match'
        lines = ['# %s组合三模式比较' % pair, '',
                 '配对：`%s`。三个模式共用统一入口和算法核心，按参数选择。' % records['concat']['algorithms'], '']
        if historical:
            lines += ['> 以下保留历史实测数值；当前路径适配和入口合并版本没有据此宣称重新测量。', '']
        else:
            lines += ['实测日期：%s（UTC）。' % records['concat']['started_utc'][:10], '']
        for size, title in [(1024, '1 KiB'), (1048576, '1 MiB')]:
            lines += ['## %s消息' % title, '', '| 模式 | 签名µs | 验签µs | 签名字节 | 公钥封装字节 |', '| --- | --- | --- | --- | --- |']
            for mode, data in records.items():
                row = next(r for r in data['results'] if r['message_bytes'] == size)
                lines.append('| %s | %.2f | %.2f | %d | %d |' % (labels[mode], row['timings']['sign']['median_batch_mean_us'], row['timings']['verify']['median_batch_mean_us'], row['signature_bytes'], row['public_key_bytes']))
            lines.append('')
        lines += ['时间是批均单次耗时的中位数。KeyGen、全部六种消息尺寸、CPU时间与样本见各`%s_<模式>.result.json`。' % pair, '',
                  '拼接/强嵌套依据Bindel等PQCrypto 2017 §4.1/§4.2。', '']
        if pair in 'AB':
            lines += ['融合依据Janneck的BoP-3 §6.1/Figure 7。三种模式长度相同。当前BoP-3适配器先提取盐再原生PSS验签，执行两次RSA公钥运算。', '']
        elif pair == 'D':
            lines += ['融合依据Kwon、Bajuna、Lee，IEEE Access 2024，§IV-B（DOI：10.1109/ACCESS.2024.3374645）。', '',
                      '融合保留标准ECDSA签名关系，合并ECDSA的r与Falcon nonce。本地P-256/Falcon-512实例由742字节降至710字节，节省32字节（4.31%）。它仍接受ECDSA的s→n-s变形，不能据此宣称强不可伪造。', '']
        else:
            lines += ['融合依据Janneck，Bird of Prey，EUROCRYPT 2026，§5.1/Figure 6的通用BoP-2。这里代入P-256 Schnorr和Falcon-512，区别于论文的Ed25519实例。', '',
                      '融合通过Falcon签名导出挑战，省去独立存储的32字节Schnorr挑战，长度由742降至710字节（4.31%）。', '',
                      '本实现的BoP-2先将T哈希为64字节，后续组件处理短输入；拼接/强嵌套则让Schnorr和Falcon分别处理长输入。这解释了本次1 MiB消息下融合耗时下降的实现原因。', '']
        if pair in 'DF':
            configs = {(d['methodology']['keys_per_case'], d['methodology']['samples_per_key'], d['methodology']['batch_size'], d['checks_passed']) for d in records.values()}
            assert len(configs) == 1
            keys, rounds, batch, checks = configs.pop()
            lines += ['每模式%d组密钥、每组%d批、每批%d次，覆盖六种消息长度；各通过%d项功能检查。公开向量另由Python曲线/哈希、OpenSSL ECDSA/AES及仅链接Falcon原生后端的核验程序交叉验证。' % (keys, rounds, batch, checks), '']
        lines += ['小幅耗时差异不代表统计显著；六项顺序运行的单机结果不能说明并行吞吐。', '',
                  '[代码与模式对应关系](../../04_说明文档/代码说明.md)；[方案来源及参数差异](../../04_说明文档/方案来源与参数.md)。']
        (folder / (pair + '_三模式实测.md')).write_text('\n'.join(lines) + '\n')
    links = ' · '.join('[%s三模式](%s_三模式实测.md)' % (p, p) for p in args.pairs)
    (folder / '运行结果.md').write_text('# %s三模式结果\n\n%s\n\n代码共用一个参数入口，配对与模式只改变参数。原始JSON保留实际运行日期与当时的源码指纹。\n' % ('/'.join(args.pairs), links))
    print('Saved %s comparisons using validated source provenance' % args.pairs)


if __name__ == '__main__':
    main()
