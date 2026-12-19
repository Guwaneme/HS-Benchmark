#!/usr/bin/env python3
"""Write a descriptive comparison from validated C benchmark records."""
from pathlib import Path
import json

ROOT = Path(__file__).resolve().parent.parent


def main():
    d = json.loads((ROOT / '03_实验结果/matrix/matrix_benchmark.json').read_text())
    from check_records import check_sources
    provenance = check_sources(d, ROOT / '03_实验结果/matrix/matrix_benchmark.json')
    cells = {(c['pair'], c['mode']): c for c in d['cells']}
    method = d['methodology']
    keys, rounds, batch = (method[n] for n in ['keys_per_case', 'samples_per_key', 'batch_size'])
    lines = ['# 六组配对的初步比较结论', '',
             '本报告描述当前C实现的18个实验位置。C/E融合共用Silithium Figure 10内核，分别对应ECDSA组件Theorem 7与EC-Schnorr组件Corollary 2，不是两种独立融合构造。此前C缺项的分类错误已修正。', '',
             '六组内均使用固定参数：RSA-PSS-3072、ECDSA-P256、Schnorr-P256、ML-DSA-44、Falcon-512(padded)。ML-DSA-44与Falcon-512的NIST类别分别为2和1，不能把跨配对数值当作严格等安全档位的排名。', '',
             '下表时间为%d个批均值（%d密钥×%d批，每批%d次）的中位数；KeyGen为%d次独立密钥生成的中位数，样本较少，不据此给模式排序。' % (keys * rounds, keys, rounds, batch, keys), '',
             '| 标识 | 配对 | 融合列 |',
             '| --- | --- | --- |',
             '| A | RSA-PSS-3072＋ML-DSA-44 | Bird-of-Prey-3 |',
             '| B | RSA-PSS-3072＋Falcon-512 | Bird-of-Prey-3 |',
             '| C | ECDSA-P256＋ML-DSA-44 | Silithium-DGR，Theorem 7 |',
             '| D | ECDSA-P256＋Falcon-512 | Kwon 2024 |',
             '| E | EC-Schnorr-P256＋ML-DSA-44 | Silithium-DGR，Corollary 2 |',
             '| F | EC-Schnorr-P256＋Falcon-512 | Bird-of-Prey-2 |', '']
    for size in [1024, 1048576]:
        lines += ['## %s消息' % ('1 KiB' if size == 1024 else '1 MiB'), '',
                  '| 配对 | 模式 | 签名µs | 验签µs | KeyGen ms | 签名字节 | 公钥封装字节 | 进程峰值MiB |',
                  '| --- | --- | --- | --- | --- | --- | --- | --- |']
        for pair in 'ABCDEF':
            for mode in ['concat', 'nested', 'fused']:
                c = cells[pair, mode]
                if not c['available']:
                    lines.append('| %s | %s | 不可用 | — | — | — | — | — |' % (pair, mode))
                    continue
                r = next(x for x in c['results'] if x['message_bytes'] == size)
                lines.append('| %s | %s | %.2f | %.2f | %.2f | %d | %d | %.2f |' % (
                    pair, mode, r['timings']['sign']['median_batch_mean_us'],
                    r['timings']['verify']['median_batch_mean_us'],
                    c['key_generation']['median_batch_mean_us'] / 1000,
                    r['signature_bytes'], r['public_key_bytes'], c['process_peak_rss_bytes'] / 1048576))
        lines.append('')
    lines += ['## 融合相对拼接的耗时变化', '',
              '下表由上述中位数计算：负值表示融合耗时较低，正值表示较高。这是本次观察值，未做显著性检验。大消息下的收益还包含哈希输入减少，不能全部归因于底层签名运算。', '',
              '| 配对 | 1 KiB签名 | 1 KiB验签 | 1 MiB签名 | 1 MiB验签 |',
              '| --- | --- | --- | --- | --- |']
    for pair in 'ABCDEF':
        base, fused = cells[pair, 'concat'], cells[pair, 'fused']
        if not fused['available']:
            lines.append('| %s | 不可用 | — | — | — |' % pair)
            continue
        changes = []
        for size in [1024, 1048576]:
            b = next(x for x in base['results'] if x['message_bytes'] == size)
            f = next(x for x in fused['results'] if x['message_bytes'] == size)
            for op in ['sign', 'verify']:
                changes.append(100 * (f['timings'][op]['median_batch_mean_us'] /
                                      b['timings'][op]['median_batch_mean_us'] - 1))
        lines.append('| %s | %+.1f%% | %+.1f%% | %+.1f%% | %+.1f%% |' % (pair, *changes))
    lines += ['',
              '大小方面，A/B融合没有字节收益，C/D/E/F各减少32字节。D保留ECDSA变形。耗时取舍见上表；小幅差异不宜据此排序。C融合与E融合使用同一Silithium计算内核，C对应ECDSA组件安全模型，不能将两格计作两个算法。', '',
              '强嵌套在本参数下与拼接长度相同，但引入先后依赖，并绑定内层签名字节；拼接实现简单，两个组件可独立计算。ECDSA配对的变形检查展示了这种绑定的实际区别。', '',
              '## 如何理解优劣', '',
              '| 比较维度 | 可以由当前结果支持的判断 |',
              '| --- | --- |',
              '| 大小 | A/B三种模式在当前封装下长度相同；C/D/E/F的内部组合较本配对拼接/嵌套各减少32字节。公钥封装长度在同一配对内相同。 |',
              '| 签名顺序 | 拼接的组件输入可独立准备；强嵌套须等待传统签名；内部组合保留各论文规定的承诺、PQ签名、传统响应或盐绑定顺序。本次全部顺序执行，没有测并行收益。 |',
              '| ECDSA变形 | C/D拼接接受s到n-s变形；强嵌套拒绝；D的随机量合并方案仍接受。这里是可运行反例，不能将D标为SUF或据其紧凑性推定强不可分离。 |',
              '| 结构绑定 | A/B的盐绑定、C/E的DGR和F的识别协议绑定，具有不同的文献前提；按构造映射解读，不从速度表推导安全定理。 |',
              '| 后端与实现 | ML-DSA/RSA来自同一OpenSSL，Falcon来自固定参考C实现；A/B当前将盐提取与PSS验证分开，产生两次RSA公钥运算。此开销可进一步优化，不能当作不可消除的模式下界。 |',
              '| 内存 | 峰值RSS来自每个位置的新进程，含后端、所有尺寸消息、密钥和预热；表中两种消息大小重复展示同一个进程峰值，不是逐尺寸或算法临时工作区。 |', '',
              '这组实验已经支持同一配对内的结构—成本对照。跨配对比较还混合了算法、参数和后端差异；数值最低不等于统计显著，也不代表普遍最优。完整六种尺寸、CPU时间、失败路径及全部批样本见 `matrix_benchmark.json`。', '',
              '功能测试、UBSan和静态分析属于实现检查；当前本地参数实例未经过完整形式化审计或侧信道审计，亦不宣称标准线格式互操作。原论文的安全结论仅在其条件满足时适用。']
    if provenance != 'current-source-match':
        lines.insert(1, '\n> 历史实测记录，整理后的路径适配版本未重新测量；原始来源已单独核验。\n')
    (ROOT / '03_实验结果/matrix/比较结论.md').write_text('\n'.join(lines) + '\n')
    print('Saved results/比较结论.md')


if __name__ == '__main__':
    main()
