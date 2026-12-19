# HS-Benchmark implementation and tests

[Repository overview](../README.md) · [Appendices A–C](../Appendix/appendix.pdf) · [Data and analysis](../Reproducibility/README.md)

The benchmark measures key generation once per key set and compares signing and verification across **19 configurations**. Each of the six pairings supports concatenation, strong nesting, and fusion. Pairing A also supports weak nesting.

## Signature pairings

| ID | Classical baseline | Post-quantum signature | Fusion construction |
| :---: | --- | --- | --- |
| A | RSA-PSS-3072 | ML-DSA-44 | Bird of Prey (BoP-3) |
| B | RSA-PSS-3072 | Falcon-512 | Bird of Prey (BoP-3) |
| C | ECDSA P-256 | ML-DSA-44 | Silithium |
| D | ECDSA P-256 | Falcon-512 | Kwon et al. |
| E | EC-Schnorr P-256 | ML-DSA-44 | Silithium |
| F | EC-Schnorr P-256 | Falcon-512 | Bird of Prey (BoP-2) |

The pairings follow Table III of the paper. For C and E, the fused implementations share the same Silithium core. Pairing C compares that core with an ECDSA baseline and E compares it with an EC-Schnorr baseline.

## Combination modes

The full input `T` binds the message to both public keys, the signature suite, the application identifier, and the application context.

- **Concatenation** (`concat`) — Both components independently sign the full input `T`. The classical component runs first.
- **Strong nesting** (`nested`) — The classical component signs `T`. The post-quantum component signs a length-prefixed encoding of `T` and the classical signature.
- **Fusion** (`fused`) — The construction links the components through a salt, commitment, or challenge. C and E both compute a Schnorr-type response.
- **Weak nesting** (`weak`, A only) — RSA-PSS signs `T`. ML-DSA signs only the RSA-PSS signature.

## Directory guide

| Directory | Contents |
| --- | --- |
| [01_Code/](01_Code/) | C implementations, standalone baselines, benchmark drivers, and the Falcon reference code |
| [02_Test/](02_Test/) | Functional tests, reference checks, vector-generation scripts, and profiling tools |

Start with [experiment_matrix.c](01_Code/hybrid/experiment_matrix.c) for the signing and verification logic or [benchmark_matrix.c](01_Code/apps/benchmark_matrix.c) for the timing procedure. The [timing protocol](#timing-protocol) below identifies the branch used in the paper.

## Run the functional tests

Use a C11 compiler and OpenSSL 3.5 with development headers. The paper used OpenSSL 3.5.4. On macOS, set `OPENSSL_PREFIX` to the OpenSSL installation directory containing `include/` and `lib/`. Run these commands from `Code/`.

```sh
(
  set -e
  : "${OPENSSL_PREFIX:?Set OPENSSL_PREFIX to the OpenSSL installation directory}"
  build=$(mktemp -d)
  for test in test_matrix test_weak_nested_A; do
    cc -std=c11 -O2 -D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE \
      -I01_Code/hybrid -I01_Code/shared -I"$OPENSSL_PREFIX/include" \
      01_Code/hybrid/*.c 01_Code/vendor/falcon/*.c "02_Test/$test.c" \
      -L"$OPENSSL_PREFIX/lib" -Wl,-rpath,"$OPENSSL_PREFIX/lib" \
      -lcrypto -lm -o "$build/$test"
    "$build/$test"
  done
)
```

[test_matrix.c](02_Test/test_matrix.c) checks three modes for each of the six pairings. [test_weak_nested_A.c](02_Test/test_weak_nested_A.c) checks the additional weak-nesting configuration. Both programs print `PASS` on success.

Both tests generate their own inputs. The separate reference checks use generated or downloaded vectors. The [reference-vector generator](02_Test/refresh_reference.py) and [reference checker](02_Test/reference_all.py) depend on the original project layout. This snapshot does not bundle a standalone vector set.

## Timing protocol

For the results in the paper, start with the [reanalysis script](../Reproducibility/analysis.py) and the [saved measurements](../Reproducibility/measurements.csv). Follow the [analysis guide](../Reproducibility/README.md) to reproduce the paired comparisons without collecting new timings.

The [timing driver](02_Test/run_stages.py) contains both the paper's measurement protocol and an earlier protocol.

| Driver options | Purpose |
| --- | --- |
| `--key100 --kind formal` | The paper's formal protocol. The default selection covers all 19 configurations at five message lengths. |
| `--key100` alone | A short smoke test |
| Without `--key100` or a management option | Earlier 18-configuration protocol, including a zero-byte message |

The formal protocol matches 100 key sets across modes within each pairing. At each length it measures 100 complete signing calls and 100 verification calls per key set and mode. The paper reports arithmetic means of thread CPU time. Table VIII in Appendix C uses the uninstrumented run. Table IX reports CPU time outside the component stages in a separate instrumented run.

Collecting fresh measurements requires the original macOS project layout, Makefile, and OpenSSL installation. The driver still refers to `01_实现代码/`, `02_测试验证/`, and `05_构建与依赖/`. Setting `OPENSSL_PREFIX` for the functional tests does not supply those dependencies.

The earlier [matrix summary](02_Test/summarize_matrix.py) and [pair summary](02_Test/summarize_pairs.py) scripts expect historical records and report medians of batch means. Use [analysis.py](../Reproducibility/analysis.py) for the paper's arithmetic means and paired intervals.
