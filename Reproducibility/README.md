# Recalculating the CPU comparisons

[Repository overview](../README.md) · [Code and tests](../Code/README.md) · [Appendix C (PDF)](../Appendix/appendix.pdf#page=3)

Run [analysis.py](analysis.py) with Python 3.8 or newer. The script uses only the standard library and reads [measurements.csv](measurements.csv) from its own directory. It works offline and does not launch the benchmark.

From the repository root, print the main comparisons with

```sh
python3 Reproducibility/analysis.py
```

To also write the numerical results to CSV files, specify an output directory. Rerunning the command replaces the four result files in that directory.

```sh
python3 Reproducibility/analysis.py --output results
```

| Output file | Rows | Contents |
| --- | ---: | --- |
| `figure11.csv` | 130 | Signing and verification changes relative to full-input concatenation, with paired 95% intervals in percent |
| `figure12.csv` | 300 | Fusion versus concatenation at the ten plotted verification ratios, with percent changes, differences and pointwise intervals in µs, and the open-marker flag |
| `tableVI.csv` | 4 | Main paper, Table VI. Mean crossings, endpoint percentages, endpoints whose intervals include zero, and maximum relative excess costs in percent |
| `tableVIII.csv` | 190 | Appendix C, Table VIII. Means and marginal 95% interval half-widths in µs, before rounding for display |

## Measurements

Each of the 9,500 rows contains two timing means for one configuration, message length, and key set. The data cover 19 configurations, five message lengths, and 100 matched key sets per pairing. Each mean covers 100 complete calls, measured in 20 batches of five. The single-threaded measurements include key preparation and release amortized over these calls.

| Column | Meaning |
| --- | --- |
| `pair` | Pairing A–F from [the code guide](../Code/README.md#signature-pairings) and Table III of the paper |
| `mode` | `concat`, `nested` (strong nesting), `fused`, or `weak` (A only) |
| `message_bytes` | 64, 1024, 16384, 65536, or 1048576 bytes |
| `order` | Processing position 1–100 within the pairing. Match observations by this position at each length. Positions do not identify keys across different pairings. |
| `sign_us`, `verify_us` | Mean thread CPU time per signing or verification call in microseconds |

The CSV contains timing summaries only. It contains no key material, messages, or signatures. The separate profiling run used for Fig. 10 and Table IX is outside this dataset.

## How to interpret the results

- **Fig. 11.** A change is 100 times the ratio of the two means minus 100. The script uses the paired delta method for its interval. Negative values favor the mode being compared with concatenation.
- **Fig. 12 and Table VI.** For each key set, Eq. (25) adds the signing time to the verification time multiplied by the verification count `r`. Key generation is shared within the pairing and excluded here. The open markers indicate that the paired difference interval includes zero. Fig. 12 also shows fractional ratios below one. Table VI studies the range from 1 to 100.
- **Table VI.** The crossing uses unrounded means. The table estimates maximum relative excess costs from the endpoint percentages rounded to two decimal places. For each fixed choice the denominator is the lower modeled cost at that endpoint. The comparison assumes both choices meet the application's requirements.
- **Table VIII.** Rounding to one decimal place is for display. For example, C at 64 B gives a crossing near 5.47 with the original precision and 5.73 using the rounded table entries.

For each approximate 95% interval, the script uses the larger of the ordinary and lag-one autocorrelation-robust standard errors with the two-sided Student critical value for 99 degrees of freedom. Preserve processing order when computing the lag-one term. These intervals describe variation within the retained M2 measurements.

## Checks against the paper

| Location | Expected result |
| --- | --- |
| Section VI-B, strong nesting versus concatenation | Median change of +0.39% for signing and +0.76% for verification |
| Section VIII-A, nine verifications | All 30 mean estimates favor concatenation over strong nesting. Of the paired intervals, 24 favor concatenation and six include zero. |
| Section VIII-B, one to 100 verifications | Fusion has lower mean cost throughout in 17 cases and concatenation in nine. Four cases have a mean crossing. |
| Table VI | A at 64 KiB, B at 16 KiB, C at 64 B, and D at 1 MiB cross near 2.14, 1.06, 5.47, and 8.45, respectively. |
| Section VIII-C, A at 1 KiB | Concatenation adds 2.59 µs per verification relative to weak nesting. The paired 95% interval is [2.29, 2.90] µs. |

The script reweights existing timings. The 7.81% break-even share in the output applies only to pairing A, nine verifications per signature, and a mix of 64 B and 1 MiB messages.
