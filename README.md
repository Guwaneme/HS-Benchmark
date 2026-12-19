# Hybrid Signatures for the Post-Quantum Transition: Performance, Security, and Deployment Trade-offs

[Code and tests](Code/README.md) · [Appendices A–C (PDF)](Appendix/appendix.pdf) · [Data and analysis](Reproducibility/README.md)

HS-Benchmark compares hybrid signature modes within six classical and post-quantum signature pairings. Each pairing supports concatenation, strong nesting, and fusion. Pairing A also supports weak nesting, giving **19 configurations**.

We measured complete signing and verification calls on an Apple M2 at five message lengths, from 64 B to 1 MiB. Each comparison uses matched key sets within a pairing. In the concatenation baseline, both components process the full message representative. We examine which modes meet an application's verification requirements and how much a fixed choice can cost when the number of verifications is unknown.

## Using this repository

| Goal | Where to start |
| --- | --- |
| Check the implementation | The [code guide](Code/README.md) gives the component pairings, modes, and functional test commands. |
| Recalculate the reported comparisons | The [analysis guide](Reproducibility/README.md) describes the [measured CPU times](Reproducibility/measurements.csv) and the [Python script](Reproducibility/analysis.py). |
| Check proof conditions and timing tables | The [supplementary PDF](Appendix/appendix.pdf) contains Appendices A–C. |

To recalculate the comparisons from the repository root, run

```sh
python3 Reproducibility/analysis.py
```

This uses the saved measurements and requires only Python 3.8 or newer. Collecting new timings requires the original build environment described in the [code guide](Code/README.md#timing-protocol).

## How the tables fit together

The main paper ends with **Table V**, which lists candidate modes by application and their conditions, and **Table VI**, which reports mean cost crossings and the extra cost of fixing a mode.

- **Appendix A, Table VII** identifies the reduction targets and conditions for the tested configurations when only the hybrid signer is available.
- **Appendix B** defines the assumptions and security experiments used in the proofs.
- **Appendix C, Table VIII** gives signing and verification CPU means with approximate marginal 95% interval half-widths. **Table IX** reports the time outside the two component stages in a separate profiling run.

## Rebuilding the appendices

The [LaTeX source](Appendix/appendix.tex) includes all three tables. The [bibliography](Appendix/references.bib) is in the same directory. With pdfLaTeX, BibTeX and IEEEtran installed, run from the repository root

```sh
cd Appendix
pdflatex appendix.tex
bibtex appendix
pdflatex appendix.tex
pdflatex appendix.tex
```
