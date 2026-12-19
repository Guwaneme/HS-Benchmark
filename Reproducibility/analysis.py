#!/usr/bin/env python3
"""Recompute the paper's paired CPU comparisons from the released timing means."""
import argparse
import csv
import math
from collections import Counter
from itertools import product
from pathlib import Path
from statistics import fmean, median

DATA = Path(__file__).with_name("measurements.csv")
SIZES = (64, 1024, 16384, 65536, 1048576)
CASES = tuple(product("ABCDEF", SIZES))
RATIOS = (0.1, 0.2, 0.5, 1, 2, 5, 10, 20, 50, 100)
N = 100
T99 = 1.98421695150868  # two-sided 95% interval, 99 degrees of freedom


def modes(pair):
    return ("concat", "nested", "fused") + (("weak",) if pair == "A" else ())


def read_means(path):
    """Keep each pair's processing order for both matching and lag-one errors."""
    groups = {(p, size, m): {} for p, size in CASES for m in modes(p)}
    with path.open(newline="", encoding="utf-8") as f:
        for rowno, row in enumerate(csv.DictReader(f), 2):
            key = row["pair"], int(row["message_bytes"]), row["mode"]
            order = int(row["order"])
            if key not in groups or not 1 <= order <= N or order in groups[key]:
                raise ValueError(f"Row {rowno}: invalid or duplicate observation")
            times = float(row["sign_us"]), float(row["verify_us"])
            if not all(math.isfinite(t) and t > 0 for t in times):
                raise ValueError(f"Row {rowno}: invalid CPU time")
            groups[key][order] = times
    for key, group in groups.items():
        if len(group) != N:
            raise ValueError(f"Expected {N} observations for {key}, found {len(group)}")
    return {k: list(zip(*(g[i] for i in range(1, N + 1)))) for k, g in groups.items()}


def half_width(values):
    """Use the larger of the ordinary and lag-one HAC standard errors."""
    avg = fmean(values)
    e = [v - avg for v in values]
    g0 = math.fsum(x * x for x in e)
    g1 = math.fsum(x * y for x, y in zip(e, e[1:]))
    return T99 * math.sqrt((g0 + max(0, g1)) / (N * (N - 1)))


def change(x, baseline):
    """Percent change of means and its paired delta-method interval (Fig. 11)."""
    base = fmean(baseline)
    ratio = fmean(x) / base
    pct = 100 * (ratio - 1)
    width = half_width([100 * (a - ratio * b) / base for a, b in zip(x, baseline)])
    return pct, pct - width, pct + width


def difference(x, baseline):
    delta = [a - b for a, b in zip(x, baseline)]
    avg, width = fmean(delta), half_width(delta)
    return avg, avg - width, avg + width


def cost(times, r):
    sign, verify = times
    return [s + r * v for s, v in zip(sign, verify)]


def workload(data, pair, size, mode, r):
    """Eq. (25). The marker test in Fig. 12 uses a paired difference in us."""
    base = cost(data[pair, size, "concat"], r)
    other = cost(data[pair, size, mode], r)
    delta, lo, hi = difference(other, base)
    return 100 * delta / fmean(base), delta, lo, hi


def crossings(data):
    counts, rows = Counter(), []
    for pair, size in CASES:
        ends = [workload(data, pair, size, "fused", r) for r in (1, 100)]
        a, b = [end[1] for end in ends]
        if a * b >= 0:
            counts["concat" if a + b > 0 else "fused"] += 1
            continue
        counts["crossing"] += 1
        # The crossing uses unrounded differences. Table VI estimates excess
        # from the endpoint percentages rounded to two decimal places.
        crossing = 1 - 99 * a / (b - a)
        p1, p100 = [round(end[0], 2) for end in ends]
        low = min(p1, p100)
        concat = 100 * (1 / (1 + low / 100) - 1)
        fused = max(p1, p100)
        zero = [str(r) for r, end in zip((1, 100), ends) if end[2] <= 0 <= end[3]]
        rows.append((pair, size, p1, p100, crossing, "/".join(zero) or "neither",
                     round(concat, 2), round(fused, 2)))
    return counts, rows


def write_table(directory, name, header, rows):
    with (directory / name).open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(header.split())
        writer.writerows(rows)


def analyze(data, output):
    fig11, fig12, table8 = [], [], []
    for p, s in CASES:
        for m in modes(p):
            for i, op in enumerate(("sign", "verify")):
                times = data[p, s, m][i]
                table8.append((p, s, m, op, fmean(times), half_width(times)))
                if m != "concat":
                    fig11.append((p, s, m, op, *change(times, data[p, s, "concat"][i])))
        for r in RATIOS:
            pct, delta, lo, hi = workload(data, p, s, "fused", r)
            fig12.append((p, s, r, pct, delta, lo, hi, lo <= 0 <= hi))

    print("Fig. 11   Strong nesting relative to full-input concatenation")
    for op in ("sign", "verify"):
        rows = [x for x in fig11 if x[2:4] == ("nested", op)]
        print(f"  {op}: median {median(x[4] for x in rows):+.2f}%, "
              f"{sum(x[5] > 0 for x in rows)} of {len(rows)} intervals above zero")

    print("\nSection VIII-A   Strong nesting relative to full-input concatenation")
    for r in (1, 9):
        rows = [workload(data, p, s, "nested", r) for p, s in CASES]
        print(f"  r={r}: median {median(x[0] for x in rows):+.2f}%, "
              f"{sum(x[1] > 0 for x in rows)} positive means, "
              f"{sum(x[2] > 0 for x in rows)} intervals above zero, "
              f"{sum(x[2] <= 0 <= x[3] for x in rows)} including zero")

    counts, table6 = crossings(data)
    print("\nFig. 12 and Table VI   Fusion versus concatenation, 1 <= r <= 100")
    print(f"  Fusion lower: {counts['fused']}, concatenation lower: {counts['concat']}, "
          f"crossings: {counts['crossing']}")
    print("  Pair    bytes       r=1     r=100    crossing   CI covers 0   excess C   excess F")
    for p, s, a, b, r, zero, c, f in table6:
        print(f"  {p:4} {s:8} {a:+8.2f}% {b:+8.2f}% {r:10.2f} {zero:>13} {c:9.2f}% {f:9.2f}%")
    short, long = [workload(data, "A", size, "fused", 9)[1] for size in (64, 1048576)]
    print(f"  Pair A, r=9, 64 B and 1 MiB only: break-even share of 1 MiB messages "
          f"{100 * short / (short - long):.2f}%")

    print("\nSection VIII-C   Pair A, 1 KiB, concatenation minus weak nesting")
    for i, op in enumerate(("sign", "verify")):
        d, lo, hi = difference(data["A", 1024, "concat"][i], data["A", 1024, "weak"][i])
        print(f"  {op}: {d:+.2f} us, paired 95% interval [{lo:.2f}, {hi:.2f}] us")

    if output is not None:
        output.mkdir(parents=True, exist_ok=True)
        write_table(output, "figure11.csv",
                    "pair message_bytes mode operation change_pct low_pct high_pct", fig11)
        write_table(output, "figure12.csv",
                    "pair message_bytes r change_pct difference_us low_us high_us includes_zero", fig12)
        write_table(output, "tableVI.csv",
                    "pair message_bytes r1_pct r100_pct crossing_r zero_endpoints "
                    "concat_excess_pct fused_excess_pct", table6)
        write_table(output, "tableVIII.csv",
                    "pair message_bytes mode operation mean_us half_width_us", table8)
        print(f"\nWrote four CSV tables to {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Optional directory for the four result tables")
    args = parser.parse_args()
    analyze(read_means(DATA), args.output)
