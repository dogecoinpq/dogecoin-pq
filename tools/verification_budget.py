"""Summarize a single eight-input Go verification run. No consensus changes."""

import argparse
import json
import math
import statistics
import sys

PREFIX = "BenchmarkBlockInputVerification/"
UNITS = {
    "ML-DSA-44": 8,
    "ML-DSA-65": 16,
    "Hybrid-secp256k1+ML-DSA-44": 16,
    "SLH-DSA-SHA2-128s": 24,
    "mixed": 16,
}
CASES = ("valid", "invalid-last")


def summarize(lines, milliseconds):
    if milliseconds <= 0:
        raise ValueError("positive time allowance required")
    rows = {name + "/" + case: [] for name in UNITS for case in CASES}
    headers = {}
    passed = False
    for line in lines:
        line = line.strip()
        if line.startswith(("goos:", "goarch:", "pkg:")):
            key, value = line.split(":", 1)
            if key in headers or not value.strip():
                raise ValueError("expected one benchmark run")
            headers[key] = value.strip()
        if line == "PASS":
            if passed:
                raise ValueError("multiple results")
            passed = True
        if line.startswith(("FAIL", "--- FAIL")):
            raise ValueError("failed benchmark")
        if not line.startswith(PREFIX):
            continue
        fields = line[len(PREFIX):].split()
        if passed or len(fields) < 10 or len(fields) % 2 or fields[0] not in rows:
            raise ValueError("unexpected benchmark row")
        name = fields[0]
        metrics = dict(zip(fields[3::2], fields[2::2]))
        if len(metrics) != (len(fields) - 2) // 2 or int(fields[1]) < 1:
            raise ValueError("duplicate metric or empty sample")
        units = UNITS[name.split("/")[0]]
        elapsed = float(metrics.get("ns/op", "nan"))
        rate = float(metrics.get("ns/unit", "nan"))
        if (float(metrics.get("units/batch", "nan")) != units
                or not math.isfinite(elapsed) or elapsed <= 0
                or not math.isfinite(rate) or rate <= 0
                or abs(rate - elapsed / units) > 1):
            raise ValueError("inconsistent timing or verification units")
        rows[name].append(elapsed / units)
    counts = {len(values) for values in rows.values()}
    if (not passed or len(headers) != 3
            or headers["pkg"] != "github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
            or len(counts) != 1 or min(counts) < 3):
        raise ValueError("incomplete benchmark")
    peak = math.ceil(max(max(values) for values in rows.values()))
    return {
        **headers, "samples_per_case": min(counts), "allowance_ms": milliseconds,
        "median_ns_per_unit": {name: round(statistics.median(values), 2)
                               for name, values in rows.items()},
        "slowest_sample_ns_per_unit": peak,
        "screening_units": milliseconds * 1_000_000 // peak,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--budget-ms", required=True, type=int)
    args = parser.parse_args()
    try:
        print(json.dumps(summarize(sys.stdin, args.budget_ms), indent=2))
    except ValueError as exc:
        parser.error(str(exc))
