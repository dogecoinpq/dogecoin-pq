import unittest

from verification_budget import CASES, PREFIX, UNITS, summarize


def sample():
    yield "goos: linux"
    yield "goarch: arm64"
    yield "pkg: github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
    for scheme, units in UNITS.items():
        for case in CASES:
            for rate in (100, 100, 300 if case == "invalid-last" else 101):
                yield (f"{PREFIX}{scheme}/{case} 10 {rate * units} ns/op "
                       f"1000 WU/batch {rate} ns/unit {units} units/batch")
    yield "PASS"


class BudgetTest(unittest.TestCase):
    def test_slowest_includes_invalid(self):
        result = summarize(sample(), 1)
        self.assertEqual(result["screening_units"], 3333)
        self.assertEqual(result["median_ns_per_unit"]["mixed/invalid-last"], 100)

    def test_reject_bad_runs(self):
        lines = list(sample())
        for bad in (lines[:-1], lines[0:3] + lines[4:], lines * 2, lines + ["FAIL"]):
            with self.assertRaises(ValueError):
                summarize(bad, 1)
        with self.assertRaises(ValueError):
            summarize(lines, 0)
        for token in ("nan", "inf", "-1", "80"):
            rows = lines.copy()
            rows[3] = rows[3].replace("100 ns/unit", token + " ns/unit")
            with self.assertRaises(ValueError):
                summarize(rows, 1)


if __name__ == "__main__":
    unittest.main()
