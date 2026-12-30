"""Report formats: valid, complete, and safe to open in a spreadsheet."""
import csv
import io
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from reachsight import engine, ir, report  # noqa: E402
from reachsight.__main__ import main  # noqa: E402
from reachsight.collect import gcp  # noqa: E402
import test_gcp  # noqa: E402


def topo(data=None):
    out, w = gcp.convert(data or test_gcp.project())
    t = ir.load(out)
    return t, engine.analyse(t), w


class Reports(unittest.TestCase):
    def test_json(self):
        d = json.loads(report.to_json(*topo()))
        sm = {k: v for k, v in d["summary"].items() if k != "text"}
        self.assertEqual(sm, {"public_addresses": 4, "servers": 4, "reachable_targets": 3, "ai_reachable": 2,
                              "look_open_but_blocked": 1, "single_rule_tool_warnings": 3, "managed_ai_open": 0})
        self.assertTrue(all(f.get("fix") for f in d["findings"] if f["status"] != "blocked"))
        self.assertTrue(d["egress"] and all("word" in x for x in d["egress"]))
        self.assertEqual(d["findings"][0]["ai"], "gpu")

    def test_sarif(self):
        d = json.loads(report.to_sarif(*topo()))
        ids = [r["ruleId"] for r in d["runs"][0]["results"]]
        self.assertEqual(sorted(ids), ["PL001", "PL003", "PL003", "PL005"])
        defined = {r["id"] for r in d["runs"][0]["tool"]["driver"]["rules"]}
        self.assertTrue(set(ids) <= defined)

    def test_csv_blocks_formula_injection(self):
        data = test_gcp.project()
        data["projects"]["p1"]["forwarding_rules"][0]["name"] = '=HYPERLINK("http://x","click")'
        rows = list(csv.reader(io.StringIO(report.to_csv(*topo(data)))))
        firsts = [r[0] for r in rows[1:]]
        self.assertEqual([x for x in firsts if not x.startswith("outbound")],
                         ["reachable"] * 3 + ["other traffic blocked"] * 3 + ["blocked"])
        self.assertTrue(all(len(r) == len(rows[0]) for r in rows))
        for row in rows:
            for cell in row:
                self.assertFalse(cell[:1] in "=+-@" and cell, cell)

    def test_cli_formats_and_bad_input(self):
        fixture = os.path.join(HERE, "fixtures", "gcp")
        for fmt in ("text", "json", "csv", "sarif"):
            self.assertEqual(main(["scan", fixture, "--format", fmt, "--out", os.devnull]), 0)
        self.assertEqual(main(["scan", os.path.join(HERE, "no-such-folder")]), 2)


if __name__ == "__main__":
    unittest.main()
