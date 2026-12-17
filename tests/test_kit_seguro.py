import json
import os
import tempfile
import unittest
from pathlib import Path

from kit_seguro.cli import main
from kit_seguro.kev import load_kev_file
from kit_seguro.osv import Finding, ScanResult, parse_osv_output
from kit_seguro.priority import HOJE, MONITORIZAR, SEMANA, classify, counts, prioritize
from kit_seguro.report import render_html
from kit_seguro.severity import cvss3_base_score, label_pt, score_for_vulnerability

FIXTURES = Path(__file__).parent / "fixtures"


def load(name):
    with open(FIXTURES / name, encoding="utf-8") as fh:
        return json.load(fh)


class CvssTests(unittest.TestCase):
    def test_known_vectors(self):
        cases = {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H": 7.4,
            "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H": 7.2,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L": 5.3,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
            "CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
        }
        for vector, expected in cases.items():
            with self.subTest(vector=vector):
                self.assertEqual(cvss3_base_score(vector), expected)

    def test_invalid_vectors(self):
        for vector in ["", "garbage", "CVSS:4.0/AV:N/AC:L", "CVSS:3.1/AV:X/AC:L"]:
            self.assertIsNone(cvss3_base_score(vector))

    def test_label_fallback(self):
        vuln = {"database_specific": {"severity": "MODERATE"}}
        self.assertEqual(score_for_vulnerability(vuln), 4.0)
        self.assertEqual(label_pt(9.8), "Crítica")
        self.assertEqual(label_pt(None), "Desconhecida")


class PriorityTests(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(classify(5.0, exploited=True), HOJE)
        self.assertEqual(classify(9.0, False), HOJE)
        self.assertEqual(classify(7.0, False), SEMANA)
        self.assertEqual(classify(None, False), SEMANA)
        self.assertEqual(classify(6.9, False), MONITORIZAR)


class ParseTests(unittest.TestCase):
    def setUp(self):
        self.result = parse_osv_output(load("osv_sample.json"))
        self.kev = load_kev_file(str(FIXTURES / "kev_sample.json"))

    def test_counts_packages_and_findings(self):
        self.assertEqual(self.result.packages_scanned, 4)
        self.assertEqual(len(self.result.findings), 5)

    def test_score_computed_when_group_has_none(self):
        redos = next(f for f in self.result.findings if f.primary_id == "GHSA-29mw-wpgm-hmr9")
        self.assertEqual(redos.score, 5.3)
        self.assertEqual(redos.fixed_versions, ["4.17.21"])

    def test_prioritization_with_kev(self):
        findings = prioritize(self.result.findings, self.kev)
        self.assertEqual(counts(findings), {HOJE: 2, SEMANA: 2, MONITORIZAR: 1})
        first = findings[0]
        self.assertTrue(first.exploited)
        self.assertEqual(first.cves, ["CVE-2021-44228"])

    def test_empty_output(self):
        self.assertEqual(parse_osv_output({"results": []}).findings, [])


class ReportTests(unittest.TestCase):
    def test_third_party_text_is_escaped(self):
        f = Finding(
            package="<img src=x onerror=alert(1)>", version="1", ecosystem="npm",
            source="a.json", ids=['GHSA-"><script>x</script>'], aliases=[],
            summary="<script>alert('x')</script>", score=9.8, priority=HOJE,
        )
        page = render_html(ScanResult([f], 1, []), [f], target="<b>t</b>",
                           organization="<i>Org</i>", kev_available=True, offline=False)
        self.assertNotIn("<script>", page)
        self.assertNotIn("<img src=x", page)
        self.assertNotIn("<b>t</b>", page)
        self.assertIn("&lt;script&gt;", page)


class CliTests(unittest.TestCase):
    def test_end_to_end_from_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "r.html")
            js = os.path.join(tmp, "r.json")
            code = main([
                "scan", "--from-json", str(FIXTURES / "osv_sample.json"),
                "--kev-file", str(FIXTURES / "kev_sample.json"),
                "-o", out, "--json-output", js, "--fail-on", "hoje",
            ])
            self.assertEqual(code, 3)
            self.assertIn("Agir hoje", Path(out).read_text(encoding="utf-8"))
            data = json.loads(Path(js).read_text(encoding="utf-8"))
            self.assertEqual(data["counts"]["hoje"], 2)

    def test_missing_scanner_is_a_clean_error(self):
        code = main(["scan", ".", "--osv-scanner", "/nonexistent/osv-scanner", "--no-kev",
                     "-o", os.devnull])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
