import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secops_toolkit.vuln_triage import (
    dedupe,
    load_findings_csv,
    load_findings_json,
    prioritize,
)

JSON = """{"findings": [
  {"host": "a", "plugin_id": "1", "title": "Crit", "severity": "critical", "cve": "cve-2026-0001", "cvss": 9.8},
  {"host": "a", "plugin_id": "1", "title": "Crit dup", "severity": "critical", "cve": "CVE-2026-0001", "cvss": 9.8},
  {"host": "b", "plugin_id": "2", "title": "Med", "severity": "medium", "cve": "", "cvss": 5.0},
  {"host": "b", "plugin_id": "3", "title": "High", "severity": "high", "cve": "", "cvss": 7.0}
]}"""


class TestVulnTriage(unittest.TestCase):
    def test_dedupe_and_order(self):
        findings = load_findings_json(JSON)
        self.assertEqual(len(findings), 4)
        self.assertEqual(len(dedupe(findings)), 3)
        queue = prioritize(findings)
        self.assertEqual([f.severity for f in queue], ["critical", "high", "medium"])
        self.assertEqual(queue[0].cve, "CVE-2026-0001")  # normalized uppercase

    def test_csv_loading(self):
        findings = load_findings_csv(
            "host,plugin_id,title,severity,cve,cvss\nh1,9,Thing,low,,2.0\n"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].host, "h1")

    def test_bad_severity_and_cvss_coerced(self):
        findings = load_findings_json(
            '[{"host": "h", "plugin_id": "1", "title": "x", "severity": "weird", "cvss": "n/a"}]'
        )
        self.assertEqual(findings[0].severity, "info")
        self.assertEqual(findings[0].cvss, 0.0)


if __name__ == "__main__":
    unittest.main()
