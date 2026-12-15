import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secops_toolkit.log_analyzer import analyze_log_text

SAMPLE = """\
Dec 14 10:00:11 h sshd[1]: Failed password for invalid user admin from 203.0.113.7 port 1 ssh2
Dec 14 10:01:11 h sshd[1]: Failed password for invalid user admin from 203.0.113.7 port 2 ssh2
Dec 14 10:02:11 h sshd[1]: Failed password for james from 198.51.100.4 port 3 ssh2
Dec 14 10:03:11 h sshd[1]: Accepted password for james from 198.51.100.4 port 4 ssh2
Dec 14 10:04:11 h app[9]: ERROR something broke
"""


class TestLogAnalyzer(unittest.TestCase):
    def setUp(self):
        self.report = analyze_log_text(SAMPLE)

    def test_counts(self):
        self.assertEqual(self.report.total_lines, 5)
        self.assertEqual(self.report.failed_logins_by_ip["203.0.113.7"], 2)
        self.assertEqual(self.report.failed_logins_by_user["admin"], 2)
        self.assertEqual(self.report.successful_logins, [("james", "198.51.100.4")])
        self.assertEqual(len(self.report.error_lines), 1)

    def test_suspicious_threshold(self):
        self.assertEqual(self.report.suspicious_ips(threshold=2), [("203.0.113.7", 2)])
        self.assertEqual(self.report.suspicious_ips(threshold=5), [])


if __name__ == "__main__":
    unittest.main()
