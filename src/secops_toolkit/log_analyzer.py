"""Parse authentication/system logs and flag brute-force style patterns.

Deliberately dependency-free: the point is a small, auditable tool an
operator can run on a jump host with nothing but Python 3.10+.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

# Matches common sshd lines, e.g.:
#   Dec 14 10:02:11 host sshd[1234]: Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2
#   Dec 14 10:03:01 host sshd[1234]: Accepted password for james from 198.51.100.4 port 51240 ssh2
_SSHD_RE = re.compile(
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

# Generic severity keywords for non-sshd lines.
_ERROR_RE = re.compile(r"\b(ERROR|CRITICAL|FATAL|Out of memory|OOM)\b", re.IGNORECASE)


@dataclass
class LogReport:
    total_lines: int = 0
    failed_logins_by_ip: Counter = field(default_factory=Counter)
    failed_logins_by_user: Counter = field(default_factory=Counter)
    successful_logins: list = field(default_factory=list)  # (user, ip)
    error_lines: list = field(default_factory=list)

    def suspicious_ips(self, threshold: int = 5) -> list:
        """IPs with at least ``threshold`` failed logins, worst first."""
        return [
            (ip, count)
            for ip, count in self.failed_logins_by_ip.most_common()
            if count >= threshold
        ]

    def targeted_users(self, threshold: int = 5) -> list:
        """Usernames with at least ``threshold`` failed logins, worst first."""
        return [
            (user, count)
            for user, count in self.failed_logins_by_user.most_common()
            if count >= threshold
        ]

    def summary(self, threshold: int = 5) -> str:
        lines = [
            f"Lines scanned: {self.total_lines}",
            f"Failed logins: {sum(self.failed_logins_by_ip.values())} "
            f"from {len(self.failed_logins_by_ip)} source IP(s)",
            f"Successful logins: {len(self.successful_logins)}",
            f"Error/critical lines: {len(self.error_lines)}",
        ]
        suspicious = self.suspicious_ips(threshold)
        if suspicious:
            lines.append(f"Suspicious IPs (>= {threshold} failures):")
            lines += [f"  {ip}: {count} failed attempts" for ip, count in suspicious]
        targeted = self.targeted_users(threshold)
        if targeted:
            lines.append(f"Targeted users (>= {threshold} failures):")
            lines += [f"  {user}: {count} failed attempts" for user, count in targeted]
        return "\n".join(lines)


def analyze_log_text(text: str) -> LogReport:
    """Analyze log content already loaded as text (keeps the parser testable)."""
    report = LogReport()
    for line in text.splitlines():
        if not line.strip():
            continue
        report.total_lines += 1
        match = _SSHD_RE.search(line)
        if match:
            if match.group("result") == "Failed":
                report.failed_logins_by_ip[match.group("ip")] += 1
                report.failed_logins_by_user[match.group("user")] += 1
            else:
                report.successful_logins.append((match.group("user"), match.group("ip")))
            continue
        if _ERROR_RE.search(line):
            report.error_lines.append(line.strip())
    return report


def analyze_log_file(path: str) -> LogReport:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return analyze_log_text(handle.read())
