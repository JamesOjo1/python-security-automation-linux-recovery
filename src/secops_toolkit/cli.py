"""Command-line interface: secops <command> ..."""

from __future__ import annotations

import argparse
import sys

from .log_analyzer import analyze_log_file
from .recovery_checks import run_host_checks
from .vuln_triage import load_findings_csv, load_findings_json, triage_summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="secops",
        description="Security automation: log analysis, vulnerability triage, "
        "and Linux recovery verification.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_log = sub.add_parser("analyze-log", help="Flag brute-force patterns in an auth log")
    p_log.add_argument("path", help="Path to the log file")
    p_log.add_argument("--threshold", type=int, default=5,
                       help="Failed logins before an IP/user is flagged (default 5)")

    p_triage = sub.add_parser("triage", help="Dedupe and prioritize scanner findings")
    p_triage.add_argument("path", help="Path to a .json or .csv findings export")

    p_host = sub.add_parser("check-host", help="Run Linux recovery verification checks")
    p_host.add_argument("--cache-dir", default="/var/cache",
                        help="Cache directory to size-check (default /var/cache)")
    p_host.add_argument("--service", action="append", default=[],
                        help="systemd service that must be active (repeatable)")

    args = parser.parse_args(argv)

    if args.command == "analyze-log":
        report = analyze_log_file(args.path)
        print(report.summary(threshold=args.threshold))
        return 1 if report.suspicious_ips(args.threshold) else 0

    if args.command == "triage":
        with open(args.path, encoding="utf-8") as handle:
            text = handle.read()
        findings = (
            load_findings_csv(text)
            if args.path.lower().endswith(".csv")
            else load_findings_json(text)
        )
        print(triage_summary(findings))
        return 0

    if args.command == "check-host":
        results = run_host_checks(
            cache_dir=args.cache_dir, services=tuple(args.service)
        )
        for result in results:
            print(result.line())
        return 1 if any(r.status == "fail" for r in results) else 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
