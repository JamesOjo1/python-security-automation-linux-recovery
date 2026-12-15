# Python Security Automation & Linux Recovery Verification

Small, dependency-free Python tools for the unglamorous work that keeps
systems secure: reading logs before an attacker finishes guessing, turning
scanner noise into a patch queue, and *proving* a Linux host is healthy after
an incident instead of hoping.

Built as portfolio work by **James Ojo**, DevSecOps Engineer (cybersecurity
focus). It reflects real patterns from my work - ACAS vulnerability scanning
and triage, log-driven troubleshooting (including a service that died when
its cache filled memory), and Python automation - rebuilt as clean,
synthetic, public-safe code. No employer code or data.

## Tools

| Command | What it does |
| --- | --- |
| `secops analyze-log <file>` | Parses sshd auth logs; flags source IPs and targeted users over a failure threshold; surfaces error/OOM lines |
| `secops triage <findings.json\|.csv>` | Normalizes scanner findings, deduplicates by host + CVE/plugin, orders a work queue by severity then CVSS |
| `secops check-host` | Post-incident verification: memory headroom, disk usage, cache-directory size, systemd service state |

## Quick start

Requires Python 3.10+. No third-party dependencies.

```bash
git clone https://github.com/JamesOjo1/python-security-automation-linux-recovery.git
cd python-security-automation-linux-recovery

PYTHONPATH=src python3 -m secops_toolkit.cli analyze-log sample-data/auth.log
PYTHONPATH=src python3 -m secops_toolkit.cli triage sample-data/findings.json
PYTHONPATH=src python3 -m secops_toolkit.cli check-host --cache-dir /tmp

python3 -m unittest discover -s tests -v
```

Or install it: `pip install .` provides the `secops` command.

Sample data in `sample-data/` is fully synthetic (documentation IP ranges
from RFC 5737, invented CVEs), so every command above is safe to run.

## Design choices

- **Standard library only.** Security tooling should run on a locked-down
  jump host and be auditable end-to-end; there is nothing to supply-chain.
- **Parsers take text, checks return structured results.** Log and
  `/proc/meminfo` parsing, and the `systemctl` call (injectable runner), are
  unit-tested without root, network, or a specific machine.
- **Exit codes mean something.** Suspicious IPs or failed host checks exit
  non-zero, so the tools compose with CI gates and monitoring - the same
  fail-the-build philosophy as pipeline SAST/DAST/container-scan gates.
- **Dedupe before prioritization.** The same CVE reported by three scans on
  one host is one unit of work; the queue shows what to fix first, not how
  noisy the scanner was.

## The lab

`lab/README.md` walks a reproducible incident scenario - brute-force login
attempts plus a cache-driven out-of-memory kill - through detection, triage,
and automated recovery verification.

## Limitations / next steps

- Log parsing targets common sshd formats; a production version would add
  journald/JSON log support and time-window correlation.
- Triage reads flat JSON/CSV exports; native scanner API ingestion and
  ticketing integration are natural extensions.
- Host checks are point-in-time; trending belongs in a monitoring system,
  with these checks as the verification step after remediation.

## License

MIT - see `LICENSE`.
