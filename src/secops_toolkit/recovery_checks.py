"""Linux recovery verification checks.

Born from a real incident pattern: a service died, the logs said it ran out
of memory, and the root cause was a cache that had never been cleared. The
fix took minutes; *proving* the host was healthy again is the part worth
automating. Each check returns a structured result so the same code runs in
a lab, in CI, or on a production host after an incident.

Parsers take text input (``/proc/meminfo``, ``df`` output) so they are unit
testable without root or a specific machine.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass


@dataclass
class CheckResult:
    name: str
    status: str  # "pass", "warn", or "fail"
    detail: str

    def line(self) -> str:
        return f"[{self.status.upper():4s}] {self.name}: {self.detail}"


def parse_meminfo(text: str) -> dict:
    """Parse /proc/meminfo into {field: kilobytes}."""
    values = {}
    for line in text.splitlines():
        match = re.match(r"^(\w+):\s+(\d+)\s*kB", line)
        if match:
            values[match.group(1)] = int(match.group(2))
    return values


def check_memory(meminfo_text: str, warn_available_pct: float = 15.0) -> CheckResult:
    mem = parse_meminfo(meminfo_text)
    total = mem.get("MemTotal", 0)
    available = mem.get("MemAvailable", 0)
    if not total:
        return CheckResult("memory", "fail", "MemTotal not found in /proc/meminfo")
    pct = available / total * 100
    detail = f"{available / 1024:.0f} MiB available of {total / 1024:.0f} MiB ({pct:.1f}%)"
    if pct < warn_available_pct:
        return CheckResult(
            "memory", "warn",
            detail + " - low headroom; check for cache growth or memory leaks",
        )
    return CheckResult("memory", "pass", detail)


def check_disk(path: str = "/", warn_used_pct: float = 85.0) -> CheckResult:
    usage = shutil.disk_usage(path)
    pct = usage.used / usage.total * 100
    detail = (
        f"{path}: {usage.free / 2**30:.1f} GiB free of "
        f"{usage.total / 2**30:.1f} GiB ({pct:.1f}% used)"
    )
    if pct >= warn_used_pct:
        return CheckResult("disk", "warn", detail + " - investigate large files/caches")
    return CheckResult("disk", "pass", detail)


def directory_size_bytes(path: str) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                continue  # file vanished mid-walk; not a failure
    return total


def check_cache_dir(path: str, warn_size_mb: float = 1024.0) -> CheckResult:
    """The incident check: an unbounded cache quietly eats the host."""
    if not os.path.isdir(path):
        return CheckResult("cache", "warn", f"{path} does not exist")
    size_mb = directory_size_bytes(path) / 2**20
    detail = f"{path}: {size_mb:.1f} MiB"
    if size_mb >= warn_size_mb:
        return CheckResult(
            "cache", "warn",
            detail + f" - exceeds {warn_size_mb:.0f} MiB; review retention/cleanup policy",
        )
    return CheckResult("cache", "pass", detail)


def check_service(name: str, runner=subprocess.run) -> CheckResult:
    """systemd service health. ``runner`` is injectable for tests."""
    try:
        result = runner(
            ["systemctl", "is-active", name],
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CheckResult(f"service:{name}", "warn", f"could not query systemctl: {exc}")
    state = (result.stdout or "").strip() or "unknown"
    if state == "active":
        return CheckResult(f"service:{name}", "pass", "active")
    return CheckResult(f"service:{name}", "fail", f"state is '{state}', expected 'active'")


def check_recent_errors(log_text: str, limit: int = 5) -> CheckResult:
    errors = [
        line.strip()
        for line in log_text.splitlines()
        if re.search(r"\b(ERROR|CRITICAL|FATAL|Out of memory)\b", line, re.IGNORECASE)
    ]
    if not errors:
        return CheckResult("recent-errors", "pass", "no error lines found")
    shown = "; ".join(errors[-limit:])
    return CheckResult(
        "recent-errors", "warn", f"{len(errors)} error line(s); most recent: {shown}"
    )


def run_host_checks(cache_dir: str = "/var/cache", services: tuple = ()) -> list:
    """Run the standard post-incident verification set on this host."""
    results = []
    try:
        with open("/proc/meminfo", encoding="utf-8") as handle:
            results.append(check_memory(handle.read()))
    except OSError as exc:
        results.append(CheckResult("memory", "warn", f"unavailable: {exc}"))
    results.append(check_disk("/"))
    results.append(check_cache_dir(cache_dir))
    for service in services:
        results.append(check_service(service))
    return results
