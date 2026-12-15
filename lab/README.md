# Linux Recovery Verification Lab

A reproducible, safe way to practice the post-incident workflow: *service
down -> read the logs -> find the resource cause -> fix -> verify with
automated checks*. Everything here is synthetic and runs unprivileged.

## Scenario

An application host starts failing. The auth log shows a brute-force attempt
in progress, and the application log shows a cache growing until the kernel
kills the process for running out of memory. (This mirrors a real incident
pattern - a service dying because its cache was never cleared - with all
details replaced by lab data.)

## Run it

From the repository root:

```bash
# 1. Who is attacking the login service?
PYTHONPATH=src python3 -m secops_toolkit.cli analyze-log sample-data/auth.log

# 2. What do we patch first?
PYTHONPATH=src python3 -m secops_toolkit.cli triage sample-data/findings.json

# 3. Is this host healthy - memory, disk, cache size, key services?
PYTHONPATH=src python3 -m secops_toolkit.cli check-host --cache-dir /tmp --service cron
```

Expected: step 1 flags `203.0.113.7` (7 failed attempts against `admin`) and
exits non-zero; step 2 collapses the duplicate critical finding and orders
critical -> high -> medium; step 3 prints pass/warn/fail lines and exits
non-zero only on a hard failure.

## Verify the toolkit itself

```bash
python3 -m unittest discover -s tests -v
```

## Design notes

- Parsers take text, not file paths, so `/proc/meminfo` and log parsing are
  unit-tested without root or a specific machine.
- The service check injects its command runner, so tests never shell out to
  a real `systemctl`.
- Exit codes are meaningful (non-zero on suspicious IPs / failed checks), so
  the same commands drop into CI or a monitoring cron job unchanged.
