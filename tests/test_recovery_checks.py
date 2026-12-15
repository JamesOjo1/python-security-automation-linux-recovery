import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secops_toolkit.recovery_checks import (
    check_cache_dir,
    check_memory,
    check_recent_errors,
    check_service,
    parse_meminfo,
)

MEMINFO_OK = "MemTotal:       16384000 kB\nMemAvailable:   8192000 kB\n"
MEMINFO_LOW = "MemTotal:       16384000 kB\nMemAvailable:    512000 kB\n"


class TestRecoveryChecks(unittest.TestCase):
    def test_parse_meminfo(self):
        self.assertEqual(parse_meminfo(MEMINFO_OK)["MemTotal"], 16384000)

    def test_memory_pass_and_warn(self):
        self.assertEqual(check_memory(MEMINFO_OK).status, "pass")
        self.assertEqual(check_memory(MEMINFO_LOW).status, "warn")
        self.assertEqual(check_memory("").status, "fail")

    def test_cache_dir_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            pathlib.Path(tmp, "blob.bin").write_bytes(b"x" * 2048)
            self.assertEqual(check_cache_dir(tmp, warn_size_mb=1024).status, "pass")
            self.assertEqual(check_cache_dir(tmp, warn_size_mb=0.001).status, "warn")
        self.assertEqual(check_cache_dir("/nonexistent/path").status, "warn")

    def test_service_states(self):
        def fake_runner(state):
            return lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=state + "\n")

        self.assertEqual(check_service("sshd", runner=fake_runner("active")).status, "pass")
        self.assertEqual(check_service("sshd", runner=fake_runner("failed")).status, "fail")

    def test_recent_errors(self):
        self.assertEqual(check_recent_errors("all good\n").status, "pass")
        result = check_recent_errors("ok\nERROR boom\nOut of memory: killed\n")
        self.assertEqual(result.status, "warn")
        self.assertIn("2 error line(s)", result.detail)


if __name__ == "__main__":
    unittest.main()
