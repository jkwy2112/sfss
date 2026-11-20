"""V2 Worker 启动器校验测试（不依赖 PostgreSQL/psycopg）。"""
import io
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

from sfss.v2_workers import build_scanners


class ScannerLoaderTest(unittest.TestCase):
    def test_production_refuses_mock_scanners(self):
        with self.assertRaisesRegex(ValueError, "production"):
            build_scanners("mock", "production")

    def test_development_mock_is_bounded_and_clean_only(self):
        scanners = build_scanners("mock", "development")
        result = scanners["mock"](io.BytesIO(b"payload" * 4))
        self.assertEqual("clean", result["status"])

    def test_missing_module_is_refused(self):
        with self.assertRaisesRegex(ValueError, "SCANNER_MODULE"):
            build_scanners("", "production")

    def test_module_without_scanners_dict_is_refused(self):
        with tempfile_module("SCANNERS = []"):
            with self.assertRaisesRegex(ValueError, "SCANNERS"):
                build_scanners("fake_scanner_module", "development")

    def test_valid_module_is_loaded_with_validation(self):
        with tempfile_module("SCANNERS = {'clamav': lambda stream: {'status': 'clean'}}"):
            scanners = build_scanners("fake_scanner_module", "development")
            self.assertEqual({"clamav"}, set(scanners))
            self.assertEqual("clean", scanners["clamav"](io.BytesIO(b""))["status"])

    def test_invalid_adapter_entries_are_refused(self):
        with tempfile_module("SCANNERS = {'bad name': 'not callable'}"):
            with self.assertRaisesRegex(ValueError, "invalid adapter"):
                build_scanners("fake_scanner_module", "development")


class tempfile_module:
    """把源码写成可导入模块，退出时清理。"""

    def __init__(self, source: str):
        import tempfile
        self.directory = tempfile.TemporaryDirectory(prefix="sfss-workers-",
                                                     dir="/tmp/opencode")
        (Path(self.directory.name) / "fake_scanner_module.py").write_text(source)
        self._old_path = sys.path.copy()
        sys.path.insert(0, self.directory.name)

    def __enter__(self):
        return self

    def __exit__(self, *exception):
        sys.path[:] = self._old_path
        sys.modules.pop("fake_scanner_module", None)
        self.directory.cleanup()


class WorkerCLITest(unittest.TestCase):
    def test_missing_environment_refuses_before_any_import(self):
        environment = dict(os.environ)
        for name in ("SFSS_V2_DATABASE_URL", "SFSS_V2_STORAGE_ROOT"):
            os.environ.pop(name, None)
        try:
            result = subprocess.run(
                [sys.executable, "-m", "sfss.v2_workers", "scan", "--once"],
                capture_output=True, text=True, env={**environment,
                                                    "SFSS_V2_DATABASE_URL": "",
                                                    "SFSS_V2_STORAGE_ROOT": ""},
                cwd=ROOT)
        finally:
            os.environ.clear()
            os.environ.update(environment)
        self.assertEqual(2, result.returncode)
        self.assertIn("SFSS_V2_DATABASE_URL", result.stderr)

    def test_interval_bounds_are_enforced(self):
        from sfss.v2_workers import main
        self.assertEqual(2, main(["scan", "--once", "--interval", "0.1"]))
        self.assertEqual(2, main(["release", "--once", "--interval", "9999"]))


if __name__ == "__main__":
    unittest.main()
