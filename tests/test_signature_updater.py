import threading
import io
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from sfss.signature_updater import Updater, MAX_DATABASE_BYTES


class SignatureUpdaterTests(unittest.TestCase):
    def test_concurrent_start_returns_same_job(self):
        updater = Updater()
        entered = threading.Event()
        release = threading.Event()
        def blocked_run():
            entered.set()
            release.wait(3)
        with patch.object(updater, 'run', side_effect=blocked_run) as run:
            first = updater.handle('start')
            entered.wait(1)
            second = updater.handle('start')
            self.assertEqual(first['job_id'], second['job_id'])
            self.assertEqual(second['status'], 'running')
            self.assertEqual(run.call_count, 1)
            release.set()

    def test_failed_process_is_reported_and_retry_has_new_job(self):
        updater = Updater()
        with patch('sfss.signature_updater.subprocess.Popen', side_effect=OSError('not installed')):
            updater.state['status'] = 'running'
            updater.run()
        self.assertEqual(updater.handle('status')['status'], 'failed')
        self.assertIn('not installed', updater.handle('status')['error'])
        self.assertIsNotNone(updater.handle('status')['finished_at'])
        with patch.object(updater, 'run'):
            retry = updater.handle('start')
        self.assertEqual(retry['status'], 'running')
        self.assertTrue(retry['job_id'])

    def test_caller_cannot_supply_command(self):
        updater = Updater()
        self.assertEqual(updater.handle('freshclam --evil'), {'error': 'unsupported operation'})
        self.assertEqual(updater.handle('status')['status'], 'idle')


class OfflineDatabaseTests(unittest.TestCase):
    def test_invalid_filename_size_and_parallel_upload_do_not_read_body(self):
        updater = Updater()
        stream = io.BytesIO(b"unexpected")
        self.assertFalse(updater.receive_upload("../daily.cvd", 512, stream, lambda x: None)["accepted"])
        self.assertFalse(updater.receive_upload("daily.cvd", MAX_DATABASE_BYTES + 1, stream, lambda x: None)["accepted"])
        updater.state["status"] = "running"
        self.assertEqual(409, updater.receive_upload("daily.cvd", 512, stream, lambda x: None)["http_status"])
        self.assertEqual(0, stream.tell())

    def test_interrupted_upload_releases_job_and_cleans_staging(self):
        with tempfile.TemporaryDirectory() as root, patch("sfss.signature_updater.DATABASE", Path(root)):
            updater = Updater()
            accepted = []
            result = updater.receive_upload("daily.cvd", 512, io.BytesIO(b"short"), accepted.append)
            self.assertTrue(accepted[0]["accepted"])
            self.assertFalse(result["accepted"])
            self.assertEqual("failed", updater.handle("status")["status"])
            self.assertIn("interrupted", updater.handle("status")["error"])
            self.assertEqual([], list(Path(root).iterdir()))

    def test_bad_signature_and_wrong_type_preserve_existing_database(self):
        for verification, identity, error in (("not verified", "daily", "signature"), ("Verification OK", "main", "filename")):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as root:
                root = Path(root)
                old = root / "daily.cvd";old.write_bytes(b"original installed database")
                staging = tempfile.TemporaryDirectory(dir=root)
                incoming = Path(staging.name) / "daily.cvd";incoming.write_bytes(b"uploaded bytes")
                updater = Updater();updater.state["status"] = "running"
                with patch("sfss.signature_updater.DATABASE", root), patch.object(updater,"checked_command",return_value=verification), patch("sfss.signature_updater.archive_database_type",return_value=identity):
                    updater.install_upload("daily.cvd",incoming,staging)
                self.assertEqual(b"original installed database",old.read_bytes())
                self.assertEqual("failed",updater.state["status"])
                self.assertIn(error,updater.state["error"])

    def test_lower_version_is_rejected_without_running_database_loader(self):
        with tempfile.TemporaryDirectory() as root:
            root=Path(root);old=root/"daily.cld";old.write_bytes(b"newer installed")
            staging=tempfile.TemporaryDirectory(dir=root);incoming=Path(staging.name)/"daily.cvd";incoming.write_bytes(b"older incoming")
            updater=Updater()
            with patch("sfss.signature_updater.DATABASE",root),patch.object(updater,"checked_command",return_value="Verification OK") as command,patch("sfss.signature_updater.archive_database_type",return_value="daily"),patch("sfss.signature_updater.database_version",side_effect=[10,11]):
                updater.install_upload("daily.cvd",incoming,staging)
            self.assertEqual("failed",updater.state["status"])
            self.assertIn("rollback",updater.state["error"])
            self.assertEqual(1,command.call_count)
            self.assertEqual(b"newer installed",old.read_bytes())
