import tempfile
import threading
import time
import unittest
from pathlib import Path

from sfss.db import Store
from sfss.jobs import SQLiteJobQueue


class DurableJobQueueTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / "sfss.db")

    def tearDown(self):
        self.temp.cleanup()

    def test_running_job_heartbeat_renews_only_the_current_owner(self):
        now = int(time.time())
        self.store.execute(
            "INSERT INTO scan_jobs(kind,object_id,state,attempts,available_at,lease_until,lease_owner,created_at,updated_at) "
            "VALUES('scan_object','heartbeat','running',1,?,?,?,?,?)",
            (now, now + 1, "owner-1", now, now),
        )
        queue = SQLiteJobQueue(self.store, workers=1, lease_seconds=30, max_attempts=1)
        row = self.store.one("SELECT * FROM scan_jobs WHERE object_id='heartbeat'")
        self.assertTrue(queue._renew_lease(row))
        renewed = self.store.one("SELECT lease_until FROM scan_jobs WHERE object_id='heartbeat'")["lease_until"]
        self.assertGreaterEqual(renewed, int(time.time()) + 29)
        self.assertFalse(queue._renew_lease({**row, "lease_owner":"stale-owner"}))

    def test_job_is_persisted_claimed_and_completed(self):
        completed = threading.Event()
        queue = SQLiteJobQueue(self.store, workers=1, lease_seconds=30, max_attempts=1)
        def scan_object(object_id):
            self.assertEqual("object-1", object_id); completed.set()
        scan_object.__name__ = "scan_object"
        def scan_outbound(_): pass
        scan_outbound.__name__ = "scan_outbound"
        queue.start({"scan_object":scan_object, "scan_outbound":scan_outbound})
        try:
            queue.submit(scan_object, "object-1")
            self.assertTrue(completed.wait(3))
            for _ in range(100):
                row = self.store.one("SELECT * FROM scan_jobs WHERE object_id='object-1'")
                if row and row["state"] == "completed": break
                completed.wait(0.01)
            self.assertEqual("completed", row["state"])
            self.assertEqual(1, row["attempts"])
        finally:
            queue.stop()

    def test_exhausted_job_is_failed_and_dead_lettered(self):
        dead = threading.Event(); received = []
        queue = SQLiteJobQueue(self.store, workers=1, lease_seconds=30, max_attempts=1)
        def scan_object(_): raise RuntimeError("scanner crashed")
        scan_object.__name__ = "scan_object"
        def scan_outbound(_): pass
        scan_outbound.__name__ = "scan_outbound"
        queue.start({"scan_object":scan_object, "scan_outbound":scan_outbound},
                    lambda kind, object_id, error: (received.append((kind, object_id, error)), dead.set()))
        try:
            queue.submit(scan_object, "object-2")
            self.assertTrue(dead.wait(3))
            row = self.store.one("SELECT * FROM scan_jobs WHERE object_id='object-2'")
            self.assertEqual("failed", row["state"])
            self.assertEqual([("scan_object", "object-2", "RuntimeError")], received)
        finally:
            queue.stop()

    def test_running_job_from_previous_process_is_reclaimed_immediately(self):
        now = 1
        self.store.execute(
            "INSERT INTO scan_jobs(kind,object_id,state,attempts,available_at,lease_until,created_at,updated_at) "
            "VALUES('scan_object','abandoned','running',1,?,?,?,?)", (now, 2 ** 31, now, now),
        )
        handled = threading.Event()
        queue = SQLiteJobQueue(self.store, workers=1, lease_seconds=30, max_attempts=3)
        def scan_object(object_id):
            self.assertEqual("abandoned", object_id); handled.set()
        scan_object.__name__ = "scan_object"
        def scan_outbound(_): pass
        scan_outbound.__name__ = "scan_outbound"
        queue.start({"scan_object":scan_object, "scan_outbound":scan_outbound})
        try:
            self.assertTrue(handled.wait(3))
        finally:
            queue.stop()

    @staticmethod
    def handlers(scan_object):
        def scan_outbound(_): pass
        scan_object.__name__ = "scan_object"
        scan_outbound.__name__ = "scan_outbound"
        return {"scan_object":scan_object, "scan_outbound":scan_outbound}

    def wait_state(self, object_id, state, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            row = self.store.one("SELECT state FROM scan_jobs WHERE object_id=?", (object_id,))
            if row and row["state"] == state: return row
            time.sleep(0.02)
        self.fail(f"job {object_id} did not reach {state}")

    def test_claim_database_error_does_not_kill_worker(self):
        handled = threading.Event()
        queue = SQLiteJobQueue(self.store, workers=1, lease_seconds=30)
        original_claim = queue._claim
        failures = [RuntimeError("temporary sqlite outage")]
        def claim_once_fails():
            if failures: raise failures.pop()
            return original_claim()
        queue._claim = claim_once_fails
        queue.start(self.handlers(lambda object_id: handled.set()))
        try:
            scan_object = self.handlers(lambda _: None)["scan_object"]
            queue.submit(scan_object, "first-after-claim-error")
            self.assertTrue(handled.wait(3))
            queue.submit(scan_object, "claimed-after-error")
            self.wait_state("claimed-after-error", "completed")
            self.assertTrue(queue.health()["workers"]["healthy"])
            self.assertGreaterEqual(queue.health()["workers"]["failures"], 1)
        finally:
            queue.stop()

    def test_ack_database_error_retries_without_false_completion_or_duplicate_handler(self):
        handled = threading.Event(); calls = []
        queue = SQLiteJobQueue(self.store, workers=1, lease_seconds=30)
        original_execute = self.store.execute
        failures = [RuntimeError("temporary ack outage")]
        def execute(sql, params=()):
            if "SET state='completed'" in sql and failures:
                raise failures.pop()
            return original_execute(sql, params)
        def scan_object(object_id):
            calls.append(object_id); handled.set()
        queue.start(self.handlers(scan_object))
        self.store.execute = execute
        try:
            queue.submit(scan_object, "ack-retry")
            self.assertTrue(handled.wait(3))
            self.wait_state("ack-retry", "completed")
            self.assertEqual(["ack-retry"], calls)
            self.assertTrue(queue.health()["workers"]["healthy"])
        finally:
            self.store.execute = original_execute
            queue.stop()

    def test_retry_database_error_is_retried_and_later_job_is_processed(self):
        handled = threading.Event(); failures = [RuntimeError("scanner failed")]
        queue = SQLiteJobQueue(self.store, workers=1, lease_seconds=30, max_attempts=2)
        original_execute = self.store.execute
        db_failures = [RuntimeError("temporary retry-write outage")]
        def execute(sql, params=()):
            if "SET state='queued'" in sql and db_failures:
                raise db_failures.pop()
            return original_execute(sql, params)
        def scan_object(object_id):
            if object_id == "retry-write" and failures:
                raise failures.pop()
            if object_id == "after-retry": handled.set()
        queue.start(self.handlers(scan_object))
        self.store.execute = execute
        try:
            queue.submit(scan_object, "retry-write")
            self.wait_state("retry-write", "queued")
            queue.submit(scan_object, "after-retry")
            self.assertTrue(handled.wait(3))
            self.wait_state("after-retry", "completed")
            self.assertEqual(1, queue.health()["workers"]["alive"])
            self.assertTrue(queue.health()["workers"]["healthy"])
        finally:
            self.store.execute = original_execute
            queue.stop()

    def test_health_reports_expected_and_dead_worker(self):
        queue = SQLiteJobQueue(self.store, workers=1, lease_seconds=30)
        queue._claim = lambda: (_ for _ in ()).throw(SystemExit("worker stopped"))
        self.assertFalse(queue.health()["workers"]["healthy"])
        queue.start(self.handlers(lambda _: None))
        try:
            deadline = time.monotonic() + 2
            while queue.health()["workers"]["alive"] and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(0, queue.health()["workers"]["alive"])
            self.assertEqual(1, queue.health()["workers"]["expected"])
            self.assertFalse(queue.health()["workers"]["healthy"])
        finally:
            queue.stop()


if __name__ == "__main__": unittest.main()
