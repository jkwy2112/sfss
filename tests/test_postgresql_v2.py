"""Optional real PostgreSQL tests, using only a fresh temporary local cluster."""
from pathlib import Path
import tempfile
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor

try:
    import pgserver
    import psycopg
except ImportError:
    pgserver = psycopg = None

from sfss.pg_jobs import LeaseLost, PostgresJobs


@unittest.skipUnless(pgserver and psycopg, 'optional pgserver and psycopg required')
class PostgreSQLV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix='sfss-v2-', dir='/tmp/opencode')
        cls.server = pgserver.get_server(Path(cls.directory.name) / 'pgdata', cleanup_mode='stop')
        cls.uri = cls.server.get_uri()
        cls.sql = (Path(__file__).parents[1] / 'deploy/postgresql/001_multi_zone.sql').read_text()
        with psycopg.connect(cls.uri, autocommit=True) as db:
            db.execute(cls.sql)
            cls.version = db.execute('SHOW server_version').fetchone()[0]
        print('PostgreSQL v2 integration server:', cls.version)

    @classmethod
    def tearDownClass(cls):
        cls.server.cleanup()
        cls.directory.cleanup()

    def connect(self):
        return psycopg.connect(self.uri)

    def setUp(self):
        self.key = uuid.uuid4().hex
        self.source, self.target, self.channel = [self.key + s for s in ('src', 'dst', 'ch')]
        self.policy, self.owner, self.transfer = [self.key + s for s in ('pol', 'owner', 't')]
        with self.connect() as db:
            db.execute("INSERT INTO sfss_v2.zone(id,name) VALUES (%s,'source'),(%s,'target')", (self.source, self.target))
            db.execute('INSERT INTO sfss_v2.channel(id,source_zone_id,destination_zone_id,active_policy_id) VALUES (%s,%s,%s,%s)',
                       (self.channel, self.source, self.target, self.policy))
            db.execute("INSERT INTO sfss_v2.policy_version(id,channel_id,version,required_scanners,ttl_seconds) VALUES (%s,%s,1,ARRAY['av'],3600)",
                       (self.policy, self.channel))
            db.execute("INSERT INTO sfss_v2.principal(id,kind,display_name) VALUES (%s,'human','test')", (self.owner,))
            db.execute("""INSERT INTO sfss_v2.transfer(id,owner_id,channel_id,source_zone_id,destination_zone_id,policy_id,state,sha256,expires_at)
                VALUES (%s,%s,%s,%s,%s,%s,'pending_scan',%s,clock_timestamp()+interval '1 hour')""",
                (self.transfer, self.owner, self.channel, self.source, self.target, self.policy, 'a' * 64))
        self.jobs = PostgresJobs(self.connect)

    def job(self, attempts=3):
        job_id = self.key + 'job'
        with self.connect() as db:
            db.execute("""INSERT INTO sfss_v2.job(id,transfer_id,kind,idempotency_key,state,max_attempts)
                VALUES (%s,%s,'scan',%s,'pending',%s)""", (job_id, self.transfer, job_id, attempts))
        return job_id

    def expire(self, lease):
        with self.connect() as db:
            db.execute("UPDATE sfss_v2.job SET lease_until=clock_timestamp()-interval '1 second' WHERE id=%s", (lease.id,))

    def test_migration_rejects_second_application(self):
        with self.assertRaises(psycopg.Error), self.connect() as db:
            db.execute(self.sql)
        with self.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM sfss_v2.schema_migration').fetchone()[0], 1)

    def test_policy_and_transfer_binding_are_immutable(self):
        for statement, args in [
            ("UPDATE sfss_v2.policy_version SET ttl_seconds=1 WHERE id=%s", (self.policy,)),
            ("DELETE FROM sfss_v2.policy_version WHERE id=%s", (self.policy,)),
            ("UPDATE sfss_v2.transfer SET sha256=%s WHERE id=%s", ('b' * 64, self.transfer)),
            ("UPDATE sfss_v2.transfer SET destination_zone_id=%s WHERE id=%s", (self.source, self.transfer)),
        ]:
            with self.subTest(statement=statement), self.assertRaises(psycopg.Error), self.connect() as db:
                db.execute(statement, args)

    def test_artifact_and_approval_reject_wrong_digest(self):
        with self.assertRaises(psycopg.errors.ForeignKeyViolation), self.connect() as db:
            db.execute("INSERT INTO sfss_v2.artifact(id,transfer_id,sha256,size_bytes,isolation_ref) VALUES (%s,%s,%s,1,%s)",
                       (self.key, self.transfer, 'b' * 64, self.key))
        with self.assertRaises(psycopg.errors.ForeignKeyViolation), self.connect() as db:
            db.execute("""INSERT INTO sfss_v2.approval(id,transfer_id,sha256,destination_zone_id,policy_id,approver_id,decision,revision)
                VALUES (%s,%s,%s,%s,%s,%s,'approved',1)""",
                (self.key, self.transfer, 'b' * 64, self.target, self.policy, self.owner))

    def test_scan_cannot_borrow_another_artifact_or_policy(self):
        with self.connect() as db:
            db.execute("INSERT INTO sfss_v2.artifact(id,transfer_id,sha256,size_bytes,isolation_ref) VALUES (%s,%s,%s,1,%s)",
                       (self.key, self.transfer, 'a' * 64, self.key))
        with self.assertRaises(psycopg.errors.ForeignKeyViolation), self.connect() as db:
            db.execute("""INSERT INTO sfss_v2.scan_evidence(id,transfer_id,artifact_id,sha256,scanner,policy_id,rule_version,outcome)
                VALUES (%s,%s,%s,%s,'av',%s,'rules1','passed')""",
                (self.key, self.transfer, self.key, 'b' * 64, self.policy))

    def test_old_worker_cannot_renew_ack_or_retry_after_reclaim(self):
        job_id = self.job()
        old = self.jobs.claim('scan')
        self.assertEqual(old.id, job_id)
        self.assertIsNone(self.jobs.claim('scan'))
        self.expire(old)
        new = self.jobs.claim('scan')
        self.assertGreater(new.generation, old.generation)
        self.assertFalse(self.jobs.renew(old))
        self.assertFalse(self.jobs.retry(old))
        with self.assertRaises(LeaseLost):
            self.jobs.complete(old, lambda db: self.fail('stale publish invoked'))
        self.jobs.complete(new, lambda db: None)

    def test_publish_and_ack_roll_back_together(self):
        self.job()
        lease = self.jobs.claim('scan')
        def failed_publish(db):
            db.execute("UPDATE sfss_v2.transfer SET state='scanning' WHERE id=%s", (self.transfer,))
            raise RuntimeError('simulated audit write failure')
        with self.assertRaises(RuntimeError):
            self.jobs.complete(lease, failed_publish)
        with self.connect() as db:
            self.assertEqual(db.execute('SELECT state FROM sfss_v2.transfer WHERE id=%s', (self.transfer,)).fetchone()[0], 'pending_scan')
        self.jobs.complete(lease, lambda db: None)

    def test_lease_expiring_during_publish_rolls_back(self):
        self.job()
        lease = self.jobs.claim('scan')
        def publish(db):
            db.execute("UPDATE sfss_v2.transfer SET state='scanning' WHERE id=%s", (self.transfer,))
            db.execute("UPDATE sfss_v2.job SET lease_until=clock_timestamp()-interval '1 second' WHERE id=%s", (lease.id,))
        with self.assertRaises(LeaseLost):
            self.jobs.complete(lease, publish)
        with self.connect() as db:
            self.assertEqual(db.execute('SELECT state FROM sfss_v2.transfer WHERE id=%s', (self.transfer,)).fetchone()[0], 'pending_scan')
        self.jobs.complete(lease, lambda db: None)

    def test_exhausted_crashed_job_fails_without_replay(self):
        job_id = self.job(attempts=1)
        lease = self.jobs.claim('scan')
        self.expire(lease)
        self.assertIsNone(self.jobs.claim('scan'))
        with self.connect() as db:
            self.assertEqual(db.execute('SELECT state FROM sfss_v2.job WHERE id=%s', (job_id,)).fetchone()[0], 'failed')

    def test_concurrent_claims_have_one_owner(self):
        self.job()
        with ThreadPoolExecutor(max_workers=2) as pool:
            leases = list(pool.map(lambda _: self.jobs.claim('scan'), range(2)))
        claimed = [lease for lease in leases if lease is not None]
        self.assertEqual(len(claimed), 1)
        self.jobs.complete(claimed[0], lambda db: None)

    def test_outbox_and_business_change_roll_back_together(self):
        with self.assertRaises(RuntimeError), self.connect() as db:
            with db.transaction():
                db.execute("UPDATE sfss_v2.transfer SET state='scanning' WHERE id=%s", (self.transfer,))
                self.jobs.enqueue(db, transfer_id=self.transfer, kind='scan', idempotency_key=self.key)
                raise RuntimeError('simulated failed business audit')
        with self.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM sfss_v2.job WHERE transfer_id=%s', (self.transfer,)).fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT state FROM sfss_v2.transfer WHERE id=%s', (self.transfer,)).fetchone()[0], 'pending_scan')

    def test_enqueue_is_idempotent_but_rejects_changed_request(self):
        with self.connect() as db:
            first = self.jobs.enqueue(db, transfer_id=self.transfer, kind='scan', idempotency_key=self.key)
            second = self.jobs.enqueue(db, transfer_id=self.transfer, kind='scan', idempotency_key=self.key)
            self.assertEqual(first, second)
            self.assertEqual(db.execute('SELECT count(*) FROM sfss_v2.outbox WHERE job_id=%s', (first,)).fetchone()[0], 1)
        with self.assertRaises(ValueError), self.connect() as db:
            self.jobs.enqueue(db, transfer_id=self.transfer, kind='release', idempotency_key=self.key)
        self.jobs.complete(self.jobs.claim('scan'), lambda db: None)


if __name__ == '__main__':
    unittest.main()
