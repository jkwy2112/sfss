"""LocalBlobStore + PostgreSQL acceptance, without a scanner or release worker."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
from pathlib import Path
import tempfile
import threading
import unittest
import uuid
from unittest.mock import patch

try:
    import pgserver
    import psycopg
except ImportError:
    pgserver = psycopg = None

from sfss.pg_transfers import PART_SIZE, Repository
from sfss.pg_uploads import UploadConflict, UploadInvalid, UploadService, UploadUnavailable
from sfss.v2_storage import LocalBlobStore
from sfss.zone_policy import Principal


def sha256(data):
    return hashlib.sha256(data).hexdigest()


@unittest.skipUnless(pgserver and psycopg, 'optional pgserver and psycopg required')
class V2FileFlowFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cluster = tempfile.TemporaryDirectory(prefix='sfss-file-pg-', dir='/tmp/opencode')
        cls.server = pgserver.get_server(Path(cls.cluster.name) / 'pgdata', cleanup_mode='stop')
        cls.uri = cls.server.get_uri()
        root = Path(__file__).parents[1] / 'deploy/postgresql'
        cls.migrations = [(root / name).read_text() for name in
                          ('001_multi_zone.sql', '002_transfer_creation.sql')]
        with psycopg.connect(cls.uri) as db:
            print('Real file-flow PostgreSQL:', db.execute('SHOW server_version').fetchone()[0])

    @classmethod
    def tearDownClass(cls):
        try:
            cls.server.cleanup()
        finally:
            cls.cluster.cleanup()

    def connect(self):
        return psycopg.connect(self.uri, dbname=self.database)

    def setUp(self):
        self.database = 'flow_' + uuid.uuid4().hex
        with psycopg.connect(self.uri, autocommit=True) as db:
            db.execute(psycopg.sql.SQL('CREATE DATABASE {}').format(
                psycopg.sql.Identifier(self.database)))
        self.addCleanup(self.drop_database)
        self.files = tempfile.TemporaryDirectory(prefix='sfss-real-files-', dir='/tmp/opencode')
        self.addCleanup(self.files.cleanup)
        self.root = Path(self.files.name) / 'blobs'
        self.storage = LocalBlobStore(self.root)
        self.addCleanup(self.storage.close)
        with self.connect() as db:
            for migration in self.migrations:
                db.execute(migration)
            db.execute('''INSERT INTO sfss_v2.zone(id,name) VALUES ('office','Office'),('lab','Lab');
                INSERT INTO sfss_v2.gateway(id,zone_id,certificate_identity)
                VALUES ('gateway','office','cert-office');
                INSERT INTO sfss_v2.principal(id,kind,display_name) VALUES ('alice','human','Alice');
                INSERT INTO sfss_v2.channel(id,source_zone_id,destination_zone_id,active_policy_id)
                VALUES ('channel','office','lab','policy');
                INSERT INTO sfss_v2.policy_version
                (id,channel_id,version,restrictions,required_scanners,ttl_seconds)
                VALUES ('policy','channel',1,'{"max_bytes":10000000}',ARRAY['av'],3600);
                INSERT INTO sfss_v2.channel_grant(principal_id,channel_id,action)
                VALUES ('alice','channel','send'),('alice','channel','receive')''')
        self.principal = Principal('alice', 'office')
        self.content = b'a' * PART_SIZE + b'final real file part\x00\xff'
        self.metadata = Repository(self.connect).create_transfer(self.principal, 'cert-office',
            'lab', 'file.bin', len(self.content), 'acceptance', uuid.uuid4().hex)
        self.upload_id = self.metadata['upload']['id']
        self.transfer_id = self.metadata['transfer']['id']
        self.service = UploadService(self.connect, self.storage)

    def drop_database(self):
        with psycopg.connect(self.uri, autocommit=True) as db:
            db.execute(psycopg.sql.SQL('DROP DATABASE {} WITH (FORCE)').format(
                psycopg.sql.Identifier(self.database)))

    def sql(self, query, params=()):
        with self.connect() as db:
            cursor = db.execute(query, params)
            return cursor.fetchall() if cursor.description else None

    def put(self, number, data=None, expected=None):
        if data is None:
            data = self.content[(number - 1) * PART_SIZE:number * PART_SIZE]
        return self.service.put_part(self.principal, 'cert-office', self.upload_id,
            number, io.BytesIO(data), len(data), expected or sha256(data))

    def put_all(self):
        return [self.put(2), self.put(1)]  # Arrival order must not affect assembly.

    def complete(self, expected=None):
        return self.service.complete(self.principal, 'cert-office', self.upload_id,
                                     expected or sha256(self.content))

    def counts(self):
        with self.connect() as db:
            return tuple(db.execute('SELECT count(*) FROM sfss_v2.' + table).fetchone()[0]
                         for table in ('upload_part', 'artifact', 'job', 'outbox', 'audit_event'))

    def assert_not_published(self, audit_count):
        self.assertEqual(self.counts(), (2, 0, 0, 0, audit_count))
        self.assertEqual(self.sql('SELECT state,sha256 FROM sfss_v2.transfer'), [('uploading', None)])
        self.assertEqual(self.sql('SELECT state FROM sfss_v2.upload_session'), [('uploading',)])


class V2FileFlowTests(V2FileFlowFixture):
    def test_multipart_real_files_idempotency_and_quarantine_contents(self):
        parts = self.put_all()
        original_refs = self.sql('SELECT storage_ref FROM sfss_v2.upload_part ORDER BY part_number')
        self.assertEqual(self.put(1), parts[1])
        self.assertEqual(self.sql('SELECT storage_ref FROM sfss_v2.upload_part ORDER BY part_number'),
                         original_refs)
        with self.assertRaises(UploadConflict):
            self.put(1, b'b' * PART_SIZE)
        result = self.complete()
        self.assertEqual(result['state'], 'pending_scan')
        self.assertEqual(self.complete(), result)
        self.assertEqual(self.counts(), (2, 1, 1, 1, 4))
        artifact = self.sql('SELECT isolation_ref,released_ref,sha256,size_bytes FROM sfss_v2.artifact')[0]
        self.assertTrue(artifact[0].startswith('quarantine/'))
        self.assertIsNone(artifact[1])
        with self.storage.open_read(artifact[0]) as stream:
            actual = stream.read()
        self.assertEqual(actual, self.content)
        self.assertEqual((artifact[2], artifact[3]), (sha256(actual), len(actual)))
        self.assertEqual(self.sql('SELECT state,attempts FROM sfss_v2.job'), [('pending', 0)])
        self.assertEqual(len(list((self.root / 'quarantine').iterdir())), 1)
        self.assertTrue(all((self.root / ref[0]).is_file() for ref in original_refs))
        description = self.service.describe(self.principal, 'cert-office', self.upload_id)
        self.assertEqual([p['part_number'] for p in description['parts']], [1, 2])
        for public in (parts, result, description):
            for forbidden in ('storage_ref', 'isolation_ref', 'parts/', 'quarantine/', str(self.root)):
                self.assertNotIn(forbidden, str(public))

    def test_wrong_part_digest_rejected_safely(self):
        with self.assertRaises(UploadInvalid) as error:
            self.put(1, expected='0' * 64)
        self.assertEqual(error.exception.status, 422)
        self.assertNotIn(str(self.root), str(error.exception))
        self.assertEqual(self.counts(), (0, 0, 0, 0, 1))
        self.assertEqual(list((self.root / 'parts').iterdir()), [])

    def test_wrong_complete_digest_rejected_without_publication(self):
        self.put_all()
        with self.assertRaises(UploadInvalid) as error:
            self.complete('0' * 64)
        self.assertEqual(error.exception.status, 422)
        self.assertNotIn(str(self.root), str(error.exception))
        self.assert_not_published(3)
        self.assertEqual(list((self.root / 'quarantine').iterdir()), [])

    def test_tampered_part_rejected_even_if_size_unchanged(self):
        self.put_all()
        ref = self.sql('SELECT storage_ref FROM sfss_v2.upload_part WHERE part_number=1')[0][0]
        path = self.root / ref
        path.chmod(0o600)
        try:
            with path.open('r+b') as stream:
                stream.write(b'x')
        finally:
            path.chmod(0o400)
        with self.assertRaises(UploadInvalid):
            self.complete()
        self.assert_not_published(3)
        self.assertEqual(list((self.root / 'quarantine').iterdir()), [])

    def install_audit_failure(self):
        self.sql('''CREATE FUNCTION sfss_v2.fail_file_audit() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'secret /internal/path'; END; $$;
            CREATE TRIGGER fail_file_audit BEFORE INSERT ON sfss_v2.audit_event
            FOR EACH ROW EXECUTE FUNCTION sfss_v2.fail_file_audit()''')

    def test_complete_audit_failure_rolls_back_retaining_quarantine_candidate(self):
        self.put_all()
        self.install_audit_failure()
        with self.assertRaises(UploadUnavailable) as error:
            self.complete()
        self.assertNotIn('secret', str(error.exception))
        self.assert_not_published(3)
        candidates = list((self.root / 'quarantine').iterdir())
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0].read_bytes(), self.content)
        self.assertEqual(len(list((self.root / 'parts').iterdir())), 2)
        self.sql('DROP TRIGGER fail_file_audit ON sfss_v2.audit_event')
        self.assertEqual(self.complete()['state'], 'pending_scan')
        self.assertEqual(self.counts(), (2, 1, 1, 1, 4))
        self.assertTrue(candidates[0].exists())

    def test_part_audit_failure_retains_unreferenced_part(self):
        self.install_audit_failure()
        with self.assertRaises(UploadUnavailable):
            self.put(1)
        self.assertEqual(self.counts(), (0, 0, 0, 0, 1))
        candidates = list((self.root / 'parts').iterdir())
        self.assertEqual(len(candidates), 1)
        self.assertEqual(sha256(candidates[0].read_bytes()), sha256(self.content[:PART_SIZE]))
        self.assertEqual(list((self.root / 'quarantine').iterdir()), [])

    def test_completed_replay_reports_current_state_without_reassembly(self):
        self.put_all()
        result = self.complete()
        self.assertEqual(result['state'], 'pending_scan')
        for state in ('scanning', 'released', 'quarantined'):
            # Simulate another component's state change; this test runs no
            # scanner/release worker and does not claim release authorization.
            self.sql('UPDATE sfss_v2.transfer SET state=%s WHERE id=%s', (state, self.transfer_id))
            self.assertEqual(self.complete(), dict(result, state=state))
        self.assertEqual(len(list((self.root / 'quarantine').iterdir())), 1)
        self.assertEqual(self.counts(), (2, 1, 1, 1, 4))
        with self.assertRaises(UploadConflict):
            self.complete('f' * 64)

    def test_concurrent_real_assembly_creates_one_artifact_job_and_outbox(self):
        self.put_all()
        barrier = threading.Barrier(2)
        store = self.storage

        class SynchronizedStorage:
            def assemble(self, *args, **kwargs):
                blob = store.assemble(*args, **kwargs)
                barrier.wait(timeout=10)
                return blob

        self.service = UploadService(self.connect, SynchronizedStorage())
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(self.complete) for _ in range(2)]
            results = [future.result(timeout=20) for future in futures]
        self.assertEqual(results[0], results[1])
        self.assertEqual(self.counts(), (2, 1, 1, 1, 4))
        self.assertEqual(len(list((self.root / 'quarantine').iterdir())), 2)
        self.assertEqual(self.sql('SELECT state FROM sfss_v2.transfer'), [('pending_scan',)])

    def test_real_part_fsync_and_publication_io_failures_are_503(self):
        for target in ('fsync', 'link'):
            with self.subTest(target=target), patch('sfss.v2_storage.os.' + target,
                    side_effect=OSError('secret /internal/disk/path')):
                with self.assertRaises(UploadUnavailable) as error:
                    self.put(1)
            self.assertEqual(error.exception.status, 503)
            self.assertNotIn('secret', str(error.exception))
            self.assertNotIn(str(self.root), str(error.exception))
            self.assertEqual(self.counts(), (0, 0, 0, 0, 1))
            self.assertEqual(self.sql('SELECT state,sha256 FROM sfss_v2.transfer'), [('uploading', None)])
            self.assertEqual(list((self.root / 'parts').iterdir()), [])
            self.assertEqual(list((self.root / 'staging').iterdir()), [])

    def test_real_complete_fsync_and_publication_io_failures_are_503(self):
        self.put_all()
        for target in ('fsync', 'link'):
            with self.subTest(target=target), patch('sfss.v2_storage.os.' + target,
                    side_effect=OSError('secret /internal/disk/path')):
                with self.assertRaises(UploadUnavailable) as error:
                    self.complete()
            self.assertEqual(error.exception.status, 503)
            self.assertNotIn('secret', str(error.exception))
            self.assertNotIn(str(self.root), str(error.exception))
            self.assert_not_published(3)
            self.assertEqual(list((self.root / 'quarantine').iterdir()), [])
            self.assertEqual(list((self.root / 'staging').iterdir()), [])
            self.assertEqual(len(list((self.root / 'parts').iterdir())), 2)

    def test_real_missing_part_is_503_not_integrity_error(self):
        self.put_all()
        ref = self.sql('SELECT storage_ref FROM sfss_v2.upload_part WHERE part_number=1')[0][0]
        (self.root / ref).unlink()
        with self.assertRaises(UploadUnavailable) as error:
            self.complete()
        self.assertEqual(error.exception.status, 503)
        self.assertNotIn(str(self.root), str(error.exception))
        self.assert_not_published(3)

    def test_invalid_internal_part_reference_is_503(self):
        self.put_all()
        self.sql("UPDATE sfss_v2.upload_part SET storage_ref='/secret/internal/path' WHERE part_number=1")
        with self.assertRaises(UploadUnavailable) as error:
            self.complete()
        self.assertEqual(error.exception.status, 503)
        self.assertNotIn('secret', str(error.exception))
        self.assert_not_published(3)


if __name__ == '__main__':
    unittest.main()
