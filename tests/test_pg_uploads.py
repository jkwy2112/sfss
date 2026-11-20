"""Real PostgreSQL transaction acceptance with FAKE storage, not filesystem acceptance.

Storage checks below exercise orchestration only. Streaming, symlink/race safety,
fsync/durability and filesystem permissions require real-storage integration.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import io
from pathlib import Path
import tempfile
import threading
import unittest
import uuid

try:
    import pgserver
    import psycopg
except ImportError:
    pgserver = psycopg = None

from sfss.pg_transfers import AccessDenied, PART_SIZE, Repository, TransferError
from sfss.pg_uploads import (
    UploadConflict, UploadInvalid, UploadNotFound, UploadService,
    UploadUnavailable,
)
from sfss.v2_storage import StorageError, StorageIntegrityError, StoredBlob
from sfss.zone_policy import Principal


def digest(data):
    return hashlib.sha256(data).hexdigest()


class FakeStorage:
    """In-memory fake ONLY for the DB protocol; intentionally not production storage."""
    def __init__(self):
        self.data = {}
        self.calls = []
        self.after_write = None
        self.after_assemble = None
        self.bad_blob = False

    def _store(self, data, size, expected):
        if len(data) != size or digest(data) != expected:
            raise StorageIntegrityError('fake storage secret /internal/path')
        blob = StoredBlob('fake:' + uuid.uuid4().hex, expected, size)
        self.data[blob.ref] = data
        return replace(blob, size_bytes=True) if self.bad_blob else blob

    def write_part(self, stream, *, size_bytes, expected_sha256):
        self.calls.append('write_part')
        blob = self._store(stream.read(), size_bytes, expected_sha256)
        if self.after_write:
            self.after_write()
        return blob

    def assemble(self, parts, *, total_size, expected_sha256):
        self.calls.append('assemble')
        for part in parts:
            assert isinstance(part, StoredBlob)
            assert len(self.data[part.ref]) == part.size_bytes
            assert digest(self.data[part.ref]) == part.sha256
        # Small test fixtures only; the service never joins file contents.
        blob = self._store(b''.join(self.data[p.ref] for p in parts),
                           total_size, expected_sha256)
        if self.after_assemble:
            self.after_assemble()
        return blob

    def discard(self, ref):
        raise AssertionError('uncertain candidates must not be discarded')


class Unreadable:
    def read(self, *args):
        raise AssertionError('stream read before authorization')


@unittest.skipUnless(pgserver and psycopg, 'optional pgserver and psycopg required')
class PostgreSQLUploadsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix='sfss-upload-', dir='/tmp/opencode')
        cls.server = pgserver.get_server(Path(cls.directory.name) / 'pgdata', cleanup_mode='stop')
        cls.uri = cls.server.get_uri()
        root = Path(__file__).parents[1] / 'deploy/postgresql'
        cls.migrations = [(root / name).read_text() for name in
                          ('001_multi_zone.sql', '002_transfer_creation.sql')]
        with psycopg.connect(cls.uri) as db:
            print('Upload transaction acceptance PostgreSQL:',
                  db.execute('SHOW server_version').fetchone()[0])

    @classmethod
    def tearDownClass(cls):
        try:
            cls.server.cleanup()
        finally:
            cls.directory.cleanup()

    def connect(self):
        return psycopg.connect(self.uri, dbname=self.database)

    def setUp(self):
        self.database = 'upload_' + uuid.uuid4().hex
        with psycopg.connect(self.uri, autocommit=True) as db:
            db.execute(psycopg.sql.SQL('CREATE DATABASE {}').format(
                psycopg.sql.Identifier(self.database)))
        self.addCleanup(self.drop_database)
        with self.connect() as db:
            for migration in self.migrations:
                db.execute(migration)
            db.execute('''INSERT INTO sfss_v2.zone(id,name) VALUES
                ('office','office'),('lab','lab'),('rd','rd');
                INSERT INTO sfss_v2.gateway(id,zone_id,certificate_identity) VALUES
                ('go','office','cert-office'),('gr','rd','cert-rd');
                INSERT INTO sfss_v2.principal(id,kind,display_name) VALUES
                ('alice','human','Alice'),('bob','human','Bob'),('robot','service','Robot');
                INSERT INTO sfss_v2.channel(id,source_zone_id,destination_zone_id,active_policy_id)
                VALUES ('ol','office','lab','p1');
                INSERT INTO sfss_v2.policy_version
                (id,channel_id,version,restrictions,required_scanners,ttl_seconds)
                VALUES ('p1','ol',1,'{"max_bytes":10000000}',ARRAY['av'],3600);
                INSERT INTO sfss_v2.channel_grant(principal_id,channel_id,action) VALUES
                ('alice','ol','send'),('alice','ol','receive'),
                ('bob','ol','send'),('bob','ol','receive'),
                ('robot','ol','send'),('robot','ol','receive')''')
        self.alice = Principal('alice', 'office')
        self.storage = FakeStorage()
        self.service = UploadService(self.connect, self.storage)
        self.repo = Repository(self.connect)
        self.content = b'upload transaction acceptance'
        self.create()

    def drop_database(self):
        with psycopg.connect(self.uri, autocommit=True) as db:
            db.execute(psycopg.sql.SQL('DROP DATABASE {} WITH (FORCE)').format(
                psycopg.sql.Identifier(self.database)))

    def create(self, principal=None):
        self.metadata = self.repo.create_transfer(principal or self.alice, 'cert-office',
            'lab', 'test.bin', len(self.content), 'test', str(uuid.uuid4()))
        self.upload = self.metadata['upload']['id']
        self.transfer = self.metadata['transfer']['id']

    def put(self, data=None, **kwargs):
        data = self.content if data is None else data
        args = dict(principal=self.alice, verified_certificate_identity='cert-office',
                    upload_id=self.upload, part_number=1, stream=io.BytesIO(data),
                    size_bytes=len(data), expected_sha256=digest(data))
        args.update(kwargs)
        return self.service.put_part(**args)

    def complete(self, **kwargs):
        args = dict(principal=self.alice, verified_certificate_identity='cert-office',
                    upload_id=self.upload, expected_sha256=digest(self.content))
        args.update(kwargs)
        return self.service.complete(**args)

    def sql(self, query, params=()):
        with self.connect() as db:
            cursor = db.execute(query, params)
            return cursor.fetchall() if cursor.description else None

    def counts(self):
        with self.connect() as db:
            return tuple(db.execute('SELECT count(*) FROM sfss_v2.' + table).fetchone()[0]
                         for table in ('upload_part', 'artifact', 'job', 'outbox', 'audit_event'))

    def assert_uploading(self):
        self.assertEqual(self.sql('SELECT state,sha256 FROM sfss_v2.transfer WHERE id=%s',
                                  (self.transfer,)), [('uploading', None)])
        self.assertEqual(self.sql('SELECT state FROM sfss_v2.upload_session WHERE id=%s',
                                  (self.upload,)), [('uploading',)])

    def test_roundtrip_metadata_audit_and_pending_scan_no_worker(self):
        request = str(uuid.uuid4())
        part = self.put(request_id=request)
        self.assertEqual(part, dict(part_number=1, size_bytes=len(self.content),
                                   sha256=digest(self.content)))
        description = self.service.describe(self.alice, 'cert-office', self.upload)
        self.assertEqual(description['parts'], [part])
        self.assertNotIn('ref', str(description))
        result = self.complete(request_id=request)
        self.assertEqual(result, dict(transfer_id=self.transfer, upload_id=self.upload,
            state='pending_scan', sha256=digest(self.content), size_bytes=len(self.content)))
        self.assertEqual(self.complete(), result)
        self.assertEqual(self.counts(), (1, 1, 1, 1, 3))
        self.assertEqual(self.sql('SELECT state,attempts FROM sfss_v2.job'), [('pending', 0)])
        self.assertEqual(self.sql('SELECT state FROM sfss_v2.transfer'), [('pending_scan',)])
        self.assertEqual(self.sql('SELECT released_ref FROM sfss_v2.artifact'), [(None,)])
        self.assertEqual(self.sql("SELECT request_id FROM sfss_v2.audit_event WHERE action LIKE %s",
                                  ('upload.%',)),
                         [(request,), (request,)])
        description = self.service.describe(self.alice, 'cert-office', self.upload)
        self.assertEqual(description['upload']['state'], 'completed')
        self.assertNotIn('fake:', str(description))

    def test_authorization_precedes_storage_and_stream_read(self):
        invalids = [dict(principal=Principal('bob', 'office')),
                    dict(principal=replace(self.alice, session_zone_id='rd'),
                         verified_certificate_identity='cert-rd'),
                    dict(verified_certificate_identity='cert-rd'),
                    dict(verified_certificate_identity='forged'),
                    dict(principal=replace(self.alice, kind='service'))]
        for args in invalids:
            with self.subTest(args=args), self.assertRaises(AccessDenied):
                self.put(stream=Unreadable(), **args)
            with self.assertRaises(AccessDenied):
                self.service.describe(args.get('principal', self.alice),
                    args.get('verified_certificate_identity', 'cert-office'), self.upload)
            with self.assertRaises(AccessDenied):
                self.complete(**args)
        self.assertEqual(self.storage.calls, [])

    def test_current_disable_and_both_grants_required(self):
        for table, record in (('channel', 'ol'), ('gateway', 'go'), ('principal', 'alice'),
                              ('zone', 'office'), ('zone', 'lab')):
            self.sql('UPDATE sfss_v2.' + table + ' SET enabled=false WHERE id=%s', (record,))
            with self.assertRaises(AccessDenied):
                self.put(stream=Unreadable())
            self.sql('UPDATE sfss_v2.' + table + ' SET enabled=true WHERE id=%s', (record,))
        for action in ('send', 'receive'):
            self.sql('DELETE FROM sfss_v2.channel_grant WHERE principal_id=%s AND action=%s',
                     ('alice', action))
            with self.assertRaises(AccessDenied):
                self.put(stream=Unreadable())
            self.sql("INSERT INTO sfss_v2.channel_grant VALUES ('alice','ol',%s,DEFAULT)", (action,))
        self.assertEqual(self.storage.calls, [])

    def test_service_scope_checked_against_original_channel(self):
        robot = Principal('robot', 'office', kind='service',
                          token_channel_ids=frozenset({'ol'}), token_actions=frozenset({'send'}))
        self.create(robot)
        for principal in (replace(robot, token_channel_ids=frozenset({'other'})),
                          replace(robot, token_actions=frozenset({'receive'}))):
            with self.assertRaises(AccessDenied):
                self.put(principal=principal, stream=Unreadable())
        self.put(principal=robot)
        self.assertEqual(self.complete(principal=robot)['state'], 'pending_scan')

    def test_original_policy_not_active_policy(self):
        self.sql('''INSERT INTO sfss_v2.policy_version
            (id,channel_id,version,restrictions,required_scanners,ttl_seconds)
            VALUES ('p2','ol',2,'{"max_bytes":1}',ARRAY['other'],1);
            UPDATE sfss_v2.channel SET active_policy_id='p2' ''')
        self.put()
        self.complete()
        self.assertEqual(self.sql('SELECT policy_id FROM sfss_v2.transfer'), [('p1',)])

    def test_validation_before_storage(self):
        for changes in ([dict(part_number=n) for n in (True, False, 0, -1, 2, 1.0, '1')]
                        + [dict(size_bytes=n) for n in (True, 0, 1, len(self.content) + 1)]
                        + [dict(expected_sha256=h) for h in ('A' * 64, 'a' * 63, 'a' * 64 + '\n', None)]
                        + [dict(request_id=r) for r in ('not-uuid', uuid.uuid4(), True)]):
            with self.subTest(changes=changes), self.assertRaises(UploadInvalid):
                self.put(stream=Unreadable(), **changes)
        self.assertEqual(self.storage.calls, [])

    def test_unknown_upload(self):
        with self.assertRaises(UploadNotFound):
            self.put(upload_id='missing', stream=Unreadable())
        self.assertEqual(self.storage.calls, [])

    def test_same_part_idempotent_without_replacing_ref(self):
        original = self.put()
        refs = self.sql('SELECT storage_ref FROM sfss_v2.upload_part')
        self.assertEqual(self.put(), original)
        self.assertEqual(self.sql('SELECT storage_ref FROM sfss_v2.upload_part'), refs)
        with self.assertRaises(UploadConflict):
            self.put(b'x' * len(self.content))
        self.assertEqual(self.counts(), (1, 0, 0, 0, 2))
        self.assertEqual(self.sql('SELECT storage_ref FROM sfss_v2.upload_part'), refs)
        self.assertEqual(len(self.storage.data), 3)  # retained, never unsafe deletion

    def test_second_authorization_after_write(self):
        self.storage.after_write = lambda: self.sql('UPDATE sfss_v2.channel SET enabled=false')
        with self.assertRaises(AccessDenied):
            self.put()
        self.assertEqual(self.counts(), (0, 0, 0, 0, 1))
        self.assert_uploading()
        self.assertEqual(len(self.storage.data), 1)

    def test_complete_rechecks_authorization_after_assembly(self):
        self.put()
        self.storage.after_assemble = lambda: self.sql(
            "DELETE FROM sfss_v2.channel_grant WHERE principal_id='alice' AND action='receive'")
        with self.assertRaises(AccessDenied):
            self.complete()
        self.assertEqual(self.counts(), (1, 0, 0, 0, 2))
        self.assert_uploading()

    def test_missing_part_and_wrong_digest(self):
        with self.assertRaises(UploadConflict):
            self.complete()
        self.assertEqual(self.storage.calls, [])
        self.put()
        with self.assertRaises(UploadInvalid) as error:
            self.complete(expected_sha256='0' * 64)
        self.assertNotIn('secret', str(error.exception))
        self.assert_uploading()
        self.assertEqual(self.counts(), (1, 0, 0, 0, 2))

    def expire(self):
        # Keep schema's expires_at > created_at constraint valid.
        self.sql("""UPDATE sfss_v2.transfer SET created_at=clock_timestamp()-interval '2 hours',
            expires_at=clock_timestamp()-interval '1 hour';
            UPDATE sfss_v2.upload_session SET created_at=clock_timestamp()-interval '2 hours',
            expires_at=clock_timestamp()-interval '1 hour'""")

    def test_expiry_before_storage(self):
        self.expire()
        with self.assertRaises(UploadConflict):
            self.put(stream=Unreadable())
        with self.assertRaises(UploadConflict):
            self.complete()
        self.assertEqual(self.storage.calls, [])

    def test_expiry_during_write_and_assembly(self):
        self.storage.after_write = self.expire
        with self.assertRaises(UploadConflict):
            self.put()
        self.assertEqual(self.counts(), (0, 0, 0, 0, 1))
        self.storage.after_write = None
        self.create()
        self.put()
        self.storage.after_assemble = self.expire
        with self.assertRaises(UploadConflict):
            self.complete()
        self.assert_uploading()

    def test_storage_return_is_validated(self):
        self.storage.bad_blob = True
        with self.assertRaises(UploadInvalid):
            self.put()
        self.assertEqual(self.counts(), (0, 0, 0, 0, 1))
        self.storage.bad_blob = False
        self.put()
        self.storage.bad_blob = True
        with self.assertRaises(UploadInvalid):
            self.complete()
        self.assert_uploading()

    def test_multipart_exact_plan_and_order(self):
        self.content = b'a' * PART_SIZE + b'last'
        self.create()
        self.put(data=self.content[PART_SIZE:], part_number=2)
        with self.assertRaises(UploadConflict):
            self.complete()
        self.put(data=self.content[:PART_SIZE], part_number=1)
        self.assertEqual([p['part_number'] for p in
            self.service.describe(self.alice, 'cert-office', self.upload)['parts']], [1, 2])
        self.complete()
        self.assertEqual(self.sql('SELECT size_bytes FROM sfss_v2.artifact'), [(len(self.content),)])

    def test_part_snapshot_drift_fails_closed(self):
        self.put()
        self.storage.after_assemble = lambda: self.sql(
            "UPDATE sfss_v2.upload_part SET storage_ref='changed' WHERE upload_id=%s", (self.upload,))
        with self.assertRaises(UploadConflict):
            self.complete()
        self.assert_uploading()
        self.assertEqual(self.counts(), (1, 0, 0, 0, 2))

    def test_plan_drift_after_write_fails_closed(self):
        self.storage.after_write = lambda: self.sql('''UPDATE sfss_v2.upload_session
            SET expires_at=expires_at+interval '1 minute' WHERE id=%s''', (self.upload,))
        with self.assertRaises(UploadConflict):
            self.put()
        self.assertEqual(self.counts(), (0, 0, 0, 0, 1))

    def test_corrupt_part_sizes_and_numbers_rejected_before_assembly(self):
        self.put()
        for mutation, restore in (
            ('UPDATE sfss_v2.upload_part SET part_number=2',
             'UPDATE sfss_v2.upload_part SET part_number=1'),
            ('UPDATE sfss_v2.upload_part SET size_bytes=size_bytes+1',
             'UPDATE sfss_v2.upload_part SET size_bytes=size_bytes-1')):
            self.sql(mutation)
            with self.assertRaises(UploadConflict):
                self.complete()
            self.sql(restore)
        self.assertNotIn('assemble', self.storage.calls)

    def test_storage_error_does_not_leak_raw_exception(self):
        def failed_write(*args, **kwargs):
            raise OSError('secret /internal/storage/path')
        self.storage.write_part = failed_write
        with self.assertRaises(UploadUnavailable) as error:
            self.put()
        self.assertNotIn('secret', str(error.exception))
        self.assert_uploading()

    def test_invalid_request_ids_do_not_open_database(self):
        def forbidden_connect():
            self.fail('invalid request ID must not access database')
        service = UploadService(forbidden_connect, self.storage)
        for request_id in ('invalid', True, uuid.uuid4(), str(uuid.uuid4()) + '\n'):
            with self.assertRaises(UploadInvalid):
                service.put_part(self.alice, 'cert-office', self.upload, 1,
                    Unreadable(), len(self.content), digest(self.content), request_id=request_id)
            with self.assertRaises(UploadInvalid):
                service.complete(self.alice, 'cert-office', self.upload,
                    digest(self.content), request_id=request_id)

    def test_uncertain_commit_keeps_potentially_committed_blob(self):
        real_connect = self.connect

        class CommitThenFail:
            def __enter__(self):
                self.db = real_connect()
                self.db.__enter__()
                return self.db

            def __exit__(self, *args):
                result = self.db.__exit__(*args)
                if args[0] is None:
                    # The FIRST phase has no upload_part yet; fail only after a
                    # successful final commit, modelling an ambiguous result.
                    with real_connect() as check:
                        stored = check.execute('SELECT count(*) FROM sfss_v2.upload_part').fetchone()[0]
                    if stored:
                        raise OSError('connection lost after commit /secret')
                return result

        self.service.connect = CommitThenFail
        with self.assertRaises(UploadUnavailable):
            self.put()
        self.assertEqual(self.counts(), (1, 0, 0, 0, 2))
        self.assertEqual(len(self.storage.data), 1)
        self.service.connect = real_connect
        self.assertEqual(self.put()['sha256'], digest(self.content))

    def install_failure(self, table):
        self.sql('''CREATE FUNCTION sfss_v2.fail_upload_test() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'secret /internal/path'; END; $$;
            CREATE TRIGGER fail_upload_test BEFORE INSERT ON sfss_v2.''' + table + '''
            FOR EACH ROW EXECUTE FUNCTION sfss_v2.fail_upload_test()''')

    def test_audit_failure_rolls_back_part_without_deleting_blob(self):
        self.install_failure('audit_event')
        with self.assertRaises(UploadUnavailable) as error:
            self.put()
        self.assertNotIn('secret', str(error.exception))
        self.assertEqual(self.counts(), (0, 0, 0, 0, 1))
        self.assertEqual(len(self.storage.data), 1)

    def test_complete_atomic_audit_failure(self):
        self.put()
        self.install_failure('audit_event')
        with self.assertRaises(UploadUnavailable) as error:
            self.complete()
        self.assertNotIn('secret', str(error.exception))
        self.assertEqual(self.counts(), (1, 0, 0, 0, 2))
        self.assert_uploading()
        self.assertEqual(len(self.storage.data), 2)

    def test_complete_atomic_outbox_failure(self):
        self.put()
        self.install_failure('outbox')
        with self.assertRaises(UploadUnavailable):
            self.complete()
        self.assertEqual(self.counts(), (1, 0, 0, 0, 2))
        self.assert_uploading()

    def test_concurrent_completion_same_digest_one_job(self):
        self.put()
        barrier = threading.Barrier(2)
        self.storage.after_assemble = lambda: barrier.wait(timeout=10)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(self.complete) for _ in range(2)]
            results = [future.result(timeout=20) for future in futures]
        self.assertEqual(results[0], results[1])
        self.assertEqual(self.counts(), (1, 1, 1, 1, 3))
        self.storage.after_assemble = None
        with self.assertRaises(UploadConflict):
            self.complete(expected_sha256='f' * 64)
        with self.assertRaises(UploadConflict):
            self.put(stream=Unreadable())
        self.sql('UPDATE sfss_v2.channel SET enabled=false')
        with self.assertRaises(AccessDenied):
            self.complete()

    def test_database_failure_has_safe_domain_error(self):
        def unavailable():
            raise RuntimeError('secret database password /path')
        service = UploadService(unavailable, self.storage)
        with self.assertRaises(TransferError) as error:
            service.describe(self.alice, 'cert-office', self.upload)
        self.assertEqual(error.exception.status, 503)
        self.assertNotIn('secret', str(error.exception))

    def test_completed_replay_returns_current_transfer_state(self):
        self.put()
        self.assertEqual(self.complete()['state'], 'pending_scan')
        for state in ('scanning', 'released', 'quarantined'):
            self.sql('UPDATE sfss_v2.transfer SET state=%s WHERE id=%s', (state, self.transfer))
            self.assertEqual(self.complete()['state'], state)
        self.assertEqual(self.counts(), (1, 1, 1, 1, 3))
        self.assertEqual(self.storage.calls, ['write_part', 'assemble'])

    def test_typed_storage_rejection_maps_to_422_without_message(self):
        def rejected(*args, **kwargs):
            raise StorageIntegrityError('secret /internal/storage/path')
        self.storage.write_part = rejected
        with self.assertRaises(UploadInvalid) as error:
            self.put()
        self.assertEqual(error.exception.status, 422)
        self.assertNotIn('secret', str(error.exception))
        self.assert_uploading()

    def test_storage_unavailability_maps_to_503_without_message(self):
        self.put()

        def unavailable(*args, **kwargs):
            raise StorageError('secret /internal/storage/path')

        self.storage.write_part = unavailable
        self.storage.assemble = unavailable
        for operation in (self.put, self.complete):
            with self.assertRaises(UploadUnavailable) as error:
                operation()
            self.assertEqual(error.exception.status, 503)
            self.assertNotIn('secret', str(error.exception))
        self.assertEqual(self.counts(), (1, 0, 0, 0, 2))
        self.assert_uploading()


if __name__ == '__main__':
    unittest.main()
