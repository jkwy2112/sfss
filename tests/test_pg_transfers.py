"""Optional integration tests: real temporary PostgreSQL, no production service."""
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from dataclasses import replace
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

from sfss import pg_transfers as transfers
from sfss.zone_policy import Principal


@unittest.skipUnless(pgserver and psycopg, 'optional pgserver and psycopg required')
class TransferRepositoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix='sfss-transfers-', dir='/tmp/opencode')
        try:
            cls.server = pgserver.get_server(Path(cls.directory.name) / 'pgdata', cleanup_mode='stop')
            cls.uri = cls.server.get_uri()
            root = Path(__file__).parents[1] / 'deploy/postgresql'
            cls.migrations = [(root / name).read_text() for name in
                              ('001_multi_zone.sql', '002_transfer_creation.sql')]
            with psycopg.connect(cls.uri) as db:
                print('Transfer integration PostgreSQL:', db.execute('SHOW server_version').fetchone()[0])
        except Exception:
            if hasattr(cls, 'server'):
                cls.server.cleanup()
            cls.directory.cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        try:
            cls.server.cleanup()
        finally:
            cls.directory.cleanup()

    def setUp(self):
        self.database = 'test_' + uuid.uuid4().hex
        with psycopg.connect(self.uri, autocommit=True) as db:
            db.execute(psycopg.sql.SQL('CREATE DATABASE {}').format(psycopg.sql.Identifier(self.database)))
        self.addCleanup(self.drop_database)
        with self.connect() as db:
            for migration in self.migrations:
                db.execute(migration)
            db.execute("""INSERT INTO sfss_v2.zone(id,name) VALUES
                ('office','office'),('rd','rd'),('lab','lab');
                INSERT INTO sfss_v2.gateway(id,zone_id,certificate_identity) VALUES
                ('go','office','cert-office'),('gr','rd','cert-rd'),('gl','lab','cert-lab');
                INSERT INTO sfss_v2.principal(id,kind,display_name) VALUES
                ('alice','human','AD Alice'),('robot','service','Robot');
                INSERT INTO sfss_v2.channel(id,source_zone_id,destination_zone_id,active_policy_id)
                VALUES ('ol','office','lab','p1'),('rl','rd','lab','p2');
                INSERT INTO sfss_v2.policy_version
                (id,channel_id,version,restrictions,required_scanners,ttl_seconds) VALUES
                ('p1','ol',1,'{"max_bytes": 10000000}',ARRAY['av'],3600),
                ('p2','rl',1,'{"max_bytes": 10000000}',ARRAY['av'],3600);
                INSERT INTO sfss_v2.channel_grant(principal_id,channel_id,action) VALUES
                ('alice','ol','send'),('alice','ol','receive'),
                ('robot','ol','send'),('robot','ol','receive')""")
        self.repo = transfers.Repository(self.connect)
        self.alice = Principal('alice', 'office')

    def connect(self):
        return psycopg.connect(self.uri, dbname=self.database)

    def drop_database(self):
        with psycopg.connect(self.uri, autocommit=True) as db:
            db.execute(psycopg.sql.SQL('DROP DATABASE {} WITH (FORCE)').format(
                psycopg.sql.Identifier(self.database)))

    def create(self, **changes):
        args = dict(principal=self.alice, verified_certificate_identity='cert-office',
                    destination_zone_id='lab', filename='report.txt', size_bytes=5000000,
                    purpose='research', idempotency_key='retry-key')
        args.update(changes)
        return self.repo.create_transfer(**args)

    def counts(self):
        with self.connect() as db:
            return tuple(db.execute('SELECT count(*) FROM sfss_v2.' + table).fetchone()[0]
                         for table in ('transfer', 'upload_session', 'audit_event',
                                       'transfer_creation_key', 'job', 'outbox'))

    def test_success_metadata_and_idempotent_replay(self):
        channels = self.repo.list_channels(self.alice, 'cert-office')
        self.assertEqual([c['id'] for c in channels], ['ol'])
        result = self.create()
        self.assertEqual(result, self.create())
        self.assertEqual(result['transfer']['state'], 'uploading')
        self.assertEqual(result['transfer']['policy_id'], 'p1')
        self.assertEqual(result['upload']['part_size'], 4 * 1024 * 1024)
        self.assertEqual(result['upload']['part_count'], 2)
        self.assertEqual(result['transfer']['expires_at'], result['upload']['expires_at'])
        self.assertNotIn('path', str(result))
        self.assertNotIn('cert-office', str(result))
        self.assertEqual(self.counts(), (1, 1, 1, 1, 0, 0))
        with self.connect() as db:
            ttl = db.execute('SELECT extract(epoch FROM expires_at-created_at) FROM sfss_v2.transfer').fetchone()[0]
            self.assertEqual(ttl, 3600)

    def test_explicit_request_id_links_creation_audit_and_survives_replay(self):
        request_id = str(uuid.uuid4())
        result = self.create(request_id=request_id)
        replay = self.create(request_id=str(uuid.uuid4()))
        self.assertEqual(result, replay)
        self.assertEqual(self.counts(), (1, 1, 1, 1, 0, 0))
        with self.connect() as db:
            events = db.execute('''SELECT request_id,transfer_id,action
                FROM sfss_v2.audit_event''').fetchall()
        self.assertEqual([(str(row[0]), str(row[1]), row[2]) for row in events],
                         [(request_id, result['transfer']['id'], 'transfer.created')])

    def test_invalid_request_ids_are_rejected_before_database_access(self):
        def forbidden_connect():
            self.fail('invalid request ID must not open a database connection')

        repo = transfers.Repository(forbidden_connect)
        valid = str(uuid.uuid4())
        for value in ('', 'browser-id', valid + '\n', '\x00' + valid,
                      valid.replace('-', ''), '{' + valid + '}',
                      'urn:uuid:' + valid, 123, True, uuid.uuid4()):
            with self.subTest(value=value), self.assertRaises(transfers.InvalidRequest):
                repo.create_transfer(self.alice, 'cert-office', 'lab', 'report.txt',
                                     5000000, 'research', 'retry-key', request_id=value)
        self.assertEqual(self.counts(), (0, 0, 0, 0, 0, 0))

    def test_rd_no_grant_cross_zone_session_and_unknown_gateway(self):
        rd = replace(self.alice, session_zone_id='rd')
        self.assertEqual(self.repo.list_channels(rd, 'cert-rd'), [])
        for args in (dict(principal=rd, verified_certificate_identity='cert-rd'),
                     dict(verified_certificate_identity='cert-rd'),
                     dict(verified_certificate_identity='unverified-forgery')):
            with self.subTest(args=args), self.assertRaises(transfers.AccessDenied):
                self.create(**args)
        with self.assertRaises(transfers.AccessDenied):
            self.repo.list_channels(self.alice, 'cert-rd')
        self.assertEqual(self.counts(), (0, 0, 0, 0, 0, 0))

    def test_disabled_records_and_revoked_grants_block_replays(self):
        self.create()
        for table, record in (('channel', 'ol'), ('gateway', 'go'), ('principal', 'alice'),
                              ('zone', 'office'), ('zone', 'lab')):
            with self.subTest(table=table, record=record):
                with self.connect() as db:
                    db.execute('UPDATE sfss_v2.' + table + ' SET enabled=false WHERE id=%s', (record,))
                with self.assertRaises(transfers.AccessDenied):
                    self.create()
                with self.connect() as db:
                    db.execute('UPDATE sfss_v2.' + table + ' SET enabled=true WHERE id=%s', (record,))
        for action in ('receive', 'send'):
            with self.subTest(action=action):
                with self.connect() as db:
                    db.execute("DELETE FROM sfss_v2.channel_grant WHERE principal_id='alice' AND action=%s", (action,))
                with self.assertRaises(transfers.AccessDenied):
                    self.create()
        self.assertEqual(self.repo.list_channels(self.alice, 'cert-office'), [])
        self.assertEqual(self.counts(), (1, 1, 1, 1, 0, 0))

    def test_receive_grant_revocation_filters_channels_and_denies_creation(self):
        self.assertEqual([c['id'] for c in self.repo.list_channels(self.alice, 'cert-office')], ['ol'])
        with self.connect() as db:
            db.execute("""DELETE FROM sfss_v2.channel_grant
                WHERE principal_id='alice' AND channel_id='ol' AND action='receive'""")
        self.assertEqual(self.repo.list_channels(self.alice, 'cert-office'), [])
        with self.assertRaises(transfers.AccessDenied):
            self.create()
        self.assertEqual(self.counts(), (0, 0, 0, 0, 0, 0))

    def test_service_scope_and_database_kind_not_caller_snapshot(self):
        robot = Principal('robot', 'office', kind='service',
                          token_channel_ids=frozenset({'ol'}), token_actions=frozenset({'send'}))
        self.assertEqual(len(self.repo.list_channels(robot, 'cert-office')), 1)
        self.create(principal=robot)
        for invalid in (replace(robot, token_channel_ids=frozenset({'rl'})),
                        replace(robot, token_actions=frozenset({'receive'})),
                        replace(robot, kind='human'), replace(robot, session_zone_id='rd')):
            with self.subTest(invalid=invalid), self.assertRaises(transfers.AccessDenied):
                self.create(principal=invalid)
        self.assertEqual(self.counts(), (1, 1, 1, 1, 0, 0))

    def test_concurrent_same_key_and_conflicting_request(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.create(), range(16)))
        self.assertTrue(all(r == results[0] for r in results))
        with self.assertRaises(transfers.IdempotencyConflict):
            self.create(filename='another.txt')
        self.assertEqual(self.counts(), (1, 1, 1, 1, 0, 0))

    def test_key_cannot_reuse_other_source_record(self):
        office = self.create()
        with self.connect() as db:
            db.execute("""INSERT INTO sfss_v2.channel_grant(principal_id,channel_id,action)
                VALUES ('alice','rl','send'),('alice','rl','receive')""")
        rd = self.create(principal=replace(self.alice, session_zone_id='rd'),
                         verified_certificate_identity='cert-rd')
        self.assertNotEqual(office['transfer']['id'], rd['transfer']['id'])
        self.assertEqual(self.counts(), (2, 2, 2, 2, 0, 0))

    def test_validation_and_fail_closed_policy(self):
        invalids = [dict(filename=name) for name in ('../a', 'a/b', 'a\\b', '.', '..', 'a\n', '', 'a' * 256)]
        invalids += [dict(size_bytes=size) for size in (True, False, 0, -1, 1.5, '2')]
        invalids += [dict(purpose=''), dict(purpose='x' * 1001),
                     dict(idempotency_key=''), dict(idempotency_key='x' * 201)]
        for args in invalids:
            with self.subTest(args=args), self.assertRaises(transfers.InvalidRequest):
                self.create(**args)
        with self.assertRaises(transfers.LimitExceeded):
            self.create(size_bytes=10000001)
        for index, restrictions in enumerate(('{}', '{"max_bytes":true}', '{"max_bytes":0}',
                                               '{"max_bytes":1.5}', '{"max_bytes":"50"}', '[]')):
            with self.connect() as db:
                pid = 'invalid' + str(index)
                db.execute('''INSERT INTO sfss_v2.policy_version
                    (id,channel_id,version,restrictions,required_scanners,ttl_seconds)
                    VALUES (%s,'ol',%s,%s,ARRAY['av'],3600)''', (pid, index + 2, restrictions))
                db.execute("UPDATE sfss_v2.channel SET active_policy_id=%s WHERE id='ol'", (pid,))
            with self.assertRaises(transfers.PolicyUnavailable):
                self.create()
            self.assertEqual(self.repo.list_channels(self.alice, 'cert-office'), [])
        self.assertEqual(self.counts(), (0, 0, 0, 0, 0, 0))

    def test_failure_in_audit_rolls_back_everything_and_hides_database_error(self):
        with self.connect() as db:
            db.execute('''CREATE FUNCTION sfss_v2.fail_test_audit() RETURNS trigger
                LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'secret /internal/path'; END; $$;
                CREATE TRIGGER fail_test_audit BEFORE INSERT ON sfss_v2.audit_event
                FOR EACH ROW EXECUTE FUNCTION sfss_v2.fail_test_audit()''')
        with self.assertRaises(transfers.RepositoryUnavailable) as error:
            self.create()
        self.assertNotIn('secret', str(error.exception))
        self.assertNotIn('/internal/path', str(error.exception))
        self.assertEqual(self.counts(), (0, 0, 0, 0, 0, 0))

    def test_disable_and_revoke_committing_first_fence_creation(self):
        mutations = ("UPDATE sfss_v2.channel SET enabled=false WHERE id='ol'",
                     "UPDATE sfss_v2.gateway SET enabled=false WHERE id='go'",
                     "UPDATE sfss_v2.zone SET enabled=false WHERE id='lab'",
                     "UPDATE sfss_v2.principal SET enabled=false WHERE id='alice'",
                     "DELETE FROM sfss_v2.channel_grant WHERE principal_id='alice' AND action='receive'")
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.connect() as blocker:
                blocker.execute(mutation)
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(self.create)
                    try:
                        with self.assertRaises(TimeoutError):
                            future.result(timeout=0.1)
                    finally:
                        blocker.commit()
                    with self.assertRaises(transfers.AccessDenied):
                        future.result(timeout=5)
                with self.connect() as db:
                    db.execute("""UPDATE sfss_v2.channel SET enabled=true;
                        UPDATE sfss_v2.gateway SET enabled=true;
                        UPDATE sfss_v2.zone SET enabled=true;
                        UPDATE sfss_v2.principal SET enabled=true;
                        INSERT INTO sfss_v2.channel_grant(principal_id,channel_id,action)
                        VALUES ('alice','ol','receive') ON CONFLICT DO NOTHING""")
        self.assertEqual(self.counts(), (0, 0, 0, 0, 0, 0))

    def test_migration_requires_001_and_rejects_reapplication(self):
        with self.assertRaises(psycopg.Error), self.connect() as db:
            db.execute(self.migrations[1])
        with self.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM sfss_v2.schema_migration').fetchone()[0], 2)
        empty = 'empty_' + uuid.uuid4().hex
        with psycopg.connect(self.uri, autocommit=True) as db:
            db.execute(psycopg.sql.SQL('CREATE DATABASE {}').format(psycopg.sql.Identifier(empty)))
        try:
            with self.assertRaises(psycopg.Error), psycopg.connect(self.uri, dbname=empty) as db:
                db.execute(self.migrations[1])
        finally:
            with psycopg.connect(self.uri, autocommit=True) as db:
                db.execute(psycopg.sql.SQL('DROP DATABASE {}').format(psycopg.sql.Identifier(empty)))

    def test_creation_locks_fence_disable_and_grant_delete_until_commit(self):
        mutations = ("UPDATE sfss_v2.channel SET enabled=false WHERE id='ol'",
                     "UPDATE sfss_v2.gateway SET enabled=false WHERE id='go'",
                     "UPDATE sfss_v2.zone SET enabled=false WHERE id='lab'",
                     "UPDATE sfss_v2.principal SET enabled=false WHERE id='alice'",
                     "DELETE FROM sfss_v2.channel_grant WHERE principal_id='alice' AND action='receive'")
        for index, mutation in enumerate(mutations):
            locked, release = threading.Event(), threading.Event()
            connect = self.connect

            class PausedConnection:
                def __enter__(self):
                    self.db = connect()
                    self.db.__enter__()
                    return self

                def __exit__(self, *args):
                    return self.db.__exit__(*args)

                def transaction(self):
                    return self.db.transaction()

                def execute(self, query, *args):
                    if 'INSERT INTO sfss_v2.audit_event' in query:
                        locked.set()
                        if not release.wait(5):
                            raise RuntimeError('test creation pause timed out')
                    return self.db.execute(query, *args)

            repo = transfers.Repository(PausedConnection)

            def disable():
                with connect() as db:
                    db.execute(mutation)

            with self.subTest(mutation=mutation), ThreadPoolExecutor(max_workers=2) as pool:
                creation = pool.submit(repo.create_transfer, self.alice, 'cert-office',
                    'lab', 'report.txt', 1, 'research', 'ordered-' + str(index))
                try:
                    self.assertTrue(locked.wait(5))
                    disabling = pool.submit(disable)
                    with self.assertRaises(TimeoutError):
                        disabling.result(timeout=0.1)
                finally:
                    release.set()
                self.assertEqual(creation.result(timeout=5)['transfer']['state'], 'uploading')
                disabling.result(timeout=5)
            with self.assertRaises(transfers.AccessDenied):
                self.create(idempotency_key='ordered-' + str(index), size_bytes=1)
            with connect() as db:
                db.execute("""UPDATE sfss_v2.channel SET enabled=true;
                    UPDATE sfss_v2.gateway SET enabled=true;
                    UPDATE sfss_v2.zone SET enabled=true;
                    UPDATE sfss_v2.principal SET enabled=true;
                    INSERT INTO sfss_v2.channel_grant(principal_id,channel_id,action)
                    VALUES ('alice','ol','receive') ON CONFLICT DO NOTHING""")
        self.assertEqual(self.counts(), (5, 5, 5, 5, 0, 0))

    def test_active_policy_selection_and_nonempty_scanners(self):
        first = self.create()
        with self.connect() as db:
            db.execute('''INSERT INTO sfss_v2.policy_version
                (id,channel_id,version,restrictions,required_scanners,ttl_seconds)
                VALUES ('p3','ol',2,'{"max_bytes": 9000000}',ARRAY['av','dlp'],60);
                UPDATE sfss_v2.channel SET active_policy_id='p3' WHERE id='ol' ''')
        second = self.create(idempotency_key='new-policy')
        self.assertEqual(first['transfer']['policy_id'], 'p1')
        self.assertEqual(second['transfer']['policy_id'], 'p3')
        self.assertEqual(self.create(), first)
        with self.connect() as db:
            db.execute('''INSERT INTO sfss_v2.policy_version
                (id,channel_id,version,restrictions,required_scanners,ttl_seconds)
                VALUES ('bad-scanner','ol',3,'{"max_bytes": 9000000}',ARRAY[' '],60);
                UPDATE sfss_v2.channel SET active_policy_id='bad-scanner' WHERE id='ol' ''')
        with self.assertRaises(transfers.PolicyUnavailable):
            self.create(idempotency_key='bad-scanner')
        with self.assertRaises(psycopg.Error), self.connect() as db:
            db.execute('''INSERT INTO sfss_v2.policy_version
                (id,channel_id,version,required_scanners,ttl_seconds)
                VALUES ('empty-scanner','ol',4,ARRAY[]::text[],60)''')
        self.assertEqual(self.counts(), (2, 2, 2, 2, 0, 0))


if __name__ == '__main__':
    unittest.main()
