"""Real HTTP/PostgreSQL/file integration, NOT mTLS, AD or scan acceptance.

Only the server-side gateway resolver is fake: separate apps pin office/lab
identities. Sessions are issued by the trusted server API, not an AD login.
No scanner/release worker runs and no download service is injected. The
content-route 503 asserts only that configuration, not download authorization.
All clusters, databases and files are newly created and disposable.
"""
import hashlib
from pathlib import Path
import tempfile
import unittest
import uuid

try:
    import pgserver
    import psycopg
    from fastapi.testclient import TestClient
    import httpx  # noqa: F401 -- TestClient's optional transport dependency
    from sfss.api_v2 import create_app
except ImportError:
    pgserver = psycopg = TestClient = None

from sfss.pg_sessions import PostgresSessions
from sfss.pg_transfers import PART_SIZE, Repository
from sfss.pg_uploads import UploadService
from sfss.v2_storage import LocalBlobStore


def digest(data):
    return hashlib.sha256(data).hexdigest()


@unittest.skipUnless(pgserver and psycopg and TestClient,
                     'optional pgserver, psycopg, FastAPI and httpx required')
class V2HTTPFileFlowTests(unittest.TestCase):
    origin = 'https://office.example.test'
    office_identity = 'http-flow-cert-office'
    lab_identity = 'http-flow-cert-lab'

    @classmethod
    def setUpClass(cls):
        # Also direct the API's >1 MiB spooled request bodies here.
        previous = tempfile.tempdir
        tempfile.tempdir = '/tmp/opencode'
        cls.addClassCleanup(setattr, tempfile, 'tempdir', previous)
        cluster = tempfile.TemporaryDirectory(prefix='sfss-http-pg-', dir='/tmp/opencode')
        cls.addClassCleanup(cluster.cleanup)
        cls.server = pgserver.get_server(Path(cluster.name) / 'pgdata', cleanup_mode='stop')
        cls.addClassCleanup(cls.server.cleanup)
        cls.uri = cls.server.get_uri()
        with psycopg.connect(cls.uri) as db:
            version = db.execute('SHOW server_version').fetchone()[0]
        if version.split()[0] != '16.2':
            raise unittest.SkipTest('requires bundled PostgreSQL 16.2; found ' + version)
        root = Path(__file__).parents[1] / 'deploy/postgresql'
        cls.migrations = [(root / name).read_text() for name in
                          ('001_multi_zone.sql', '002_transfer_creation.sql', '003_zone_sessions.sql')]

    def connect(self):
        return psycopg.connect(self.uri, dbname=self.database)

    def drop_database(self):
        # Only this test's generated database, never an existing/application DB.
        with psycopg.connect(self.uri, autocommit=True) as db:
            db.execute(psycopg.sql.SQL('DROP DATABASE {}').format(
                psycopg.sql.Identifier(self.database)))

    def setUp(self):
        self.database = 'http_flow_' + uuid.uuid4().hex
        with psycopg.connect(self.uri, autocommit=True) as db:
            db.execute(psycopg.sql.SQL('CREATE DATABASE {}').format(
                psycopg.sql.Identifier(self.database)))
        self.addCleanup(self.drop_database)
        files = tempfile.TemporaryDirectory(prefix='sfss-http-files-', dir='/tmp/opencode')
        self.addCleanup(files.cleanup)
        self.root = Path(files.name) / 'blobs'
        self.storage = LocalBlobStore(self.root)
        self.addCleanup(self.storage.close)
        with self.connect() as db:
            for migration in self.migrations:
                db.execute(migration)
            db.execute('''INSERT INTO sfss_v2.zone(id,name) VALUES ('office','Office'),('lab','Lab');
                INSERT INTO sfss_v2.principal(id,kind,display_name)
                VALUES ('alice','human','Alice'),('bob','human','Bob');
                INSERT INTO sfss_v2.channel(id,source_zone_id,destination_zone_id,active_policy_id)
                VALUES ('channel','office','lab','policy');
                INSERT INTO sfss_v2.policy_version
                (id,channel_id,version,restrictions,required_scanners,ttl_seconds)
                VALUES ('policy','channel',1,'{"max_bytes":10000000}',ARRAY['av'],3600);
                INSERT INTO sfss_v2.channel_grant(principal_id,channel_id,action)
                VALUES ('alice','channel','send'),('alice','channel','receive'),
                       ('bob','channel','send')''')
            db.execute('''INSERT INTO sfss_v2.gateway(id,zone_id,certificate_identity)
                VALUES ('go','office',%s),('gl','lab',%s)''',
                (self.office_identity, self.lab_identity))
        self.sessions = PostgresSessions(self.connect)
        self.repository = Repository(self.connect)
        self.uploads = UploadService(self.connect, self.storage)
        self.tokens = {name: self.sessions.issue_authenticated_human(
            principal_id=name, verified_certificate_identity=self.office_identity,
            auth_backend='local') for name in ('alice', 'bob')}
        self.office = self.make_client(self.office_identity)
        self.lab = self.make_client(self.lab_identity)
        self.headers = {'Authorization': 'Bearer ' + self.tokens['alice']}
        self.content = b'a' * PART_SIZE + b'HTTP final part\x00\xff'
        self.key = uuid.uuid4().hex
        self.body = dict(destination_zone_id='lab', filename='http.bin',
                         size_bytes=len(self.content), purpose='HTTP integration')
        created = self.create()
        self.ok(created, 201)
        self.transfer_id = created.json()['transfer']['id']
        self.upload_id = created.json()['upload']['id']
        self.base = '/v2/uploads/' + self.upload_id

    def make_client(self, identity):
        # Fixed server configuration, deliberately independent of client headers.
        def gateway(_request):
            return identity
        return self.enterContext(TestClient(create_app(
            repository=self.repository, sessions=self.sessions, upload_service=self.uploads,
            resolve_gateway=gateway, allowed_origins=(self.origin,))))

    def sql(self, query, params=()):
        with self.connect() as db:
            cur = db.execute(query, params)
            return cur.fetchall() if cur.description else None

    def counts(self):
        with self.connect() as db:
            return tuple(db.execute('SELECT count(*) FROM sfss_v2.' + table).fetchone()[0]
                         for table in ('upload_part', 'artifact', 'job', 'outbox',
                                       'scan_evidence', 'audit_event'))

    def files(self):
        return sorted(str(p.relative_to(self.root)) for p in self.root.rglob('*') if p.is_file())

    def public(self, response):
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        uuid.UUID(response.headers['X-Request-ID'])
        for secret in (*self.tokens.values(), self.office_identity, self.lab_identity,
                       str(self.root), '/tmp/', 'storage_ref', 'isolation_ref',
                       'released_ref', 'quarantine/', 'parts/', 'secret-database-path'):
            self.assertNotIn(secret, response.text)

    def ok(self, response, status=200):
        self.assertEqual(response.status_code, status, response.text)
        self.public(response)

    def error(self, response, status):
        self.ok(response, status)
        self.assertEqual(response.json()['request_id'], response.headers['X-Request-ID'])
        self.assertEqual(set(response.json()), {'error', 'request_id'})

    def create(self):
        return self.office.post('/v2/transfers', json=self.body,
            headers={**self.headers, 'Idempotency-Key': self.key})

    def put(self, number=1, *, client=None, headers=None, expected=None):
        data = self.content[(number - 1) * PART_SIZE:number * PART_SIZE]
        return (client or self.office).put(self.base + '/parts/' + str(number), content=data,
            headers={**(self.headers if headers is None else headers),
                     'Content-Length': str(len(data)), 'Content-Type': 'application/octet-stream',
                     'X-Part-SHA256': expected or digest(data)})

    def complete(self, *, client=None, headers=None, expected=None):
        return (client or self.office).post(self.base + '/complete',
            json={'sha256': expected or digest(self.content)},
            headers=self.headers if headers is None else headers)

    def put_all(self, headers=None):
        for number in (2, 1):
            self.ok(self.put(number, headers=headers))

    def download_unconfigured(self):
        # The fixture exercises upload publication only. Actual download denial
        # and released-content authorization live in test_api_v2_downloads.py.
        response = self.office.get('/v2/transfers/' + self.transfer_id + '/content',
                                   headers=self.headers)
        self.error(response, 503)
        self.assertEqual(response.json()['error']['code'], 'download_unavailable')

    def unpublished(self, before):
        self.assertEqual(self.counts(), before)
        self.assertEqual(self.sql('SELECT state,sha256,revision FROM sfss_v2.transfer'),
                         [('uploading', None, 1)])
        self.assertEqual(self.sql('SELECT state FROM sfss_v2.upload_session'), [('uploading',)])
        self.download_unconfigured()

    def test_http_multipart_quarantine_audit_and_idempotent_replays(self):
        self.ok(self.office.get(self.base, headers=self.headers))
        responses = [self.put(n) for n in (2, 1)]
        for response in responses:
            self.ok(response)
        refs = self.sql('SELECT storage_ref FROM sfss_v2.upload_part ORDER BY part_number')
        before = self.counts()
        self.ok(self.put())
        self.assertEqual(self.counts(), before)
        self.assertEqual(self.sql('SELECT storage_ref FROM sfss_v2.upload_part ORDER BY part_number'), refs)
        complete = self.complete()
        self.ok(complete)
        self.assertEqual(complete.json()['state'], 'pending_scan')
        artifact = self.sql('SELECT isolation_ref,released_ref,sha256,size_bytes FROM sfss_v2.artifact')[0]
        self.assertTrue(artifact[0].startswith('quarantine/'))
        self.assertIsNone(artifact[1])
        with self.storage.open_read(artifact[0]) as stream:
            actual = stream.read()
        self.assertEqual(actual, self.content)
        self.assertEqual(artifact[2:], (digest(actual), len(actual)))
        self.assertEqual(self.sql('SELECT state,sha256 FROM sfss_v2.transfer'),
                         [('pending_scan', digest(actual))])
        self.assertEqual(self.sql('SELECT state FROM sfss_v2.upload_session'), [('completed',)])
        self.assertEqual(self.sql('SELECT kind,state,attempts FROM sfss_v2.job'), [('scan', 'pending', 0)])
        self.assertEqual(self.counts()[:5], (2, 1, 1, 1, 0))
        audits = self.sql('SELECT action,request_id FROM sfss_v2.audit_event WHERE action LIKE %s',
                          ('upload.%',))
        self.assertCountEqual(audits, [('upload.part_stored', r.headers['X-Request-ID']) for r in responses]
                              + [('upload.completed', complete.headers['X-Request-ID'])])
        before = self.counts()
        retry = self.complete()
        self.ok(retry)
        self.assertEqual(retry.json(), complete.json())
        self.assertEqual(self.counts(), before)
        self.assertEqual(self.sql('SELECT isolation_ref,released_ref,sha256,size_bytes FROM sfss_v2.artifact'), [artifact])
        self.assertEqual(self.sql('SELECT storage_ref FROM sfss_v2.upload_part ORDER BY part_number'), refs)
        self.assertEqual(len(list((self.root / 'quarantine').iterdir())), 1)
        self.download_unconfigured()

    def test_wrong_digest_and_tampered_registered_part_never_publish(self):
        before = self.counts()
        self.error(self.put(expected='0' * 64), 422)
        self.unpublished(before)
        self.assertEqual(self.files(), [])
        self.put_all()
        before = self.counts()
        self.error(self.complete(expected='0' * 64), 422)
        self.unpublished(before)
        ref = self.sql('SELECT storage_ref FROM sfss_v2.upload_part WHERE part_number=1')[0][0]
        path = self.root / ref
        path.chmod(0o600)
        with path.open('r+b') as stream:
            stream.write(b'X')  # Same length, but no longer the registered digest.
        path.chmod(0o400)
        self.error(self.complete(), 422)
        self.unpublished(before)
        self.assertEqual(list((self.root / 'quarantine').iterdir()), [])

    def test_cross_zone_and_same_zone_other_owner_cannot_read_or_write(self):
        before, files = self.counts(), self.files()
        for client, headers, status in (
            (self.lab, {**self.headers, 'X-Client-Cert': self.office_identity,
                        'X-SFSS-Source-Zone': 'office'}, 401),
            (self.office, {'Authorization': 'Bearer ' + self.tokens['bob']}, 403)):
            with self.subTest(status=status):
                self.error(client.get(self.base, headers=headers), status)
                self.error(self.put(client=client, headers=headers), status)
                self.error(self.complete(client=client, headers=headers), status)
                self.assertEqual(self.files(), files)
                self.unpublished(before)

    def test_disabled_channel_rejects_write_complete_and_creation_key_replay(self):
        self.put_all()
        before, files = self.counts(), self.files()
        self.sql("UPDATE sfss_v2.channel SET enabled=false WHERE id='channel'")
        self.error(self.put(), 403)
        self.error(self.complete(), 403)
        self.error(self.create(), 403)
        self.assertEqual(self.files(), files)
        self.unpublished(before)
        self.assertEqual(self.sql('SELECT count(*) FROM sfss_v2.transfer_creation_key'), [(1,)])

    def test_real_storage_io_failure_is_safe_503_and_no_database_publication(self):
        self.put_all()
        before = self.counts()
        ref = self.sql('SELECT storage_ref FROM sfss_v2.upload_part WHERE part_number=1')[0][0]
        (self.root / ref).unlink()  # Real ENOENT from LocalBlobStore, no fake storage.
        self.error(self.complete(), 503)
        self.unpublished(before)
        self.assertEqual(list((self.root / 'quarantine').iterdir()), [])
        self.assertEqual(list((self.root / 'staging').iterdir()), [])

    def test_complete_audit_database_failure_rolls_back_all_publication(self):
        self.put_all()
        before = self.counts()
        self.sql('''CREATE FUNCTION sfss_v2.fail_http_complete_audit() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN
              IF NEW.action='upload.completed' THEN
                RAISE EXCEPTION 'secret-database-path /tmp/private';
              END IF;
              RETURN NEW;
            END; $$;
            CREATE TRIGGER fail_http_complete_audit BEFORE INSERT ON sfss_v2.audit_event
            FOR EACH ROW EXECUTE FUNCTION sfss_v2.fail_http_complete_audit()''')
        self.error(self.complete(), 503)
        self.unpublished(before)
        candidates = list((self.root / 'quarantine').iterdir())
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0].read_bytes(), self.content)
        self.sql('DROP TRIGGER fail_http_complete_audit ON sfss_v2.audit_event')
        self.ok(self.complete())
        self.assertEqual(self.counts()[:5], (2, 1, 1, 1, 0))

    def test_cookie_csrf_blocks_parts_and_completion_then_allows_valid_flow(self):
        self.office.cookies.set('sfss_v2_session', self.tokens['alice'])
        before = self.counts()
        for headers in ({}, {'Origin': self.origin},
                        {'Origin': 'https://evil.example.test', 'X-SFSS-CSRF': '1'}):
            self.error(self.put(headers=headers), 403)
            self.error(self.complete(headers=headers), 403)
            self.assertEqual(self.files(), [])
            self.assertEqual(self.counts(), before)
        valid = {'Origin': self.origin, 'X-SFSS-CSRF': '1'}
        self.put_all(headers=valid)
        before = self.counts()
        self.error(self.complete(headers={'Origin': self.origin}), 403)
        self.assertEqual(self.counts(), before)
        result = self.complete(headers=valid)
        self.ok(result)
        self.assertEqual(result.json()['state'], 'pending_scan')
        self.assertEqual(self.counts()[:5], (2, 1, 1, 1, 0))


if __name__ == '__main__':
    unittest.main()
