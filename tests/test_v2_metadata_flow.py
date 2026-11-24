"""Sol: real PostgreSQL/session/repository/API metadata integration acceptance.

This is NOT mTLS or real AD acceptance. Internal session issuance stands after
trusted authentication; the only fake is a server-injected, fixed gateway
resolver for each app. Neither resolver reads HTTP headers or JSON. No external
DSN is used: every run owns a temporary pgserver cluster and fresh databases.
"""

import hashlib
from pathlib import Path
import tempfile
import unittest
import uuid

try:
    import fastapi
    import httpx
    import pgserver
    import psycopg
    from fastapi.testclient import TestClient
except ImportError:
    fastapi = httpx = pgserver = psycopg = None

from sfss.pg_sessions import PostgresSessions
from sfss.pg_transfers import Repository

if fastapi and httpx and pgserver and psycopg:
    from sfss.api_v2 import create_app


@unittest.skipUnless(fastapi and httpx and pgserver and psycopg,
                     'optional fastapi, httpx, pgserver and psycopg required')
class V2MetadataFlowTests(unittest.TestCase):
    origin = 'https://office.example.test'
    office_identity = 'cert-office-metadata'
    lab_identity = 'cert-lab-metadata'
    migration_names = ('001_multi_zone', '002_transfer_creation', '003_zone_sessions')

    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory(prefix='sfss-v2-metadata-', dir='/tmp/opencode')
        cls.addClassCleanup(directory.cleanup)
        cls.server = pgserver.get_server(Path(directory.name) / 'pgdata', cleanup_mode='stop')
        cls.addClassCleanup(cls.server.cleanup)
        cls.uri = cls.server.get_uri()
        root = Path(__file__).resolve().parents[1] / 'deploy/postgresql'
        cls.migrations = [(root / (name + '.sql')).read_text() for name in cls.migration_names]
        with psycopg.connect(cls.uri) as db:
            version = db.execute('SHOW server_version_num').fetchone()[0]
            if version != '160002':
                raise AssertionError('metadata acceptance requires PostgreSQL 16.2, got ' + version)

    def setUp(self):
        self.database = 'metadata_' + uuid.uuid4().hex
        with psycopg.connect(self.uri, autocommit=True) as db:
            db.execute(psycopg.sql.SQL('CREATE DATABASE {}').format(
                psycopg.sql.Identifier(self.database)))
        self.addCleanup(self.drop_database)
        with self.connect() as db:
            # Production install order, including the two independent adapters.
            for index, migration in enumerate(self.migrations):
                db.execute(migration)
                ledger = db.execute(
                    'SELECT version FROM sfss_v2.schema_migration ORDER BY version').fetchall()
                self.assertEqual(ledger, [(name,) for name in self.migration_names[:index + 1]])
            db.execute('''
                INSERT INTO sfss_v2.zone(id,name) VALUES ('office','Office'),('lab','Lab');
                INSERT INTO sfss_v2.gateway(id,zone_id,certificate_identity) VALUES
                    ('go','office','cert-office-metadata'),('gl','lab','cert-lab-metadata');
                INSERT INTO sfss_v2.principal(id,kind,display_name)
                    VALUES ('alice','human','Trusted AD Alice');
                INSERT INTO sfss_v2.channel(id,source_zone_id,destination_zone_id,active_policy_id)
                    VALUES ('ol','office','lab','p1');
                INSERT INTO sfss_v2.policy_version
                    (id,channel_id,version,restrictions,required_scanners,ttl_seconds)
                    VALUES ('p1','ol',1,'{"max_bytes":10000000}',ARRAY['av'],3600);
                INSERT INTO sfss_v2.channel_grant(principal_id,channel_id,action)
                    VALUES ('alice','ol','send'),('alice','ol','receive');
            ''')
        self.sessions = PostgresSessions(self.connect)
        self.repository = Repository(self.connect)
        self.token = self.sessions.issue_authenticated_human(
            principal_id='alice', verified_certificate_identity=self.office_identity,
            auth_backend='local')
        self.headers = {'Authorization': 'Bearer ' + self.token}
        self.body = dict(destination_zone_id='lab', filename='report.txt',
                         size_bytes=123, purpose='metadata acceptance')

        # Fixed trusted server contexts, deliberately ignoring the request object.
        def office_gateway(_request):
            return self.office_identity

        def lab_gateway(_request):
            return self.lab_identity

        self.office = self.enterContext(TestClient(create_app(
            repository=self.repository, sessions=self.sessions,
            resolve_gateway=office_gateway, allowed_origins=(self.origin,))))
        self.lab = self.enterContext(TestClient(create_app(
            repository=self.repository, sessions=self.sessions,
            resolve_gateway=lab_gateway, allowed_origins=(self.origin,))))

    def connect(self):
        return psycopg.connect(self.uri, dbname=self.database)

    def drop_database(self):
        with psycopg.connect(self.uri, autocommit=True) as db:
            db.execute(psycopg.sql.SQL('DROP DATABASE {} WITH (FORCE)').format(
                psycopg.sql.Identifier(self.database)))

    def one(self, sql, params=()):
        with self.connect() as db:
            return db.execute(sql, params).fetchone()

    def counts(self):
        # Include session audit in snapshots so rejected HTTP calls cannot write it.
        with self.connect() as db:
            return tuple(db.execute(psycopg.sql.SQL('SELECT count(*) FROM sfss_v2.{}').format(
                psycopg.sql.Identifier(table))).fetchone()[0] for table in
                ('transfer', 'upload_session', 'transfer_creation_key', 'audit_event', 'job', 'outbox'))

    def post(self, *, client=None, body=None, headers=None, key='metadata-key'):
        return (client or self.office).post('/v2/transfers',
            json=self.body if body is None else body,
            headers={**(self.headers if headers is None else headers), 'Idempotency-Key': key})

    def assert_error(self, response, status, code):
        self.assertEqual(response.status_code, status, response.text)
        payload = response.json()
        self.assertEqual(set(payload), {'error', 'request_id'})
        self.assertEqual(set(payload['error']), {'code', 'message'})
        self.assertEqual(payload['error']['code'], code)
        self.assertEqual(payload['request_id'], response.headers['X-Request-ID'])
        self.assertEqual(str(uuid.UUID(payload['request_id'])), payload['request_id'])
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        for secret in (self.token, self.office_identity, self.lab_identity,
                       'Traceback', 'SessionError', 'psycopg', 'raw-db-exception-canary'):
            self.assertNotIn(secret, response.text)

    def test_human_context_channels_creation_and_idempotent_retry(self):
        digest = hashlib.sha256(self.token.encode('ascii')).hexdigest()
        self.assertEqual(self.one('''SELECT token_hash,principal_id,zone_id,auth_backend
            FROM sfss_v2.human_session'''), (digest, 'alice', 'office', 'local'))
        self.assertNotEqual(digest, self.token)
        context = self.office.get('/v2/context', headers=self.headers)
        self.assertEqual(context.status_code, 200)
        self.assertEqual(context.json(), {
            'principal': {'id': 'alice', 'kind': 'human'}, 'zone_id': 'office'})
        channels = self.office.get('/v2/channels', headers=self.headers)
        self.assertEqual(channels.status_code, 200)
        self.assertEqual([row['id'] for row in channels.json()['channels']], ['ol'])
        first, retry = self.post(), self.post()
        self.assertEqual(first.status_code, 201, first.text)
        self.assertEqual(retry.status_code, 201, retry.text)
        self.assertEqual(first.json(), retry.json())
        transfer, upload = first.json()['transfer'], first.json()['upload']
        self.assertEqual((transfer['owner_id'], transfer['source_zone_id'],
                          transfer['destination_zone_id'], transfer['policy_id'], transfer['state']),
                         ('alice', 'office', 'lab', 'p1', 'uploading'))
        self.assertEqual(upload['state'], 'uploading')
        self.assertEqual(transfer['expires_at'], upload['expires_at'])
        self.assertEqual(self.counts(), (1, 1, 1, 2, 0, 0))
        self.assertEqual(self.one('''SELECT actor_id,gateway_id,zone_id,transfer_id,result
            FROM sfss_v2.audit_event WHERE action='transfer.created' '''),
            ('alice', 'go', 'office', transfer['id'], 'success'))
        self.assertEqual(self.one('''SELECT id,transfer_id,owner_id,source_zone_id
            FROM sfss_v2.upload_session'''), (upload['id'], transfer['id'], 'alice', 'office'))

    def test_office_token_cannot_replay_at_lab_and_remains_valid_at_office(self):
        before = self.counts()
        for path in ('/v2/context', '/v2/channels'):
            self.assert_error(self.lab.get(path, headers={**self.headers,
                'X-SFSS-Source-Zone': 'office', 'X-Client-Cert': self.office_identity}),
                401, 'authentication_failed')
        self.assert_error(self.post(client=self.lab), 401, 'authentication_failed')
        self.assertEqual(self.counts(), before)
        response = self.office.get('/v2/context', headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['zone_id'], 'office')
        self.assertEqual(self.post().status_code, 201)

    def test_cookie_origin_and_csrf_guard_before_creation(self):
        self.office.cookies.set('sfss_v2_session', self.token)
        before = self.counts()
        for headers in ({}, {'Origin': 'null', 'X-SFSS-CSRF': '1'},
                        {'Origin': 'https://evil.example.test', 'X-SFSS-CSRF': '1'},
                        {'Origin': self.origin}, {'Origin': self.origin, 'X-SFSS-CSRF': 'wrong'}):
            with self.subTest(headers=headers):
                self.assert_error(self.post(headers=headers), 403, 'csrf_rejected')
                self.assertEqual(self.counts(), before)
        accepted = self.post(headers={'Origin': self.origin, 'X-SFSS-CSRF': '1'})
        self.assertEqual(accepted.status_code, 201, accepted.text)
        self.assertEqual(self.counts(), (1, 1, 1, 2, 0, 0))

    def test_client_cannot_supply_source_gateway_or_owner(self):
        before = self.counts()
        for field, value in (('source_zone_id', 'lab'), ('gateway', self.lab_identity),
                             ('gateway_id', 'gl'), ('owner', 'mallory'), ('owner_id', 'mallory')):
            with self.subTest(field=field):
                self.assert_error(self.post(body={**self.body, field: value}), 422, 'invalid_request')
                self.assertEqual(self.counts(), before)

    def test_disabled_channel_blocks_existing_key_retry_and_listing(self):
        self.assertEqual(self.post().status_code, 201)
        before = self.counts()
        with self.connect() as db:
            db.execute("UPDATE sfss_v2.channel SET enabled=false WHERE id='ol'")
        self.assert_error(self.post(), 403, 'access_denied')
        response = self.office.get('/v2/channels', headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {'channels': []})
        self.assertEqual(self.counts(), before)

    def test_missing_receive_grant_hides_channel_and_blocks_creation(self):
        before = self.counts()
        with self.connect() as db:
            db.execute("DELETE FROM sfss_v2.channel_grant WHERE action='receive'")
        response = self.office.get('/v2/channels', headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {'channels': []})
        self.assert_error(self.post(), 403, 'access_denied')
        self.assertEqual(self.counts(), before)

    def test_revoked_own_session_is_rejected_by_api(self):
        self.assertTrue(self.sessions.revoke(self.token,
            verified_certificate_identity=self.office_identity, auth_backend='local'))
        before = self.counts()
        for path in ('/v2/context', '/v2/channels'):
            self.assert_error(self.office.get(path, headers=self.headers), 401, 'authentication_failed')
        self.assert_error(self.post(), 401, 'authentication_failed')
        self.assertEqual(self.counts(), before)

    def test_metadata_only_never_enqueues_scan_or_outbox(self):
        self.assertEqual(self.post().status_code, 201)
        self.assertEqual(self.one('SELECT state,sha256 FROM sfss_v2.transfer'), ('uploading', None))
        for table in ('job', 'outbox', 'artifact', 'scan_evidence', 'upload_part'):
            with self.subTest(table=table), self.connect() as db:
                self.assertEqual(db.execute(psycopg.sql.SQL('SELECT count(*) FROM sfss_v2.{}').format(
                    psycopg.sql.Identifier(table))).fetchone()[0], 0)

    def test_database_exception_is_sanitized_and_creation_rolls_back(self):
        # A real PostgreSQL failure, not a fake repository or connection.
        with self.connect() as db:
            db.execute('''CREATE FUNCTION sfss_v2.reject_metadata_audit() RETURNS trigger
                LANGUAGE plpgsql AS $$ BEGIN
                    RAISE EXCEPTION 'raw-db-exception-canary';
                END $$;
                CREATE TRIGGER reject_metadata_audit BEFORE INSERT ON sfss_v2.audit_event
                FOR EACH ROW WHEN (NEW.action = 'transfer.created')
                EXECUTE FUNCTION sfss_v2.reject_metadata_audit();''')
        before = self.counts()
        self.assert_error(self.post(), 503, 'repository_unavailable')
        self.assertEqual(self.counts(), before)


if __name__ == '__main__':
    unittest.main()
