"""Real PG/file/HTTP download acceptance, with test scanner and pinned ingress."""
import asyncio
from pathlib import Path
import threading
import unittest
from unittest.mock import patch

try:
    from fastapi.testclient import TestClient
    from sfss.api_v2 import create_app
    from sfss.pg_downloads import DownloadService
except ImportError:
    TestClient = None
from sfss.pg_release_worker import ReleaseWorker
from sfss.pg_scan_worker import ScanOutcome, ScanWorker
from sfss.pg_sessions import PostgresSessions
from sfss.pg_transfers import Repository
from sfss.v2_storage import StoredBlob
import uuid
from test_v2_file_flow import V2FileFlowFixture, sha256


@unittest.skipUnless(TestClient, 'optional FastAPI, Starlette and httpx required')
class DownloadTests(V2FileFlowFixture):
    def setUp(self):
        super().setUp()
        self.sql((Path(__file__).parents[1] / 'deploy/postgresql/003_zone_sessions.sql').read_text())
        self.sql("INSERT INTO sfss_v2.gateway(id,zone_id,certificate_identity) VALUES ('lab-gw','lab','cert-lab'); "
                 "INSERT INTO sfss_v2.principal(id,kind,display_name) VALUES ('bob','human','Bob'); "
                 "INSERT INTO sfss_v2.channel_grant(principal_id,channel_id,action) VALUES ('bob','channel','receive')")
        self.sessions = PostgresSessions(self.connect)
        self.downloads = DownloadService(self.connect, self.storage)
        self.apps = {}
        self.clients = {}
        self.tokens = {}
        for zone in ('office', 'lab'):
            self.apps[zone] = create_app(repository=object(), sessions=self.sessions,
                upload_service=self.service, download_service=self.downloads,
                resolve_gateway=lambda request, z=zone: 'cert-' + z)
            self.clients[zone] = self.enterContext(TestClient(self.apps[zone]))
            for owner in ('alice', 'bob'):
                self.tokens[zone, owner] = self.sessions.issue_authenticated_human(
                    principal_id=owner, verified_certificate_identity='cert-' + zone,
                    auth_backend='local')
        self.path = '/v2/transfers/' + self.transfer_id + '/content'
        self.sql("UPDATE sfss_v2.transfer SET filename=%s", ('文件 "100%".bin',))

    def headers(self, zone='lab', owner='alice'):
        return {'Authorization': 'Bearer ' + self.tokens[zone, owner]}

    def get(self, zone='lab', owner='alice', **headers):
        return self.clients[zone].get(self.path, headers={**self.headers(zone, owner), **headers})

    def released(self):
        for number in (2, 1):
            data = self.content[(number - 1) * (4 * 1024 * 1024):number * (4 * 1024 * 1024)]
            response = self.clients['office'].put(f'/v2/uploads/{self.upload_id}/parts/{number}',
                headers={**self.headers('office'), 'Content-Type': 'application/octet-stream',
                         'X-Part-SHA256': sha256(data)}, content=data)
            self.assertEqual(response.status_code, 200, response.text)
        response = self.clients['office'].post(f'/v2/uploads/{self.upload_id}/complete',
            headers=self.headers('office'), json={'sha256': sha256(self.content)})
        self.assertEqual(response.status_code, 200, response.text)
        scan = ScanWorker(self.connect, self.storage,
            {'av': lambda stream: ScanOutcome('av', 'test-rules', 'passed')})
        self.assertEqual(scan.run_once(), 'pending_release')
        self.assertEqual(ReleaseWorker(self.connect, self.storage).run_once(), 'released')

    def test_upload_scan_release_destination_download_and_safe_headers(self):
        self.released()
        response = self.get()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, self.content)
        self.assertEqual(response.headers['cache-control'], 'no-store')
        self.assertEqual(response.headers['content-type'], 'application/octet-stream')
        self.assertEqual(response.headers['x-content-type-options'], 'nosniff')
        uuid.UUID(response.headers['x-request-id'])
        self.assertIn("filename*=UTF-8''%E6%96%87%E4%BB%B6%20%22100%25%22.bin",
                      response.headers['content-disposition'])
        self.assertEqual(self.sql("SELECT action,result FROM sfss_v2.audit_event WHERE action LIKE 'download.%%' ORDER BY occurred_at"),
                         [('download.authorized', 'success'), ('download.completed', 'success')])
        for zone, owner in [('office', 'alice'), ('lab', 'bob')]:
            self.assertEqual(self.get(zone, owner).status_code, 404)
        self.assertEqual(self.get(Range='bytes=0-1').status_code, 400)

    def test_not_released_expired_revoked_and_tampered_are_closed(self):
        self.assertEqual(self.get().status_code, 403)
        self.released()
        for query, restore in [
            ("UPDATE sfss_v2.channel SET enabled=false", "UPDATE sfss_v2.channel SET enabled=true"),
            ("UPDATE sfss_v2.zone SET enabled=false WHERE id='office'", "UPDATE sfss_v2.zone SET enabled=true"),
            ("DELETE FROM sfss_v2.channel_grant WHERE principal_id='alice' AND action='receive'",
             "INSERT INTO sfss_v2.channel_grant(principal_id,channel_id,action) VALUES ('alice','channel','receive')")]:
            self.sql(query)
            self.assertEqual(self.get().status_code, 403)
            self.sql(restore)
        ref = self.sql('SELECT released_ref FROM sfss_v2.artifact')[0][0]
        path = self.root / ref
        path.chmod(0o600)
        with path.open('r+b') as stream:
            stream.write(b'X')
        path.chmod(0o400)
        response = self.get()
        self.assertEqual(response.status_code, 503)
        self.assertNotIn(str(self.root), response.text)
        self.sql("UPDATE sfss_v2.transfer SET created_at=clock_timestamp()-interval '2 hours', expires_at=clock_timestamp()-interval '1 second'")
        self.assertEqual(self.get().status_code, 403)

    def test_missing_evidence_fails_closed(self):
        self.released()
        self.sql('DELETE FROM sfss_v2.scan_evidence')
        self.assertEqual(self.get().status_code, 403)

    def test_approval_required_manual_release_fails_closed(self):
        self.sql("""INSERT INTO sfss_v2.policy_version
            (id,channel_id,version,restrictions,required_scanners,ttl_seconds,approval_required)
            VALUES ('approval','channel',2,'{"max_bytes":10000000}',ARRAY['av'],3600,true);
            UPDATE sfss_v2.channel SET active_policy_id='approval' """)
        metadata = Repository(self.connect).create_transfer(self.principal, 'cert-office',
            'lab', 'approval.bin', len(self.content), 'approval', uuid.uuid4().hex)
        self.transfer_id, self.upload_id = metadata['transfer']['id'], metadata['upload']['id']
        self.path = '/v2/transfers/' + self.transfer_id + '/content'
        self.put_all()
        self.complete()
        ScanWorker(self.connect, self.storage,
            {'av': lambda stream: ScanOutcome('av', 'test', 'passed')}).run_once()
        ref, digest, size = self.sql('SELECT isolation_ref,sha256,size_bytes FROM sfss_v2.artifact')[0]
        candidate = self.storage.prepare_release(StoredBlob(ref, digest, size))
        self.sql("UPDATE sfss_v2.artifact SET released_ref=%s", (candidate.ref,))
        self.sql("UPDATE sfss_v2.transfer SET state='released' WHERE id=%s", (self.transfer_id,))
        self.assertEqual(self.get().status_code, 403)

    def test_change_after_hash_rejected_before_start(self):
        self.released()
        original = self.downloads._prepare
        def prepare(*args):
            prepared = original(*args)
            ref = prepared[1][0]
            path = self.root / ref
            path.chmod(0o600)
            with path.open('r+b') as stream:
                stream.write(b'X')
            path.chmod(0o400)
            return prepared
        with patch.object(self.downloads, '_prepare', side_effect=prepare):
            self.assertEqual(self.get().status_code, 503)
        self.assertEqual(self.sql("SELECT count(*) FROM sfss_v2.audit_event WHERE action LIKE 'download.%%'"), [(0,)])

    def test_body_change_interrupts_and_never_marks_completed(self):
        self.released()
        messages = []
        async def send(message):
            messages.append(message)
            if message['type'] == 'http.response.start':
                ref = self.sql('SELECT released_ref FROM sfss_v2.artifact')[0][0]
                path = self.root / ref
                path.chmod(0o600)
                with path.open('r+b') as stream:
                    stream.truncate(1)
                path.chmod(0o400)
        with self.assertRaisesRegex(RuntimeError, 'V2 response interrupted'):
            self.asgi(send)
        self.assertEqual([m['type'] for m in messages], ['http.response.start'])
        self.assertEqual(self.sql("SELECT action,result FROM sfss_v2.audit_event WHERE action LIKE 'download.%%' ORDER BY occurred_at"),
                         [('download.authorized', 'success'), ('download.interrupted', 'interrupted')])

    def test_unconfigured_is_safe_503(self):
        app = create_app(repository=object(), sessions=self.sessions,
                         resolve_gateway=lambda request: 'cert-lab')
        with TestClient(app) as client:
            response = client.get(self.path, headers=self.headers())
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.headers['cache-control'], 'no-store')

    def asgi(self, send):
        async def receive():
            await asyncio.sleep(3600)
        scope = {'type': 'http', 'asgi': {'version': '3.0'}, 'http_version': '1.1',
                 'method': 'GET', 'scheme': 'http', 'path': self.path, 'raw_path': self.path.encode(),
                 'root_path': '', 'query_string': b'', 'server': ('test', 80), 'client': ('test', 1),
                 'headers': [(b'authorization', self.headers()['Authorization'].encode())]}
        asyncio.run(self.apps['lab'](scope, receive, send))

    def test_actual_asgi_start_holds_disable_lock_but_body_does_not(self):
        self.released()
        started, disabling, disabled = threading.Event(), threading.Event(), threading.Event()
        def disable():
            started.wait(10)
            disabling.set()
            self.sql('UPDATE sfss_v2.channel SET enabled=false')
            disabled.set()
        worker = threading.Thread(target=disable)
        worker.start()
        async def send(message):
            if message['type'] == 'http.response.start':
                started.set()
                self.assertTrue(disabling.wait(5))
                self.assertFalse(disabled.wait(0.15))
            elif message.get('body'):
                self.assertTrue(disabled.wait(5))
        try:
            self.asgi(send)
        finally:
            worker.join(10)
        self.assertFalse(worker.is_alive())
        self.assertEqual(self.get().status_code, 403)

    def test_start_timeout_closes_file_and_rolls_back_authorization(self):
        self.released()
        self.downloads.start_timeout = 0.01
        opened = []
        original = self.downloads._prepare
        def prepare(*args):
            prepared = original(*args)
            opened.append(prepared[2])
            return prepared
        messages = []
        async def send(message):
            messages.append(message)
            await asyncio.sleep(1)
        with patch.object(self.downloads, '_prepare', side_effect=prepare):
            with self.assertRaisesRegex(RuntimeError, 'V2 response interrupted'):
                self.asgi(send)
        self.assertTrue(opened[0].closed)
        self.assertEqual([m['type'] for m in messages], ['http.response.start'])
        self.sql('UPDATE sfss_v2.channel SET enabled=false')
        self.assertEqual(self.sql("SELECT count(*) FROM sfss_v2.audit_event WHERE action LIKE 'download.%%'"), [(0,)])

    def test_deferred_commit_failure_emits_start_only_without_body(self):
        self.released()
        self.sql('''CREATE FUNCTION sfss_v2.fail_download_commit() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='download.authorized' THEN
            RAISE EXCEPTION 'secret /tmp/db'; END IF; RETURN NEW; END; $$;
            CREATE CONSTRAINT TRIGGER fail_download_commit AFTER INSERT ON sfss_v2.audit_event
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION sfss_v2.fail_download_commit()''')
        messages = []
        async def send(message):
            messages.append(message)
        with self.assertRaisesRegex(RuntimeError, 'V2 response interrupted'):
            self.asgi(send)
        self.assertEqual([m['type'] for m in messages], ['http.response.start'])
        self.assertEqual(self.sql("SELECT count(*) FROM sfss_v2.audit_event WHERE action LIKE 'download.%%'"), [(0,)])
