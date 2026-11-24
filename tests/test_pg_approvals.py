"""Signed test relay + real PG/files/HTTP; not an enterprise relay acceptance."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import threading
import time
import unittest
import uuid
from unittest.mock import patch

try:
    from fastapi.testclient import TestClient
    from sfss.api_v2 import create_app
    from sfss.pg_downloads import DownloadService
except ImportError:
    TestClient = None

from sfss.approvals import relay_signature
from sfss.pg_approvals import ApprovalService, ApprovalConflict, ApprovalDenied, ApprovalUnavailable
from sfss.pg_release_worker import ReleaseWorker
from sfss.pg_scan_worker import ScanOutcome, ScanWorker
from sfss.pg_sessions import PostgresSessions
from sfss.pg_transfers import Repository
from test_v2_file_flow import V2FileFlowFixture, sha256


@unittest.skipUnless(TestClient, 'optional FastAPI and httpx required')
class ApprovalTests(V2FileFlowFixture):
    KEY = 'test-only-approval-key-' + 'x' * 32

    def setUp(self):
        super().setUp()
        root = Path(__file__).parents[1] / 'deploy/postgresql'
        self.sql((root / '003_zone_sessions.sql').read_text())
        self.sql((root / '004_approval_relay.sql').read_text())
        self.sql('''INSERT INTO sfss_v2.policy_version
            (id,channel_id,version,restrictions,required_scanners,ttl_seconds,approval_required)
            VALUES ('approval','channel',2,'{"max_bytes":10000000}',ARRAY['av'],3600,true);
            UPDATE sfss_v2.channel SET active_policy_id='approval';
            UPDATE sfss_v2.principal SET external_subject='alice-external' WHERE id='alice';
            INSERT INTO sfss_v2.principal(id,kind,external_subject,display_name)
            VALUES ('reviewer','human','reviewer-external','Reviewer');
            INSERT INTO sfss_v2.channel_grant(principal_id,channel_id,action)
            VALUES ('reviewer','channel','approve');
            INSERT INTO sfss_v2.gateway(id,zone_id,certificate_identity)
            VALUES ('lab-gateway','lab','cert-lab')''')
        metadata = Repository(self.connect).create_transfer(self.principal, 'cert-office',
            'lab', 'approval.bin', len(self.content), 'approval', uuid.uuid4().hex)
        self.transfer_id, self.upload_id = metadata['transfer']['id'], metadata['upload']['id']
        self.put_all()
        self.complete()
        self.assertEqual(ScanWorker(self.connect, self.storage,
            {'av': lambda stream: ScanOutcome('av', 'rules', 'passed')}).run_once(), 'pending_approval')
        self.approvals = ApprovalService(self.connect, relay_id='test-relay', callback_key=self.KEY)
        registration = self.approvals.register_request(self.transfer_id, 'enterprise-test-id')
        self.event = dict(event_id='event-1', request_id=registration['request_id'],
            approval_id='enterprise-test-id', transfer_id=self.transfer_id, sha256=sha256(self.content),
            source_zone_id='office', destination_zone_id='lab', policy_id='approval',
            expected_revision=registration['expected_revision'], approver_subject='reviewer-external',
            decision='approved', comment='test approval')
        self.sessions = PostgresSessions(self.connect)
        self.app = create_app(repository=object(), sessions=self.sessions,
            approval_service=self.approvals, resolve_approval_relay=lambda request: 'test-relay',
            download_service=DownloadService(self.connect, self.storage),
            resolve_gateway=lambda request: 'cert-lab')
        self.client = self.enterContext(TestClient(self.app))

    def body(self, event=None):
        return json.dumps(self.event if event is None else event, sort_keys=True,
                          separators=(',', ':')).encode()

    def signed(self, body=None, nonce='nonce-1', timestamp=None):
        body = self.body() if body is None else body
        timestamp = str(int(time.time())) if timestamp is None else timestamp
        return body, {'X-SFSS-Approval-Timestamp': timestamp, 'X-SFSS-Approval-Nonce': nonce,
            'X-SFSS-Approval-Signature': relay_signature(self.KEY, timestamp, nonce, body),
            'Content-Type': 'application/json'}

    def post(self, body=None, nonce='nonce-1', timestamp=None, **extra):
        body, headers = self.signed(body, nonce, timestamp)
        headers.update(extra)
        return self.client.post('/v2/integrations/approval/callback', content=body, headers=headers)

    def counts(self):
        return tuple(self.sql('SELECT count(*) FROM sfss_v2.' + table)[0][0] for table in
            ('approval', 'approval_receipt', 'approval_nonce'))

    def state(self):
        return self.sql('SELECT state FROM sfss_v2.transfer WHERE id=%s', (self.transfer_id,))[0][0]

    def assert_no_decision(self):
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertEqual(self.state(), 'pending_approval')
        self.assertEqual(self.sql("SELECT count(*) FROM sfss_v2.job WHERE kind='release'"), [(0,)])

    def test_signed_approval_release_and_destination_download(self):
        response = self.post()
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.state(), 'pending_release')
        self.assertEqual(self.counts(), (1, 1, 1))
        self.assertEqual(ReleaseWorker(self.connect, self.storage).run_once(), 'released')
        token = self.sessions.issue_authenticated_human(principal_id='alice',
            verified_certificate_identity='cert-lab', auth_backend='local')
        result = self.client.get('/v2/transfers/' + self.transfer_id + '/content',
                                 headers={'Authorization': 'Bearer ' + token})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.content, self.content)
        retry = self.post(nonce='nonce-after-release')
        self.assertEqual(retry.status_code, 200, retry.text)
        self.assertEqual(retry.json()['status'], 'duplicate')

    def test_rejection_and_conflicting_final_event_cannot_flip(self):
        self.event['decision'] = 'rejected'
        self.assertEqual(self.post().status_code, 200)
        self.assertEqual(self.state(), 'rejected')
        self.assertEqual(ReleaseWorker(self.connect, self.storage).run_once(), None)
        self.event.update(event_id='event-2', decision='approved')
        self.assertEqual(self.post(nonce='nonce-2').status_code, 409)
        self.assertEqual(self.state(), 'rejected')

    def test_replay_event_and_nonce_conflicts_are_atomic(self):
        self.assertEqual(self.post().status_code, 200)
        self.assertEqual(self.post().json()['status'], 'duplicate')
        self.assertEqual(self.post(nonce='nonce-2').json()['status'], 'duplicate')
        self.event['comment'] = 'changed'
        self.assertEqual(self.post(nonce='nonce-2').status_code, 409)
        self.assertEqual(self.post(nonce='nonce-new').status_code, 409)
        self.assertEqual(self.counts(), (1, 1, 2))
        self.assertEqual(self.sql("SELECT count(*) FROM sfss_v2.audit_event WHERE action='approval.decided'"), [(1,)])

    def test_concurrent_exact_event_commits_once(self):
        body, headers = self.signed()
        kwargs = dict(verified_relay_id='test-relay', body=body,
            timestamp=headers['X-SFSS-Approval-Timestamp'], nonce='nonce-1',
            signature=headers['X-SFSS-Approval-Signature'])
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.approvals.callback(**kwargs), range(2)))
        self.assertEqual(sorted(r['status'] for r in results), ['duplicate', 'processed'])
        self.assertEqual(self.counts(), (1, 1, 1))
        self.assertEqual(self.sql("SELECT count(*) FROM sfss_v2.job WHERE kind='release'"), [(1,)])

    def test_invalid_signatures_timestamps_json_and_payload_limits_no_side_effect(self):
        self.assertEqual(self.post(**{'X-SFSS-Approval-Signature': '0' * 64}).status_code, 401)
        for shift in (-1000, 1000):
            self.assertEqual(self.post(timestamp=str(int(time.time()) + shift)).status_code, 401)
        self.assertEqual(self.post(body=b'{"event_id":"a","event_id":"b"}').status_code, 400)
        self.assertEqual(self.post(body=b'x' * (self.approvals.MAX_BODY + 1)).status_code, 413)
        body, headers = self.signed()
        pairs = list(headers.items()) + [('X-SFSS-Approval-Nonce', 'duplicate')]
        self.assertEqual(self.client.post('/v2/integrations/approval/callback',
            content=body, headers=pairs).status_code, 400)
        self.assert_no_decision()

    def test_missing_config_or_untrusted_resolver_fails_closed(self):
        for service, resolver in ((None, None), (self.approvals, None),
                (ApprovalService(self.connect), lambda request: 'test-relay'),
                (self.approvals, lambda request: 'wrong')):
            with TestClient(create_app(repository=object(), sessions=self.sessions,
                    approval_service=service, resolve_approval_relay=resolver)) as client:
                body, headers = self.signed()
                self.assertIn(client.post('/v2/integrations/approval/callback',
                    content=body, headers=headers).status_code, (401, 503))
        self.assert_no_decision()

    def test_actor_mapping_self_approval_and_current_grants(self):
        for subject in ('unknown', 'alice-external'):
            self.event['approver_subject'] = subject
            self.assertEqual(self.post().status_code, 403)
        self.event['approver_subject'] = 'reviewer-external'
        self.sql("UPDATE sfss_v2.principal SET enabled=false WHERE id='reviewer'")
        self.assertEqual(self.post().status_code, 403)
        self.sql("UPDATE sfss_v2.principal SET enabled=true WHERE id='reviewer'; "
                 "DELETE FROM sfss_v2.channel_grant WHERE action='approve'")
        self.assertEqual(self.post().status_code, 403)
        self.assert_no_decision()

    def test_wrong_binding_revision_and_browser_actor_fields(self):
        for key, value in (('sha256', '0'*64), ('source_zone_id', 'lab'),
                ('destination_zone_id', 'office'), ('policy_id', 'policy'),
                ('expected_revision', self.event['expected_revision'] + 1), ('request_id', 'unknown')):
            changed = dict(self.event, **{key: value})
            self.assertEqual(self.post(body=self.body(changed)).status_code, 409, key)
        self.assertEqual(self.post(body=self.body(dict(self.event, principal_id='reviewer'))).status_code, 400)
        self.assert_no_decision()

    def test_channel_revoked_and_evidence_missing_reject_decision(self):
        self.sql('UPDATE sfss_v2.channel SET enabled=false')
        self.assertEqual(self.post().status_code, 403)
        self.sql('UPDATE sfss_v2.channel SET enabled=true; DELETE FROM sfss_v2.scan_evidence')
        self.assertEqual(self.post().status_code, 403)
        self.assert_no_decision()

    def test_audit_failure_rolls_back_receipt_nonce_decision_and_release_job(self):
        self.sql('''CREATE FUNCTION sfss_v2.fail_approval_audit() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN IF NEW.action='approval.decided' THEN RAISE EXCEPTION 'secret /internal/path';
            END IF; RETURN NEW; END; $$;
            CREATE TRIGGER fail_approval_audit BEFORE INSERT ON sfss_v2.audit_event
            FOR EACH ROW EXECUTE FUNCTION sfss_v2.fail_approval_audit()''')
        response = self.post()
        self.assertEqual(response.status_code, 503, response.text)
        self.assertNotIn('secret', response.text)
        self.assert_no_decision()
        self.sql('DROP TRIGGER fail_approval_audit ON sfss_v2.audit_event')
        self.assertEqual(self.post().status_code, 200)

    def test_registration_is_internal_idempotent_and_cannot_change_mapping(self):
        registration = self.approvals.register_request(self.transfer_id, 'enterprise-test-id')
        self.assertEqual(registration['request_id'], self.event['request_id'])
        with self.assertRaises(ApprovalConflict):
            self.approvals.register_request(self.transfer_id, 'different-id')
        self.assertEqual(self.client.post('/v2/approvals/register', json={}).status_code, 404)
        self.assertEqual(self.sql("SELECT count(*) FROM sfss_v2.audit_event WHERE action='approval.request_registered'"), [(1,)])

    def test_provenance_immutable_and_manual_approval_alone_cannot_release(self):
        self.sql("""INSERT INTO sfss_v2.approval
            (id,transfer_id,sha256,destination_zone_id,policy_id,approver_id,decision,revision)
            SELECT 'manual',id,sha256,destination_zone_id,policy_id,'reviewer','approved',1
            FROM sfss_v2.transfer WHERE id=%s""", (self.transfer_id,))
        self.sql("UPDATE sfss_v2.transfer SET state='pending_release' WHERE id=%s", (self.transfer_id,))
        from sfss.pg_jobs import PostgresJobs
        with self.connect() as db:
            PostgresJobs.enqueue(db, transfer_id=self.transfer_id, kind='release', idempotency_key='manual-release')
        self.assertEqual(ReleaseWorker(self.connect, self.storage).run_once(), 'quarantined')
        with self.assertRaises(Exception):
            self.sql("UPDATE sfss_v2.approval_request SET external_id='changed'")

    def test_expiry_after_authorization_load_rolls_back_everything(self):
        self.sql("UPDATE sfss_v2.transfer SET expires_at=clock_timestamp()+interval '1 second' WHERE id=%s",
                 (self.transfer_id,))
        load = self.approvals._load
        def delayed(db, transfer_id, subject=None):
            result = load(db, transfer_id, subject)
            db.execute('SELECT pg_sleep(1.1)')
            return result
        with patch.object(self.approvals, '_load', side_effect=delayed):
            self.assertEqual(self.post().status_code, 403)
        self.assert_no_decision()

    def test_decision_holds_channel_lock_until_commit(self):
        locked, started, disabled = threading.Event(), threading.Event(), threading.Event()
        audit = self.approvals._audit
        def hold(db, transfer_id, action, result, request_id):
            audit(db, transfer_id, action, result, request_id)
            if action == 'approval.decided':
                locked.set()
                self.assertTrue(started.wait(5))
                with self.connect() as contender:
                    with self.assertRaises(Exception) as error:
                        contender.execute("SET LOCAL lock_timeout='100ms'")
                        contender.execute('UPDATE sfss_v2.channel SET enabled=false')
                    self.assertEqual(error.exception.sqlstate, '55P03')
                self.assertFalse(disabled.is_set())
        def disable():
            self.assertTrue(locked.wait(5))
            started.set()
            self.sql('UPDATE sfss_v2.channel SET enabled=false')
            disabled.set()
        with patch.object(self.approvals, '_audit', side_effect=hold), ThreadPoolExecutor(max_workers=2) as pool:
            future = pool.submit(disable)
            self.assertEqual(self.post().status_code, 200)
            future.result(timeout=15)
        self.assertTrue(disabled.is_set())
        self.assertEqual(self.state(), 'pending_release')
        self.assertEqual(ReleaseWorker(self.connect, self.storage).run_once(), 'quarantined')

    def test_corrupted_request_binding_cannot_authorize_release(self):
        self.assertEqual(self.post().status_code, 200)
        with self.assertRaises(Exception):
            self.sql("UPDATE sfss_v2.approval_receipt SET approver_subject='forged'")
        # Model privileged corruption without weakening deployed constraints.
        with self.connect() as db:
            db.execute("SET LOCAL session_replication_role='replica'")
            db.execute("UPDATE sfss_v2.approval_request SET artifact_id='wrong-artifact'")
        self.assertEqual(ReleaseWorker(self.connect, self.storage).run_once(), 'quarantined')

    def test_service_requires_verified_relay_identity_and_json_type(self):
        body, headers = self.signed()
        from sfss.pg_approvals import ApprovalUnauthorized
        with self.assertRaises(ApprovalUnauthorized):
            self.approvals.callback(verified_relay_id=None, body=body,
                timestamp=headers['X-SFSS-Approval-Timestamp'], nonce='nonce-1',
                signature=headers['X-SFSS-Approval-Signature'])
        self.assertEqual(self.post(**{'Content-Type': 'text/plain'}).status_code, 415)
        self.assert_no_decision()

    def test_active_policy_change_keeps_historical_approval_binding(self):
        self.sql("UPDATE sfss_v2.channel SET active_policy_id='policy'")
        self.assertEqual(self.post().status_code, 200)
        self.assertEqual(ReleaseWorker(self.connect, self.storage).run_once(), 'released')


if __name__ == '__main__':
    unittest.main()
