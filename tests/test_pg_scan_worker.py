"""Real PostgreSQL + upload + LocalBlobStore scan orchestration acceptance."""
import unittest
import uuid
from unittest.mock import patch

from sfss.pg_jobs import Lease, LeaseLost
from unittest.mock import patch

from sfss.pg_scan_worker import ScanOutcome, ScanWorker, ScanWorkerUnavailable
from sfss.pg_transfers import Repository
from test_v2_file_flow import V2FileFlowFixture, sha256


class ScanWorkerTests(V2FileFlowFixture):
    def prepared(self, scanners=None):
        self.put_all()
        self.complete()
        return ScanWorker(self.connect, self.storage,
            {'av': self.passed} if scanners is None else scanners, retry_delay_seconds=0)

    def passed(self, stream):
        self.assertFalse(stream.writable())
        self.assertEqual(stream.read(), self.content)
        return ScanOutcome('av', 'rules-2026-11', 'passed')

    def state(self):
        return self.sql('SELECT state FROM sfss_v2.transfer WHERE id=%s',
                        (self.transfer_id,))[0][0]

    def evidence(self):
        return self.sql('SELECT scanner,rule_version,outcome,sha256,integrity_verified '
                        'FROM sfss_v2.scan_evidence')

    def assert_isolated(self):
        ref, released = self.sql('SELECT isolation_ref,released_ref FROM sfss_v2.artifact')[0]
        self.assertTrue((self.root / ref).exists())
        self.assertIsNone(released)

    def expire(self):
        self.sql("UPDATE sfss_v2.job SET lease_until=clock_timestamp()-interval '1 second' "
                 "WHERE kind='scan'")

    def test_pass_publishes_bound_evidence_and_release_job_atomically(self):
        worker = self.prepared()
        self.assertEqual(worker.run_once(), 'pending_release')
        self.assertEqual(self.state(), 'pending_release')
        self.assertEqual(self.evidence(), [('av', 'rules-2026-11', 'passed',
                                          sha256(self.content), True)])
        self.assertEqual(self.sql('SELECT kind,state FROM sfss_v2.job ORDER BY kind'),
                         [('release', 'pending'), ('scan', 'succeeded')])
        self.assertEqual(self.sql('SELECT count(*) FROM sfss_v2.outbox'), [(2,)])
        self.assertEqual(worker.run_once(), None)
        self.assertEqual(len(self.evidence()), 1)
        self.assert_isolated()

    def test_approval_policy_enqueues_only_approval(self):
        self.sql('''INSERT INTO sfss_v2.policy_version
            (id,channel_id,version,restrictions,required_scanners,ttl_seconds,approval_required)
            VALUES ('approval-policy','channel',2,'{"max_bytes":10000000}',ARRAY['av'],3600,true);
            UPDATE sfss_v2.channel SET active_policy_id='approval-policy' ''')
        metadata = Repository(self.connect).create_transfer(self.principal, 'cert-office',
            'lab', 'file.bin', len(self.content), 'approval', uuid.uuid4().hex)
        self.transfer_id = metadata['transfer']['id']
        self.upload_id = metadata['upload']['id']
        self.assertEqual(self.prepared().run_once(), 'pending_approval')
        self.assertEqual(self.sql("SELECT kind FROM sfss_v2.job WHERE kind!='scan'"), [('approval',)])
        self.assertEqual(self.sql('SELECT count(*) FROM sfss_v2.approval'), [(0,)])
        self.assert_isolated()

    def test_explicit_failure_is_quarantine(self):
        worker = self.prepared({'av': lambda stream: ScanOutcome('av', 'rules', 'failed')})
        self.assertEqual(worker.run_once(), 'quarantined')
        self.assertEqual(self.evidence()[0][2], 'failed')
        self.assertEqual(self.sql('SELECT kind,state FROM sfss_v2.job'), [('scan', 'succeeded')])
        self.assert_isolated()

    def test_execution_error_and_missing_scanner_exhaust_retries(self):
        worker = self.prepared({'av': lambda stream: ScanOutcome('av', 'rules', 'error')})
        self.assertEqual(worker.run_once(), 'pending_scan')
        worker.scanners = {}  # Missing adapter must never be interpreted as passed.
        self.assertEqual(worker.run_once(), 'pending_scan')
        self.assertEqual(worker.run_once(), 'quarantined')
        self.assertEqual(self.sql('SELECT state,attempts FROM sfss_v2.job'), [('failed', 3)])
        self.assertEqual(self.evidence(), [])
        self.assert_isolated()

    def test_adapter_exception_and_malformed_outcome_are_retried_safely(self):
        def broken(stream):
            raise RuntimeError('secret /internal/path')
        worker = self.prepared({'av': broken})
        self.assertEqual(worker.run_once(), 'pending_scan')
        worker.scanners = {'av': lambda stream: ScanOutcome('wrong', 'rules', 'passed')}
        self.assertEqual(worker.run_once(), 'pending_scan')
        worker.scanners = {'av': lambda stream: ScanOutcome('av', '', 'passed')}
        self.assertEqual(worker.run_once(), 'quarantined')
        self.assertEqual(self.evidence(), [])
        self.assertNotIn('secret', str(self.sql('SELECT action,result FROM sfss_v2.audit_event')))

    def tamper(self):
        ref = self.sql('SELECT isolation_ref FROM sfss_v2.artifact')[0][0]
        path = self.root / ref
        path.chmod(0o600)
        try:
            with path.open('r+b') as stream:
                stream.write(b'x')
        finally:
            path.chmod(0o400)

    def test_tampering_before_scan_prevents_adapter_and_evidence(self):
        calls = []
        worker = self.prepared({'av': lambda stream: calls.append(True)})
        self.tamper()
        self.assertEqual(worker.run_once(), 'quarantined')
        self.assertEqual(calls, [])
        self.assertEqual(self.evidence(), [])
        self.assert_isolated()

    def test_tampering_during_adapter_discards_pass(self):
        def adapter(stream):
            self.tamper()
            return ScanOutcome('av', 'rules', 'passed')
        self.assertEqual(self.prepared({'av': adapter}).run_once(), 'quarantined')
        self.assertEqual(self.evidence(), [])

    def test_authorization_revoked_during_scan_cannot_schedule_release(self):
        def adapter(stream):
            result = self.passed(stream)
            self.sql("DELETE FROM sfss_v2.channel_grant WHERE action='receive'")
            return result
        self.assertEqual(self.prepared({'av': adapter}).run_once(), 'quarantined')
        self.assertEqual(self.sql('SELECT kind FROM sfss_v2.job'), [('scan',)])
        self.assert_isolated()

    def test_expired_callback_is_fenced_and_reclaimed_generation_wins(self):
        def adapter(stream):
            self.expire()
            return ScanOutcome('av', 'rules', 'passed')
        worker = self.prepared({'av': adapter})
        self.assertEqual(worker.run_once(), 'lease_lost')
        self.assertEqual(self.evidence(), [])
        self.assertEqual(self.state(), 'scanning')
        worker.scanners = {'av': self.passed}
        self.assertEqual(worker.run_once(), 'pending_release')
        self.assertEqual(self.sql("SELECT generation,attempts FROM sfss_v2.job WHERE kind='scan'"),
                         [(2, 2)])

    def test_final_publication_audit_failure_rolls_back_evidence_job_and_ack(self):
        worker = self.prepared()
        self.sql('''CREATE FUNCTION sfss_v2.fail_scan_completion() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN
            IF NEW.action='scan.completed' THEN RAISE EXCEPTION 'secret /internal/path'; END IF;
            RETURN NEW; END; $$;
            CREATE TRIGGER fail_scan_completion BEFORE INSERT ON sfss_v2.audit_event
            FOR EACH ROW EXECUTE FUNCTION sfss_v2.fail_scan_completion()''')
        with self.assertRaises(ScanWorkerUnavailable) as error:
            worker.run_once()
        self.assertNotIn('secret', str(error.exception))
        self.assertEqual(self.state(), 'scanning')
        self.assertEqual(self.evidence(), [])
        self.assertEqual(self.sql('SELECT kind,state FROM sfss_v2.job'), [('scan', 'running')])
        self.assertEqual(self.sql('SELECT count(*) FROM sfss_v2.outbox'), [(1,)])
        self.sql('DROP TRIGGER fail_scan_completion ON sfss_v2.audit_event')
        self.expire()
        self.assertEqual(worker.run_once(), 'pending_release')

    def select_policy(self, required):
        self.sql("""INSERT INTO sfss_v2.policy_version
            (id,channel_id,version,restrictions,required_scanners,ttl_seconds)
            VALUES ('multi-policy','channel',2,'{"max_bytes":10000000}',%s,3600)""", (required,))
        self.sql("UPDATE sfss_v2.channel SET active_policy_id='multi-policy'")
        metadata = Repository(self.connect).create_transfer(self.principal, 'cert-office',
            'lab', 'file.bin', len(self.content), 'multi', uuid.uuid4().hex)
        self.transfer_id, self.upload_id = metadata['transfer']['id'], metadata['upload']['id']

    def test_multiple_scanners_error_discards_partial_pass(self):
        self.select_policy(['av', 'dlp'])
        worker = self.prepared({'av': self.passed,
            'dlp': lambda stream: ScanOutcome('dlp', 'rules', 'error')})
        self.assertEqual(worker.run_once(), 'pending_scan')
        self.assertEqual(self.evidence(), [])

    def test_multiple_scanners_explicit_failure_wins_over_error(self):
        self.select_policy(['av', 'dlp'])
        worker = self.prepared({'av': lambda stream: ScanOutcome('av', 'rules', 'failed'),
            'dlp': lambda stream: ScanOutcome('dlp', 'rules', 'error')})
        self.assertEqual(worker.run_once(), 'quarantined')
        self.assertEqual([r[:3] for r in self.evidence()], [('av', 'rules', 'failed')])

    def test_disabled_authority_before_scan_never_invokes_adapter(self):
        worker = self.prepared({'av': lambda stream: self.fail('unauthorized scanner call')})
        self.sql("UPDATE sfss_v2.zone SET enabled=false WHERE id='lab'")
        self.assertEqual(worker.run_once(), 'quarantined')
        self.assertEqual(self.evidence(), [])

    def test_active_policy_change_does_not_replace_sealed_snapshot(self):
        def adapter(stream):
            result = self.passed(stream)
            self.sql("""INSERT INTO sfss_v2.policy_version
                (id,channel_id,version,restrictions,required_scanners,ttl_seconds)
                VALUES ('new-policy','channel',2,'{}',ARRAY['unavailable'],3600);
                UPDATE sfss_v2.channel SET active_policy_id='new-policy'""")
            return result
        self.assertEqual(self.prepared({'av': adapter}).run_once(), 'pending_release')
        self.assertEqual(self.sql('SELECT policy_id FROM sfss_v2.scan_evidence'), [('policy',)])

    def test_lease_expiring_at_final_ack_rolls_back_publication(self):
        worker = self.prepared()
        # Inject expiry on the same real transaction immediately after the audit,
        # so PostgresJobs.complete's final SQL fence must roll everything back.
        audit = worker._audit
        def expire_on_completion(db, transfer_id, action, result):
            audit(db, transfer_id, action, result)
            if action == 'scan.completed':
                db.execute("UPDATE sfss_v2.job SET lease_until=clock_timestamp()-interval '1 second' "
                           "WHERE kind='scan'")
        with patch.object(worker, '_audit', side_effect=expire_on_completion):
            self.assertEqual(worker.run_once(), 'lease_lost')
        self.assertEqual(self.state(), 'scanning')
        self.assertEqual(self.evidence(), [])
        self.assertEqual(self.sql('SELECT kind,state FROM sfss_v2.job'), [('scan', 'running')])
        self.assertEqual(self.sql('SELECT count(*) FROM sfss_v2.outbox'), [(1,)])

    def multiple_required(self):
        self.sql('''INSERT INTO sfss_v2.policy_version
            (id,channel_id,version,restrictions,required_scanners,ttl_seconds)
            VALUES ('multi','channel',3,'{"max_bytes":10000000}',ARRAY['av','yara'],3600);
            UPDATE sfss_v2.channel SET active_policy_id='multi' ''')
        metadata = Repository(self.connect).create_transfer(self.principal, 'cert-office',
            'lab', 'file.bin', len(self.content), 'multiple scanners', uuid.uuid4().hex)
        self.transfer_id = metadata['transfer']['id']
        self.upload_id = metadata['upload']['id']

    def yara_passed(self, stream):
        self.assertEqual(stream.read(), self.content)
        return ScanOutcome('yara', 'yara-rules-1', 'passed')

    def test_multiple_required_scanners_have_complete_evidence_binding(self):
        self.multiple_required()
        worker = self.prepared({'av': self.passed, 'yara': self.yara_passed})
        self.assertEqual(worker.run_once(), 'pending_release')
        artifact = self.sql('SELECT id FROM sfss_v2.artifact')[0][0]
        self.assertEqual(self.sql('''SELECT transfer_id,artifact_id,policy_id,sha256,scanner,
            rule_version,outcome,integrity_verified FROM sfss_v2.scan_evidence ORDER BY scanner'''),
            [(self.transfer_id, artifact, 'multi', sha256(self.content), 'av',
              'rules-2026-11', 'passed', True),
             (self.transfer_id, artifact, 'multi', sha256(self.content), 'yara',
              'yara-rules-1', 'passed', True)])
        self.assertEqual(self.sql("SELECT result FROM sfss_v2.audit_event WHERE action='scan.completed'"),
                         [('pending_release',)])

    def test_failed_scanner_is_terminal_with_other_required_scanner_missing(self):
        self.multiple_required()
        worker = self.prepared({'av': lambda stream: ScanOutcome('av', 'rules', 'failed')})
        self.assertEqual(worker.run_once(), 'quarantined')
        self.assertEqual(self.sql('SELECT kind,state FROM sfss_v2.job'), [('scan', 'succeeded')])
        self.assertEqual(len(self.evidence()), 1)

    def test_missing_required_scanner_discards_partial_pass_then_recovers(self):
        self.multiple_required()
        worker = self.prepared()
        self.assertEqual(worker.run_once(), 'pending_scan')
        self.assertEqual(self.evidence(), [])
        worker.scanners['yara'] = self.yara_passed
        self.assertEqual(worker.run_once(), 'pending_release')
        self.assertEqual(len(self.evidence()), 2)

    def test_error_scanner_exhaustion_has_atomic_failure_audit(self):
        worker = self.prepared({'av': lambda stream: ScanOutcome('av', 'rules', 'error')})
        self.assertEqual(worker.run_once(), 'pending_scan')
        self.assertEqual(worker.run_once(), 'pending_scan')
        self.assertEqual(worker.run_once(), 'quarantined')
        self.assertEqual(self.sql('SELECT state,attempts FROM sfss_v2.job'), [('failed', 3)])
        self.assertEqual(self.evidence(), [])
        self.assertEqual(self.sql("SELECT result FROM sfss_v2.audit_event WHERE action='scan.execution_error' ORDER BY occurred_at"),
                         [('pending_scan',), ('pending_scan',), ('quarantined',)])

    def test_unknown_outcome_never_produces_evidence(self):
        worker = self.prepared({'av': lambda stream: ScanOutcome('av', 'rules', 'unknown')})
        self.assertEqual(worker.run_once(), 'pending_scan')
        self.assertEqual(self.evidence(), [])

    def revoked_during_scan(self, query):
        def adapter(stream):
            result = self.passed(stream)
            self.sql(query)
            return result
        self.assertEqual(self.prepared({'av': adapter}).run_once(), 'quarantined')
        self.assertEqual(self.sql('SELECT kind FROM sfss_v2.job'), [('scan',)])
        self.assert_isolated()

    def test_channel_disabled_during_scan(self):
        self.revoked_during_scan('UPDATE sfss_v2.channel SET enabled=false')

    def test_principal_disabled_during_scan(self):
        self.revoked_during_scan('UPDATE sfss_v2.principal SET enabled=false')

    def test_destination_zone_disabled_during_scan(self):
        self.revoked_during_scan("UPDATE sfss_v2.zone SET enabled=false WHERE id='lab'")

    def test_source_zone_disabled_during_scan(self):
        self.revoked_during_scan("UPDATE sfss_v2.zone SET enabled=false WHERE id='office'")

    def test_send_grant_revoked_during_scan(self):
        self.revoked_during_scan("DELETE FROM sfss_v2.channel_grant WHERE action='send'")

    def test_revocation_before_scan_skips_adapters(self):
        calls = []
        worker = self.prepared({'av': lambda stream: calls.append(True)})
        self.sql('UPDATE sfss_v2.channel SET enabled=false')
        self.assertEqual(worker.run_once(), 'quarantined')
        self.assertEqual(calls, [])
        self.assertEqual(self.evidence(), [])

    def test_inode_replacement_even_with_same_bytes_discards_evidence(self):
        def adapter(stream):
            result = self.passed(stream)
            ref = self.sql('SELECT isolation_ref FROM sfss_v2.artifact')[0][0]
            path = self.root / ref
            replacement = path.with_name('replacement')
            replacement.write_bytes(self.content)
            replacement.chmod(0o400)
            replacement.replace(path)
            return result
        self.assertEqual(self.prepared({'av': adapter}).run_once(), 'quarantined')
        self.assertEqual(self.evidence(), [])

    def test_generation_fences_stale_publication_and_retry(self):
        worker = self.prepared()
        stale = worker.jobs.claim('scan')
        snapshot, _ = worker._begin(stale)
        results = worker._scan(stale, snapshot)
        self.expire()
        current = worker.jobs.claim('scan')
        self.assertEqual(current.generation, stale.generation + 1)
        forged = Lease(stale.id, stale.transfer_id, stale.kind, current.owner, stale.generation)
        for lease in (stale, forged):
            self.assertFalse(worker.jobs.renew(lease))
            with self.assertRaises(LeaseLost):
                worker._publish(lease, snapshot, results)
            with self.assertRaises(LeaseLost):
                worker._retry(lease, snapshot)
        self.assertEqual(self.evidence(), [])
        self.assertEqual(self.state(), 'scanning')
        self.assertEqual(worker._publish(current, snapshot, results), 'pending_release')

    def fail_write(self, table, condition='true'):
        self.sql('''CREATE FUNCTION sfss_v2.reject_scan_write() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN IF ''' + condition + ''' THEN
            RAISE EXCEPTION 'secret /internal/database'; END IF; RETURN NEW; END; $$;
            CREATE TRIGGER reject_scan_write BEFORE INSERT OR UPDATE ON sfss_v2.''' + table + '''
            FOR EACH ROW EXECUTE FUNCTION sfss_v2.reject_scan_write()''')

    def assert_rollback(self, worker):
        with self.assertRaises(ScanWorkerUnavailable) as error:
            worker.run_once()
        self.assertNotIn('secret', str(error.exception))
        self.assertEqual(self.evidence(), [])
        self.assertEqual(self.state(), 'scanning')
        self.assertEqual(self.sql('SELECT kind,state FROM sfss_v2.job'), [('scan', 'running')])
        self.assertEqual(self.sql('SELECT count(*) FROM sfss_v2.outbox'), [(1,)])
        self.assertEqual(self.sql("SELECT action FROM sfss_v2.audit_event WHERE action IN ('scan.started','scan.completed','scan.execution_error')"),
                         [('scan.started',)])

    def test_downstream_outbox_failure_rolls_back_evidence_and_ack(self):
        worker = self.prepared()
        self.fail_write('outbox')
        self.assert_rollback(worker)

    def test_second_evidence_failure_rolls_back_first_evidence(self):
        self.multiple_required()
        worker = self.prepared({'av': self.passed, 'yara': self.yara_passed})
        self.fail_write('scan_evidence', "NEW.scanner='yara'")
        self.assert_rollback(worker)

    def test_ack_failure_rolls_back_entire_publication(self):
        worker = self.prepared()
        self.fail_write('job', "NEW.state='succeeded'")
        self.assert_rollback(worker)

    def test_retry_audit_failure_rolls_back_retry_and_quarantine(self):
        worker = self.prepared({})
        self.sql('UPDATE sfss_v2.job SET max_attempts=1')
        self.fail_write('audit_event', "NEW.action='scan.execution_error'")
        self.assert_rollback(worker)

    def test_expiry_inside_publication_rolls_back_evidence_and_audit(self):
        worker = self.prepared()
        lease = worker.jobs.claim('scan')
        snapshot, _ = worker._begin(lease)
        results = worker._scan(lease, snapshot)
        original = worker._audit
        def expire_after_audit(db, transfer_id, action, result):
            original(db, transfer_id, action, result)
            db.execute("UPDATE sfss_v2.job SET lease_until=clock_timestamp()-interval '1 second' WHERE id=%s", (lease.id,))
        with patch.object(worker, '_audit', side_effect=expire_after_audit):
            with self.assertRaises(LeaseLost):
                worker._publish(lease, snapshot, results)
        self.assertEqual(self.evidence(), [])
        self.assertEqual(self.state(), 'scanning')
        self.assertEqual(self.sql('SELECT kind,state FROM sfss_v2.job'), [('scan', 'running')])
        self.assertEqual(self.sql('SELECT count(*) FROM sfss_v2.outbox'), [(1,)])

    def test_crashed_exhausted_job_reconciles_with_audit(self):
        worker = self.prepared()
        self.sql('UPDATE sfss_v2.job SET max_attempts=1')
        lease = worker.jobs.claim('scan')
        worker._begin(lease)  # Crash after durable start, before scan/publication.
        self.expire()
        self.assertEqual(worker.run_once(), 'quarantined')
        self.assertEqual(self.state(), 'quarantined')
        self.assertEqual(self.evidence(), [])
        self.assertEqual(self.sql('SELECT state FROM sfss_v2.job'), [('failed',)])
        self.assertEqual(self.sql("SELECT result FROM sfss_v2.audit_event "
            "WHERE action='scan.exhausted_reconciled'"), [('quarantined',)])
        self.assertEqual(worker.run_once(), None)
        self.assert_isolated()


if __name__ == '__main__':
    unittest.main()
