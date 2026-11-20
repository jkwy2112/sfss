"""Real upload -> scan -> release; no download or real scanner claim."""
from concurrent.futures import ThreadPoolExecutor
import stat
import threading
import unittest
import uuid
from unittest.mock import patch

from sfss.pg_jobs import LeaseLost, PostgresJobs
from sfss.pg_release_worker import ReleaseWorker, ReleaseWorkerUnavailable
from sfss.pg_scan_worker import ScanOutcome, ScanWorker
from sfss.pg_transfers import Repository
from sfss.v2_storage import StorageError
from test_v2_file_flow import V2FileFlowFixture, sha256


class ReleaseWorkerTests(V2FileFlowFixture):
    def prepared(self):
        self.put_all()
        self.complete()
        scan = ScanWorker(self.connect, self.storage,
            {'av': lambda stream: ScanOutcome('av', 'rules-2026', 'passed')})
        self.assertEqual(scan.run_once(), 'pending_release')
        return ReleaseWorker(self.connect, self.storage, retry_delay_seconds=0)

    def state(self):
        return self.sql('SELECT state FROM sfss_v2.transfer WHERE id=%s',
                        (self.transfer_id,))[0][0]

    def refs(self):
        return self.sql('SELECT isolation_ref,released_ref FROM sfss_v2.artifact')[0]

    def expire(self):
        self.sql("UPDATE sfss_v2.job SET lease_until=clock_timestamp()-interval '1 second' "
                 "WHERE kind='release'")

    def assert_closed(self):
        self.assertEqual(self.state(), 'quarantined')
        self.assertIsNone(self.refs()[1])

    def tamper(self, ref):
        path = self.root / ref
        path.chmod(0o600)
        with path.open('r+b') as stream:
            stream.write(b'x')
        path.chmod(0o400)

    def test_full_flow_independent_immutable_copy_and_idempotency(self):
        worker = self.prepared()
        self.assertEqual(worker.run_once(), 'released')
        source, released = self.refs()
        self.assertTrue(released.startswith('released/'))
        self.assertEqual((self.root / released).read_bytes(), self.content)
        self.assertNotEqual((self.root / source).stat().st_ino, (self.root / released).stat().st_ino)
        self.assertEqual(stat.S_IMODE((self.root / released).stat().st_mode), 0o400)
        self.assertEqual(self.sql('SELECT kind,state FROM sfss_v2.job ORDER BY kind'),
                         [('release', 'succeeded'), ('scan', 'succeeded')])
        self.assertEqual(worker.run_once(), None)
        self.assertEqual(len(list((self.root / 'released').iterdir())), 1)
        self.assertEqual(self.sql("SELECT result FROM sfss_v2.audit_event "
            "WHERE action='release.completed'"), [('released',)])

    def test_source_tampering_quarantines_without_candidate(self):
        worker = self.prepared()
        self.tamper(self.refs()[0])
        self.assertEqual(worker.run_once(), 'quarantined')
        self.assert_closed()
        self.assertEqual(list((self.root / 'released').iterdir()), [])

    def test_candidate_tampering_before_publication_is_rejected_and_retained(self):
        worker = self.prepared()
        prepare = self.storage.prepare_release
        def tampered(source):
            candidate = prepare(source)
            self.tamper(candidate.ref)
            return candidate
        with patch.object(self.storage, 'prepare_release', side_effect=tampered):
            self.assertEqual(worker.run_once(), 'quarantined')
        self.assert_closed()
        self.assertEqual(len(list((self.root / 'released').iterdir())), 1)

    def test_missing_evidence_rejects_before_copy(self):
        worker = self.prepared()
        self.sql('DELETE FROM sfss_v2.scan_evidence')
        self.assertEqual(worker.run_once(), 'quarantined')
        self.assert_closed()
        self.assertEqual(list((self.root / 'released').iterdir()), [])

    def test_untrusted_evidence_variants_are_rejected(self):
        worker = self.prepared()
        # One worker DB fixture, restore each evidence field and lease/state
        # between independent denial checks (not a new scan claim).
        for expression in ("integrity_verified=false", "outcome='failed'", "outcome='error'",
                           "outcome='unknown'", "rule_version=''", "rule_version=' '",
                           "scanner='other'"):
            with self.subTest(expression=expression):
                self.sql('UPDATE sfss_v2.scan_evidence SET ' + expression)
                self.assertEqual(worker.run_once(), 'quarantined')
                self.assert_closed()
                self.sql("""UPDATE sfss_v2.scan_evidence SET integrity_verified=true,
                    outcome='passed',rule_version='rules-2026',scanner='av';
                    UPDATE sfss_v2.transfer SET state='pending_release';
                    UPDATE sfss_v2.job SET state='pending',attempts=0 WHERE kind='release'""")
        self.assertEqual(list((self.root / 'released').iterdir()), [])

    def test_corrupted_evidence_binding_is_rejected_even_if_fk_was_bypassed(self):
        worker = self.prepared()
        for column, value in (('sha256', '0' * 64), ('artifact_id', 'wrong-artifact'),
                              ('policy_id', 'wrong-policy')):
            with self.subTest(column=column):
                original = self.sql('SELECT ' + column + ' FROM sfss_v2.scan_evidence')[0][0]
                # Model privileged corruption without weakening schema/runtime:
                # ordinary SQL is already rejected by the composite foreign keys.
                with self.connect() as db:
                    db.execute("SET LOCAL session_replication_role='replica'")
                    db.execute('UPDATE sfss_v2.scan_evidence SET ' + column + '=%s', (value,))
                self.assertEqual(worker.run_once(), 'quarantined')
                self.assert_closed()
                with self.connect() as db:
                    db.execute("SET LOCAL session_replication_role='replica'")
                    db.execute('UPDATE sfss_v2.scan_evidence SET ' + column + '=%s', (original,))
                self.sql("""UPDATE sfss_v2.transfer SET state='pending_release';
                    UPDATE sfss_v2.job SET state='pending',attempts=0 WHERE kind='release'""")
        self.assertEqual(list((self.root / 'released').iterdir()), [])

    def test_disabled_principal_zone_or_missing_send_prevent_copy(self):
        worker = self.prepared()
        for denial in ("UPDATE sfss_v2.principal SET enabled=false",
                       "UPDATE sfss_v2.zone SET enabled=false WHERE id='lab'",
                       "DELETE FROM sfss_v2.channel_grant WHERE action='send'"):
            with self.subTest(denial=denial):
                self.sql(denial)
                self.assertEqual(worker.run_once(), 'quarantined')
                self.assert_closed()
                self.sql("""UPDATE sfss_v2.principal SET enabled=true;
                    UPDATE sfss_v2.zone SET enabled=true;
                    INSERT INTO sfss_v2.channel_grant(principal_id,channel_id,action)
                    VALUES ('alice','channel','send') ON CONFLICT DO NOTHING;
                    UPDATE sfss_v2.transfer SET state='pending_release';
                    UPDATE sfss_v2.job SET state='pending',attempts=0 WHERE kind='release'""")
        self.assertEqual(list((self.root / 'released').iterdir()), [])

    def test_evidence_revoked_during_copy_prevents_publication(self):
        worker = self.prepared()
        prepare = self.storage.prepare_release
        def remove_evidence(source):
            candidate = prepare(source)
            self.sql('DELETE FROM sfss_v2.scan_evidence')
            return candidate
        with patch.object(self.storage, 'prepare_release', side_effect=remove_evidence):
            self.assertEqual(worker.run_once(), 'quarantined')
        self.assert_closed()

    def test_additional_failed_rule_cannot_be_hidden_by_pass(self):
        worker = self.prepared()
        self.sql('''INSERT INTO sfss_v2.scan_evidence
            (id,transfer_id,artifact_id,sha256,scanner,policy_id,rule_version,outcome,integrity_verified)
            SELECT %s,transfer_id,artifact_id,sha256,scanner,policy_id,'bad-rule','failed',true
            FROM sfss_v2.scan_evidence''', (str(uuid.uuid4()),))
        self.assertEqual(worker.run_once(), 'quarantined')
        self.assert_closed()

    def test_historical_policy_requires_every_scanner(self):
        self.sql('''INSERT INTO sfss_v2.policy_version
            (id,channel_id,version,restrictions,required_scanners,ttl_seconds)
            VALUES ('multi','channel',2,'{"max_bytes":10000000}',ARRAY['av','dlp'],3600);
            UPDATE sfss_v2.channel SET active_policy_id='multi' ''')
        metadata = Repository(self.connect).create_transfer(self.principal, 'cert-office',
            'lab', 'file.bin', len(self.content), 'multi', uuid.uuid4().hex)
        self.transfer_id, self.upload_id = metadata['transfer']['id'], metadata['upload']['id']
        self.put_all()
        self.complete()
        scanner = ScanWorker(self.connect, self.storage, {
            name: (lambda stream, name=name: ScanOutcome(name, 'rules', 'passed'))
            for name in ('av', 'dlp')})
        self.assertEqual(scanner.run_once(), 'pending_release')
        self.sql("DELETE FROM sfss_v2.scan_evidence WHERE scanner='dlp'")
        self.assertEqual(ReleaseWorker(self.connect, self.storage).run_once(), 'quarantined')
        self.assert_closed()

    def test_approval_required_rejects_even_forged_approved_row(self):
        self.sql('''INSERT INTO sfss_v2.policy_version
            (id,channel_id,version,restrictions,required_scanners,ttl_seconds,approval_required)
            VALUES ('approval','channel',2,'{"max_bytes":10000000}',ARRAY['av'],3600,true);
            UPDATE sfss_v2.channel SET active_policy_id='approval';
            INSERT INTO sfss_v2.principal(id,kind,display_name) VALUES ('reviewer','human','Reviewer')''')
        metadata = Repository(self.connect).create_transfer(self.principal, 'cert-office',
            'lab', 'file.bin', len(self.content), 'approval', uuid.uuid4().hex)
        self.transfer_id, self.upload_id = metadata['transfer']['id'], metadata['upload']['id']
        self.put_all()
        self.complete()
        self.assertEqual(ScanWorker(self.connect, self.storage,
            {'av': lambda stream: ScanOutcome('av', 'rules', 'passed')}).run_once(), 'pending_approval')
        self.sql("UPDATE sfss_v2.transfer SET state='pending_release' WHERE id=%s", (self.transfer_id,))
        self.sql("""INSERT INTO sfss_v2.approval
            (id,transfer_id,sha256,destination_zone_id,policy_id,approver_id,decision,revision)
            SELECT 'fake-approval',id,sha256,destination_zone_id,policy_id,'reviewer','approved',1
            FROM sfss_v2.transfer WHERE id=%s""", (self.transfer_id,))
        with self.connect() as db:
            PostgresJobs.enqueue(db, transfer_id=self.transfer_id, kind='release',
                                 idempotency_key='fake-release')
        self.assertEqual(ReleaseWorker(self.connect, self.storage).run_once(), 'quarantined')
        self.assert_closed()

    def test_revoke_receive_during_copy_retains_unpublished_candidate(self):
        worker = self.prepared()
        prepare = self.storage.prepare_release
        def revoke(source):
            candidate = prepare(source)
            self.sql("DELETE FROM sfss_v2.channel_grant WHERE action='receive'")
            return candidate
        with patch.object(self.storage, 'prepare_release', side_effect=revoke):
            self.assertEqual(worker.run_once(), 'quarantined')
        self.assert_closed()
        self.assertEqual(len(list((self.root / 'released').iterdir())), 1)

    def test_disabled_channel_before_final_commit_rejects(self):
        worker = self.prepared()
        prepare = self.storage.prepare_release
        def disable(source):
            candidate = prepare(source)
            self.sql('UPDATE sfss_v2.channel SET enabled=false')
            return candidate
        with patch.object(self.storage, 'prepare_release', side_effect=disable):
            self.assertEqual(worker.run_once(), 'quarantined')
        self.assert_closed()

    def test_historical_policy_survives_active_policy_change(self):
        worker = self.prepared()
        self.sql('''INSERT INTO sfss_v2.policy_version
            (id,channel_id,version,restrictions,required_scanners,ttl_seconds,approval_required)
            VALUES ('new','channel',2,'{}',ARRAY['missing'],3600,true);
            UPDATE sfss_v2.channel SET active_policy_id='new' ''')
        self.assertEqual(worker.run_once(), 'released')

    def test_audit_failure_rolls_back_reference_state_and_ack_preserves_candidate(self):
        worker = self.prepared()
        self.sql('''CREATE FUNCTION sfss_v2.fail_release() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN IF NEW.action='release.completed' THEN RAISE EXCEPTION 'secret /internal/path';
            END IF; RETURN NEW; END; $$;
            CREATE TRIGGER fail_release BEFORE INSERT ON sfss_v2.audit_event
            FOR EACH ROW EXECUTE FUNCTION sfss_v2.fail_release()''')
        with self.assertRaises(ReleaseWorkerUnavailable) as error:
            worker.run_once()
        self.assertNotIn('secret', str(error.exception))
        self.assertEqual(self.state(), 'pending_release')
        self.assertIsNone(self.refs()[1])
        self.assertEqual(self.sql("SELECT state FROM sfss_v2.job WHERE kind='release'"), [('running',)])
        self.assertEqual(len(list((self.root / 'released').iterdir())), 1)
        self.sql('DROP TRIGGER fail_release ON sfss_v2.audit_event')
        self.expire()
        self.assertEqual(worker.run_once(), 'released')
        self.assertEqual(len(list((self.root / 'released').iterdir())), 2)

    def test_candidate_changed_after_hash_before_final_publication_is_rejected(self):
        worker = self.prepared()
        load = worker._load
        calls = 0
        def change_after_locks(db, transfer_id):
            nonlocal calls
            result = load(db, transfer_id)
            calls += 1
            if calls == 2:
                candidate = next((self.root / 'released').iterdir())
                self.tamper('released/' + candidate.name)
            return result
        with patch.object(worker, '_load', side_effect=change_after_locks):
            self.assertEqual(worker.run_once(), 'quarantined')
        self.assert_closed()
        self.assertEqual(len(list((self.root / 'released').iterdir())), 1)

    def test_transfer_expiring_after_final_load_cannot_be_published(self):
        worker = self.prepared()
        self.sql("UPDATE sfss_v2.transfer SET expires_at=clock_timestamp()+interval '1 second'")
        check = self.storage.check_identity
        def delayed_check(blob, identity):
            check(blob, identity)
            self.sql('SELECT pg_sleep(1.1)')
        with patch.object(self.storage, 'check_identity', side_effect=delayed_check):
            self.assertEqual(worker.run_once(), 'quarantined')
        self.assert_closed()

    def test_zero_row_artifact_update_rolls_back_state_audit_and_ack(self):
        worker = self.prepared()
        self.sql('''CREATE FUNCTION sfss_v2.skip_release_update() RETURNS trigger LANGUAGE plpgsql
            AS $$ BEGIN IF NEW.released_ref IS NOT NULL THEN RETURN NULL; END IF;
            RETURN NEW; END; $$;
            CREATE TRIGGER skip_release_update BEFORE UPDATE ON sfss_v2.artifact
            FOR EACH ROW EXECUTE FUNCTION sfss_v2.skip_release_update()''')
        with self.assertRaises(ReleaseWorkerUnavailable):
            worker.run_once()
        self.assertEqual(self.state(), 'pending_release')
        self.assertIsNone(self.refs()[1])
        self.assertEqual(self.sql("SELECT state FROM sfss_v2.job WHERE kind='release'"), [('running',)])
        self.assertEqual(self.sql("SELECT count(*) FROM sfss_v2.audit_event "
            "WHERE action='release.completed'"), [(0,)])
        self.assertEqual(len(list((self.root / 'released').iterdir())), 1)

    def test_final_ack_expiry_rolls_back_publication_and_retains_candidate(self):
        worker = self.prepared()
        audit = worker._audit
        def expire(db, transfer_id, action, result):
            audit(db, transfer_id, action, result)
            if action == 'release.completed':
                db.execute("UPDATE sfss_v2.job SET lease_until=clock_timestamp()-interval '1 second' "
                           "WHERE kind='release'")
        with patch.object(worker, '_audit', side_effect=expire):
            self.assertEqual(worker.run_once(), 'lease_lost')
        self.assertIsNone(self.refs()[1])
        self.assertEqual(self.state(), 'pending_release')
        self.assertEqual(self.sql("SELECT state FROM sfss_v2.job WHERE kind='release'"), [('running',)])
        self.assertEqual(len(list((self.root / 'released').iterdir())), 1)

    def test_stale_generation_cannot_publish_after_reclaim(self):
        worker = self.prepared()
        old = worker.jobs.claim('release')
        snapshot, eligible = worker._begin(old)
        self.assertTrue(eligible)
        self.expire()
        newer = worker.jobs.claim('release')
        with self.assertRaises(LeaseLost):
            worker._publish(old, snapshot)
        self.assertIsNone(self.refs()[1])
        self.assertEqual(newer.generation, old.generation + 1)
        self.expire()
        self.assertEqual(worker.run_once(), 'released')

    def test_storage_errors_retry_then_exhaust_without_reference(self):
        worker = self.prepared()
        with patch.object(self.storage, 'prepare_release', side_effect=StorageError('secret')):
            self.assertEqual(worker.run_once(), 'pending_release')
            self.assertEqual(worker.run_once(), 'pending_release')
            self.assertEqual(worker.run_once(), 'quarantined')
        self.assert_closed()
        self.assertEqual(self.sql("SELECT state,attempts FROM sfss_v2.job WHERE kind='release'"),
                         [('failed', 3)])

    def test_crash_exhausted_release_is_reconciled(self):
        worker = self.prepared()
        self.sql("UPDATE sfss_v2.job SET max_attempts=1 WHERE kind='release'")
        worker._begin(worker.jobs.claim('release'))
        self.expire()
        self.assertEqual(worker.run_once(), 'quarantined')
        self.assert_closed()
        self.assertEqual(self.sql("SELECT result FROM sfss_v2.audit_event "
            "WHERE action='release.exhausted_reconciled'"), [('quarantined',)])

    def test_release_holds_channel_share_until_publication_commit(self):
        worker = self.prepared()
        locked, attempted, disabled = threading.Event(), threading.Event(), threading.Event()
        audit = worker._audit
        def hold(db, transfer_id, action, result):
            audit(db, transfer_id, action, result)
            if action == 'release.completed':
                locked.set()
                self.assertTrue(attempted.wait(5))
                # A separate connection cannot obtain the conflicting channel
                # lock even after it actually attempts the UPDATE.
                with self.connect() as contender:
                    with self.assertRaises(Exception) as error:
                        contender.execute("SET LOCAL lock_timeout='100ms'")
                        contender.execute('UPDATE sfss_v2.channel SET enabled=false')
                    self.assertEqual(error.exception.sqlstate, '55P03')
                self.assertFalse(disabled.is_set())
        def disable():
            self.assertTrue(locked.wait(5))
            attempted.set()
            self.sql('UPDATE sfss_v2.channel SET enabled=false')
            disabled.set()
        with patch.object(worker, '_audit', side_effect=hold), ThreadPoolExecutor(max_workers=2) as pool:
            update = pool.submit(disable)
            result = pool.submit(worker.run_once)
            self.assertEqual(result.result(timeout=15), 'released')
            update.result(timeout=15)
        self.assertTrue(disabled.is_set())
        self.assertEqual(self.sql('SELECT enabled FROM sfss_v2.channel'), [(False,)])


if __name__ == '__main__':
    unittest.main()
