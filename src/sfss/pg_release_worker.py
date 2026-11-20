"""One-shot fenced publication of verified, independent v2 release candidates.

No approval implementation or download endpoint is provided. The storage root
and scanner integrations remain trusted; release is not a malware sandbox.
"""
from .pg_approvals import approved_provenance
from .pg_jobs import LeaseLost, PostgresJobs
from .pg_scan_worker import ScanWorker
from .v2_storage import StorageIntegrityError, StoredBlob


class ReleaseWorkerUnavailable(Exception):
    """Database operation failed without acknowledging the release job."""


class ReleaseWorker:
    def __init__(self, connect, storage, *, lease_seconds=60, retry_delay_seconds=10):
        if not 0 <= retry_delay_seconds <= 86400:
            raise ValueError('retry delay out of range')
        self.connect = connect
        self.storage = storage
        self.jobs = PostgresJobs(connect, lease_seconds=lease_seconds)
        self.retry_delay_seconds = retry_delay_seconds

    _audit = staticmethod(ScanWorker._audit)
    _state = staticmethod(ScanWorker._state)

    @staticmethod
    def _guard(db, lease, *, lock=False):
        row = db.execute('''SELECT attempts,max_attempts FROM sfss_v2.job
            WHERE id=%s AND transfer_id=%s AND kind='release' AND lease_owner=%s
            AND generation=%s AND state='running' AND lease_until>clock_timestamp()'''
            + (' FOR UPDATE' if lock else ''),
            (lease.id, lease.transfer_id, lease.owner, lease.generation)).fetchone()
        if row is None:
            raise LeaseLost('release lease is no longer valid')
        return row

    @staticmethod
    def _load(db, transfer_id):
        # Shared loader enforces the same authorization lock order as uploads and
        # scans: sorted zones -> principal -> transfer -> channel/grants/policy.
        base, state, authorized, bound = ScanWorker._load(db, transfer_id)
        evidence = db.execute('''SELECT id,transfer_id,artifact_id,sha256,scanner,
            policy_id,rule_version,outcome,integrity_verified FROM sfss_v2.scan_evidence
            WHERE transfer_id=%s ORDER BY id FOR SHARE''', (transfer_id,)).fetchall()
        t, artifact, _, policy = base
        required = policy[2] if policy else []
        valid_required = bool(required) and all(isinstance(name, str)
            and 1 <= len(name) <= 255 and name.strip() for name in required)
        # Approval-required policies require the trusted runtime receipt, not a
        # standalone hand-written approved decision.
        provenance = None
        if bound and policy[3]:
            provenance = approved_provenance(db, transfer_id=t[0], artifact_id=artifact[0],
                sha256=t[6], source_zone_id=t[3], destination_zone_id=t[4], policy_id=t[5], owner_id=t[1])
        eligible = bool(bound and valid_required and (not policy[3] or provenance))
        if eligible:
            for name in set(required):
                matching = [row for row in evidence if row[4] == name]
                if not matching or any(row[1:4] != (t[0], artifact[0], t[6])
                        or row[5] != t[5] or not isinstance(row[6], str)
                        or not 1 <= len(row[6]) <= 255 or not row[6].strip()
                        or '\x00' in row[6] or row[7] != 'passed' or row[8] is not True
                        for row in matching):
                    eligible = False
                    break
        eligible = eligible and db.execute('SELECT clock_timestamp()').fetchone()[0] < t[8]
        return (base, evidence, provenance), state, authorized and eligible

    def _begin(self, lease):
        with self.connect() as db, db.transaction():
            self._guard(db, lease, lock=True)
            snapshot, state, eligible = self._load(db, lease.transfer_id)
            if state != 'pending_release':
                raise ReleaseWorkerUnavailable('transfer is not release eligible')
            self._audit(db, lease.transfer_id, 'release.started', 'success')
            self._guard(db, lease)
            return snapshot, eligible

    def _renew(self, lease):
        if not self.jobs.renew(lease):
            raise LeaseLost('release lease is no longer valid')

    def _publish(self, lease, snapshot, candidate=None, *, candidate_identity=None):
        result_state = None

        def publish(db):
            nonlocal result_state
            self._guard(db, lease)
            current, state, eligible = self._load(db, lease.transfer_id)
            if state != 'pending_release':
                raise ReleaseWorkerUnavailable('transfer is not release eligible')
            t, artifact, _, _ = current[0]
            valid = bool(candidate and isinstance(candidate, StoredBlob)
                and isinstance(candidate.ref, str) and candidate.ref.startswith('released/')
                and (candidate.sha256, candidate.size_bytes) == (t[6], t[7]))
            if valid:
                try:
                    # Full hash runs outside the transaction. Recheck identity
                    # after any authorization-lock wait, immediately before DB
                    # publication. The private storage root remains trusted.
                    self.storage.check_identity(candidate, candidate_identity)
                except StorageIntegrityError:
                    valid = False
            # Evidence and authorization locks may have blocked beyond the TTL.
            eligible = eligible and db.execute('SELECT clock_timestamp()').fetchone()[0] < t[8]
            if current != snapshot or not eligible or not valid:
                result_state = 'quarantined'
            else:
                changed = db.execute('''UPDATE sfss_v2.artifact SET released_ref=%s
                    WHERE id=%s AND released_ref IS NULL''', (candidate.ref, artifact[0])).rowcount
                if changed != 1:
                    raise ReleaseWorkerUnavailable('release artifact publication unavailable')
                result_state = 'released'
            self._state(db, lease.transfer_id, result_state)
            self._audit(db, lease.transfer_id, 'release.completed', result_state)
            # Channel SHARE and all authorization locks remain held until complete
            # performs its final owner/generation/expiry check and commits.

        self.jobs.complete(lease, publish)
        return result_state

    def _retry(self, lease, snapshot):
        with self.connect() as db, db.transaction():
            attempts, maximum = self._guard(db, lease, lock=True)
            current, state, eligible = self._load(db, lease.transfer_id)
            if state != 'pending_release':
                raise ReleaseWorkerUnavailable('transfer is not release eligible')
            terminal = attempts >= maximum or current != snapshot or not eligible
            result_state = 'quarantined' if terminal else 'pending_release'
            self._state(db, lease.transfer_id, result_state)
            self._audit(db, lease.transfer_id, 'release.execution_error', result_state)
            changed = db.execute('''UPDATE sfss_v2.job SET state=%s,
                available_at=clock_timestamp()+make_interval(secs=>%s),
                lease_owner=NULL,lease_until=NULL WHERE id=%s AND lease_owner=%s
                AND generation=%s AND state='running' AND lease_until>clock_timestamp()''',
                ('failed' if terminal else 'pending', self.retry_delay_seconds,
                 lease.id, lease.owner, lease.generation)).rowcount
            if changed != 1:
                raise LeaseLost('release lease expired before retry')
            return result_state

    def _reconcile(self):
        with self.connect() as db, db.transaction():
            candidates = db.execute('''SELECT j.id,j.transfer_id FROM sfss_v2.job j
                JOIN sfss_v2.transfer t ON t.id=j.transfer_id
                WHERE j.kind='release' AND j.state='failed' AND t.state='pending_release'
                ORDER BY j.id FOR UPDATE OF j SKIP LOCKED LIMIT 1''').fetchall()
            for _, transfer_id in candidates:
                _, state, _ = self._load(db, transfer_id)
                active = db.execute('''SELECT 1 FROM sfss_v2.job WHERE transfer_id=%s
                    AND kind='release' AND state IN ('pending','running') LIMIT 1''',
                    (transfer_id,)).fetchone()
                if active or state != 'pending_release':
                    continue
                self._state(db, transfer_id, 'quarantined')
                self._audit(db, transfer_id, 'release.exhausted_reconciled', 'quarantined')
                return 'quarantined'
        return None

    def run_once(self):
        """Return released/quarantined/pending_release, lease_lost, or None.

        Published candidates survive every subsequent error, including unknown DB
        commit outcomes. A future reference-aware sweeper owns orphan cleanup.
        """
        try:
            lease = self.jobs.claim('release')
            if lease is None:
                return self._reconcile()
            snapshot, eligible = self._begin(lease)
            if not eligible:
                return self._publish(lease, snapshot)
            t, artifact, _, _ = snapshot[0]
            try:
                self._renew(lease)
                candidate = self.storage.prepare_release(StoredBlob(artifact[4], t[6], t[7]))
                self._renew(lease)
                candidate_identity = self.storage.verify_blob(candidate)
                self._renew(lease)
            except LeaseLost:
                raise
            except StorageIntegrityError:
                return self._publish(lease, snapshot)
            except Exception:
                return self._retry(lease, snapshot)
            return self._publish(lease, snapshot, candidate, candidate_identity=candidate_identity)
        except LeaseLost:
            return 'lease_lost'
        except Exception:
            raise ReleaseWorkerUnavailable('release worker database operation unavailable') from None
