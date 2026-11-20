"""One-shot, fenced v2 scan orchestration; never releases a blob.

Scanner adapters are trusted, synchronous, time-bounded integrations, NOT a
sandbox. Each callable receives a read-only binary stream and returns a
ScanOutcome with its configured scanner name and nonempty rule version.
Adapters must enforce their own execution deadline; there is no heartbeat
thread and an expired lease cannot be renewed after a callback returns.

The storage root must remain private to trusted service processes. Hash and
inode checks detect changes during scanning, not hostile writes after the final
check. A later release worker must independently verify content and authority.
"""
from dataclasses import dataclass
import hashlib
import os
import uuid

from .pg_jobs import LeaseLost, PostgresJobs


@dataclass(frozen=True)
class ScanOutcome:
    scanner: str
    rule_version: str
    outcome: str


class ScanWorkerUnavailable(Exception):
    """Database publication failed; the lease was not acknowledged."""


class _ExecutionError(Exception):
    pass


class _IntegrityError(Exception):
    pass


def _identity(stream):
    info = os.fstat(stream.fileno())
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class ScanWorker:
    def __init__(self, connect, storage, scanners, *, lease_seconds=60,
                 retry_delay_seconds=10):
        if not 0 <= retry_delay_seconds <= 86400:
            raise ValueError('retry delay out of range')
        self.connect = connect
        self.storage = storage
        self.scanners = dict(scanners)
        self.jobs = PostgresJobs(connect, lease_seconds=lease_seconds)
        self.retry_delay_seconds = retry_delay_seconds

    @staticmethod
    def _audit(db, transfer_id, action, result):
        # Deliberately no exception text, file names, paths or scanner output.
        db.execute('''INSERT INTO sfss_v2.audit_event
            (id,request_id,transfer_id,action,result) VALUES (%s,%s,%s,%s,%s)''',
            (str(uuid.uuid4()), str(uuid.uuid4()), transfer_id, action, result))

    @staticmethod
    def _guard(db, lease, *, lock=False):
        row = db.execute('''SELECT attempts,max_attempts FROM sfss_v2.job
            WHERE id=%s AND transfer_id=%s AND kind='scan' AND lease_owner=%s
              AND generation=%s AND state='running' AND lease_until>clock_timestamp()'''
            + (' FOR UPDATE' if lock else ''),
            (lease.id, lease.transfer_id, lease.owner, lease.generation)).fetchone()
        if row is None:
            raise LeaseLost('scan lease is no longer valid')
        return row

    @staticmethod
    def _load(db, transfer_id):
        # Locator only: never hold the transfer lock while waiting for principal.
        locator = db.execute('''SELECT owner_id FROM sfss_v2.transfer
            WHERE id=%s''', (transfer_id,)).fetchone()
        if locator is None:
            raise ScanWorkerUnavailable('scan binding unavailable')
        zones = dict(db.execute('SELECT id,enabled FROM sfss_v2.zone ORDER BY id FOR SHARE'))
        principal = db.execute('''SELECT id,enabled,kind FROM sfss_v2.principal
            WHERE id=%s FOR UPDATE''', locator).fetchone()
        t = db.execute('''SELECT id,owner_id,channel_id,source_zone_id,destination_zone_id,
            policy_id,sha256,size_bytes,expires_at,state FROM sfss_v2.transfer
            WHERE id=%s FOR UPDATE''', (transfer_id,)).fetchone()
        if t is None or t[1] != locator[0]:
            raise ScanWorkerUnavailable('scan binding unavailable')
        channel = db.execute('''SELECT id,source_zone_id,destination_zone_id,enabled
            FROM sfss_v2.channel WHERE id=%s FOR SHARE''', (t[2],)).fetchone()
        grants = {r[0] for r in db.execute('''SELECT action FROM sfss_v2.channel_grant
            WHERE principal_id=%s AND channel_id=%s ORDER BY action FOR SHARE''', (t[1], t[2]))}
        policy = db.execute('''SELECT id,channel_id,required_scanners,approval_required,
            restrictions,ttl_seconds FROM sfss_v2.policy_version WHERE id=%s FOR SHARE''',
            (t[5],)).fetchone()
        upload = db.execute('''SELECT id,transfer_id,owner_id,source_zone_id,state,total_size
            FROM sfss_v2.upload_session WHERE transfer_id=%s ORDER BY id FOR SHARE''',
            (transfer_id,)).fetchall()
        artifact = db.execute('''SELECT id,transfer_id,sha256,size_bytes,isolation_ref,released_ref
            FROM sfss_v2.artifact WHERE transfer_id=%s FOR SHARE''', (transfer_id,)).fetchone()
        now = db.execute('SELECT clock_timestamp()').fetchone()[0]
        authorized = bool(principal and principal[1] and principal[2] in {'human', 'service'}
            and zones.get(t[3]) and zones.get(t[4]) and channel and channel[3]
            and channel[:3] == (t[2], t[3], t[4])
            and {'send', 'receive'} <= grants and now < t[8])
        bound = bool(policy and policy[:2] == (t[5], t[2]) and len(upload) == 1
            and upload[0][1:] == (t[0], t[1], t[3], 'completed', t[7])
            and artifact and artifact[1:4] == (t[0], t[6], t[7])
            and isinstance(artifact[4], str) and artifact[4].startswith('quarantine/')
            and artifact[5] is None)
        return (t[:-1], artifact, upload, policy), t[-1], authorized, bound

    @staticmethod
    def _state(db, transfer_id, state):
        db.execute('''UPDATE sfss_v2.transfer SET state=%s,revision=revision+1,
            updated_at=clock_timestamp() WHERE id=%s''', (state, transfer_id))

    def _begin(self, lease):
        with self.connect() as db, db.transaction():
            self._guard(db, lease, lock=True)
            snapshot, state, authorized, bound = self._load(db, lease.transfer_id)
            if state not in {'pending_scan', 'scanning'}:
                raise ScanWorkerUnavailable('transfer is not scan eligible')
            self._guard(db, lease)
            self._state(db, lease.transfer_id, 'scanning')
            self._audit(db, lease.transfer_id, 'scan.started', 'success')
            self._guard(db, lease)
            return snapshot, authorized and bound

    def _renew(self, lease):
        if not self.jobs.renew(lease):
            raise LeaseLost('scan lease is no longer valid')

    def _hash(self, snapshot, expected_identity=None):
        t, artifact, _, _ = snapshot
        with self.storage.open_read(artifact[4]) as stream:
            before = _identity(stream)
            if expected_identity is not None and before != expected_identity:
                raise _IntegrityError()
            digest, size = hashlib.sha256(), 0
            while True:
                block = stream.read(1024 * 1024)
                if not block:
                    break
                size += len(block)
                digest.update(block)
                if size > t[7]:
                    raise _IntegrityError()
            if (_identity(stream) != before or size != t[7] or size != artifact[3]
                    or digest.hexdigest() != t[6] or digest.hexdigest() != artifact[2]):
                raise _IntegrityError()
            return before

    def _scan(self, lease, snapshot):
        """No evidence leaves this method unless both full hash passes succeed."""
        identity = self._hash(snapshot)
        self._renew(lease)
        required = snapshot[3][2]
        if (not required or any(not isinstance(s, str) or not 1 <= len(s) <= 255
                                or not s.strip() for s in required)):
            raise _ExecutionError()
        results, error = [], False
        for name in sorted(set(required)):
            self._renew(lease)
            adapter = self.scanners.get(name)
            if not callable(adapter):
                error = True
                continue
            try:
                with self.storage.open_read(snapshot[1][4]) as stream:
                    if _identity(stream) != identity:
                        raise _IntegrityError()
                    result = adapter(stream)  # Read-only fd. Adapter MUST bound its own runtime.
                    if _identity(stream) != identity:
                        raise _IntegrityError()
                if (not isinstance(result, ScanOutcome) or result.scanner != name
                        or not isinstance(result.rule_version, str)
                        or not 1 <= len(result.rule_version) <= 255
                        or not result.rule_version.strip() or '\x00' in result.rule_version
                        or result.outcome not in {'passed', 'failed', 'error'}):
                    error = True
                elif result.outcome == 'error':
                    error = True
                else:
                    results.append(result)
            except _IntegrityError:
                raise
            except Exception:
                error = True
            self._renew(lease)  # Never resurrect an expired callback's lease.
        self._hash(snapshot, identity)
        self._renew(lease)
        # A trustworthy explicit failure is terminal even if another adapter errored.
        if any(r.outcome == 'failed' for r in results):
            return results
        if error:
            raise _ExecutionError()
        return results

    def _publish(self, lease, snapshot, results, *, quarantine=False):
        result_state = None

        def publish(db):
            nonlocal result_state
            self._guard(db, lease)
            current, state, authorized, bound = self._load(db, lease.transfer_id)
            if state not in {'pending_scan', 'scanning'}:
                raise ScanWorkerUnavailable('transfer is not scan eligible')
            unchanged = current == snapshot
            trusted = unchanged and bound and results is not None
            if trusted:
                for outcome in results:
                    # Never overwrite an earlier result under the evidence unique key.
                    db.execute('''INSERT INTO sfss_v2.scan_evidence
                        (id,transfer_id,artifact_id,sha256,scanner,policy_id,rule_version,
                         outcome,integrity_verified) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,true)''',
                        (str(uuid.uuid4()), lease.transfer_id, current[1][0], current[0][6],
                         outcome.scanner, current[0][5], outcome.rule_version, outcome.outcome))
            if (quarantine or not unchanged or not authorized or not bound or not trusted
                    or any(r.outcome == 'failed' for r in results)):
                result_state = 'quarantined'
            else:
                kind = 'approval' if current[3][3] else 'release'
                result_state = 'pending_' + kind
                PostgresJobs.enqueue(db, transfer_id=lease.transfer_id, kind=kind,
                    idempotency_key='transfer:' + lease.transfer_id + ':' + kind)
            self._state(db, lease.transfer_id, result_state)
            self._audit(db, lease.transfer_id, 'scan.completed', result_state)
            # PostgresJobs.complete performs a final clock/owner/generation check.

        self.jobs.complete(lease, publish)
        return result_state

    def _retry(self, lease, snapshot):
        with self.connect() as db, db.transaction():
            attempts, maximum = self._guard(db, lease, lock=True)
            current, state, authorized, bound = self._load(db, lease.transfer_id)
            if state not in {'pending_scan', 'scanning'}:
                raise ScanWorkerUnavailable('transfer is not scan eligible')
            terminal = attempts >= maximum or current != snapshot or not authorized or not bound
            state = 'quarantined' if terminal else 'pending_scan'
            self._guard(db, lease)
            self._state(db, lease.transfer_id, state)
            self._audit(db, lease.transfer_id, 'scan.execution_error', state)
            changed = db.execute('''UPDATE sfss_v2.job SET state=%s,
                available_at=clock_timestamp()+make_interval(secs=>%s),
                lease_owner=NULL,lease_until=NULL WHERE id=%s AND lease_owner=%s
                AND generation=%s AND state='running' AND lease_until>clock_timestamp()''',
                ('failed' if terminal else 'pending', self.retry_delay_seconds,
                 lease.id, lease.owner, lease.generation)).rowcount
            if changed != 1:
                raise LeaseLost('scan lease expired before retry')
            return state

    def _reconcile(self):
        # claim() already converts exhausted expired running jobs to failed.
        # Lock only failed jobs: never wait on an active worker while holding principal.
        with self.connect() as db, db.transaction():
            candidates = db.execute('''SELECT j.id,j.transfer_id FROM sfss_v2.job j
                JOIN sfss_v2.transfer t ON t.id=j.transfer_id
                WHERE j.kind='scan' AND j.state='failed'
                AND t.state IN ('pending_scan','scanning')
                ORDER BY j.id FOR UPDATE OF j SKIP LOCKED LIMIT 1''').fetchall()
            for _, transfer_id in candidates:
                _, state, _, _ = self._load(db, transfer_id)
                active = db.execute('''SELECT 1 FROM sfss_v2.job WHERE transfer_id=%s
                    AND kind='scan' AND state IN ('pending','running') LIMIT 1''',
                    (transfer_id,)).fetchone()
                if active or state not in {'pending_scan', 'scanning'}:
                    continue
                self._state(db, transfer_id, 'quarantined')
                self._audit(db, transfer_id, 'scan.exhausted_reconciled', 'quarantined')
                return 'quarantined'
        return None

    def run_once(self):
        """Return transfer state, 'lease_lost', or None; no resident worker/thread.

        Database errors raise a sanitized ScanWorkerUnavailable without ack.
        Caller scheduling is responsible for invoking this method again.
        """
        try:
            lease = self.jobs.claim('scan')
            if lease is None:
                return self._reconcile()
            snapshot, eligible = self._begin(lease)
            if not eligible:
                return self._publish(lease, snapshot, None, quarantine=True)
            try:
                results = self._scan(lease, snapshot)
            except LeaseLost:
                raise
            except _IntegrityError:
                return self._publish(lease, snapshot, None, quarantine=True)
            except Exception:
                return self._retry(lease, snapshot)
            return self._publish(lease, snapshot, results)
        except LeaseLost:
            return 'lease_lost'
        except Exception:
            raise ScanWorkerUnavailable('scan worker database operation unavailable') from None
