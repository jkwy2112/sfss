"""V2 signed-relay decisions; internal registration is not a public API.

No enterprise submission, mTLS verification or production key loading lives here.
A trusted server resolver must identify the configured relay before callback().
"""
import hashlib
import hmac
import json
import re
import time
import uuid

from .approvals import relay_signature
from .pg_jobs import PostgresJobs
from .pg_scan_worker import ScanWorker
from .pg_transfers import TransferError


class ApprovalError(TransferError):
    code = 'approval_invalid'
    status = 400


class ApprovalUnauthorized(ApprovalError):
    code = 'approval_unauthorized'
    status = 401


class ApprovalDenied(ApprovalError):
    code = 'approval_denied'
    status = 403


class ApprovalConflict(ApprovalError):
    code = 'approval_conflict'
    status = 409


class ApprovalUnavailable(ApprovalError):
    code = 'approval_unavailable'
    status = 503


_SAFE = re.compile(r'[A-Za-z0-9._-]{1,128}\Z')


def scan_valid(t, artifact, policy, evidence):
    required = policy[2] if policy else []
    if not required or any(not isinstance(s, str) or not 1 <= len(s) <= 255
                           or not s.strip() for s in required):
        return False
    for scanner in set(required):
        rows = [r for r in evidence if r[4] == scanner]
        if not rows or any(r[1:4] != (t[0], artifact[0], t[6]) or r[5] != t[5]
                or not isinstance(r[6], str) or not 1 <= len(r[6]) <= 255
                or not r[6].strip() or '\x00' in r[6] or r[7:] != ('passed', True)
                for r in rows):
            return False
    return True


def approved_provenance(db, *, transfer_id, artifact_id, sha256, source_zone_id,
                        destination_zone_id, policy_id, owner_id):
    """Read a fully joined immutable approved receipt, or fail closed.

    Runtime DB privileges protect receipt insertion; this does not authenticate
    arbitrary rows written by a database administrator with bypass privileges.
    """
    if db.execute("SELECT to_regclass('sfss_v2.approval_receipt')").fetchone()[0] is None:
        return None
    rows = db.execute('''SELECT q.id,q.relay_id,q.external_id,q.expected_revision,
        r.id,r.event_id,r.payload_hash,a.id,a.approver_id,a.revision
        FROM sfss_v2.approval_request q JOIN sfss_v2.approval_receipt r ON r.request_id=q.id
        JOIN sfss_v2.approval a ON a.id=r.approval_id
        WHERE q.transfer_id=%s AND q.artifact_id=%s AND q.sha256=%s
        AND q.source_zone_id=%s AND q.destination_zone_id=%s AND q.policy_id=%s
        AND r.relay_id=q.relay_id AND a.transfer_id=q.transfer_id AND a.sha256=q.sha256
        AND a.destination_zone_id=q.destination_zone_id AND a.policy_id=q.policy_id
        AND a.approver_id<>%s AND a.decision='approved' AND a.revision=1
        ORDER BY q.id FOR SHARE OF q,r,a''',
        (transfer_id, artifact_id, sha256, source_zone_id, destination_zone_id, policy_id,
         owner_id)).fetchall()
    return tuple(rows) if len(rows) == 1 else None


class ApprovalService:
    MAX_BODY = 16384

    def __init__(self, connect, *, relay_id=None, callback_key=None, max_skew_seconds=300):
        if type(max_skew_seconds) is not int or not 30 <= max_skew_seconds <= 900:
            raise ValueError('approval skew must be 30..900 seconds')
        self.connect, self.relay_id, self.callback_key = connect, relay_id, callback_key
        self.max_skew_seconds = max_skew_seconds

    def configured(self):
        return (isinstance(self.relay_id, str) and _SAFE.fullmatch(self.relay_id)
                and isinstance(self.callback_key, str) and len(self.callback_key) >= 32)

    def _require_config(self, relay_id=None):
        if not self.configured():
            raise ApprovalUnavailable('approval relay unavailable')
        if relay_id is not None and relay_id != self.relay_id:
            raise ApprovalUnauthorized('untrusted approval relay')

    @staticmethod
    def _load(db, transfer_id, approver_subject=None):
        locator = db.execute('SELECT owner_id FROM sfss_v2.transfer WHERE id=%s',
                             (transfer_id,)).fetchone()
        if not locator:
            raise ApprovalDenied('approval unavailable')
        actor = None
        if approver_subject is not None:
            actor = db.execute("SELECT id FROM sfss_v2.principal WHERE kind='human' "
                               'AND external_subject=%s', (approver_subject,)).fetchone()
            if not actor:
                raise ApprovalDenied('approver unavailable')
        # Acquire all principals in a consistent order before using the shared
        # owner loader, preventing A-approves-B / B-approves-A deadlocks.
        db.execute('SELECT id FROM sfss_v2.zone ORDER BY id FOR SHARE').fetchall()
        ids = sorted(set([locator[0]] + ([actor[0]] if actor else [])))
        principals = {row[0]: row for row in db.execute('''SELECT id,kind,enabled,external_subject
            FROM sfss_v2.principal WHERE id=ANY(%s) ORDER BY id FOR UPDATE''', (ids,))}
        base, state, authorized, bound = ScanWorker._load(db, transfer_id)
        t, artifact, _, policy = base
        evidence = db.execute('''SELECT id,transfer_id,artifact_id,sha256,scanner,policy_id,
            rule_version,outcome,integrity_verified FROM sfss_v2.scan_evidence
            WHERE transfer_id=%s ORDER BY id FOR SHARE''', (transfer_id,)).fetchall()
        revision = db.execute('SELECT revision FROM sfss_v2.transfer WHERE id=%s',
                              (transfer_id,)).fetchone()[0]
        # Exact signed retries remain idempotent after the separately authorized
        # release; the shared scan loader intentionally excludes released blobs.
        if not bound and state == 'released':
            upload = base[2]
            bound = bool(policy and policy[:2] == (t[5], t[2]) and len(upload) == 1
                and upload[0][1:] == (t[0], t[1], t[3], 'completed', t[7])
                and artifact and artifact[1:4] == (t[0], t[6], t[7])
                and isinstance(artifact[4], str) and artifact[4].startswith('quarantine/')
                and isinstance(artifact[5], str) and artifact[5].startswith('released/'))
        if not authorized or not bound or not policy[3] or not scan_valid(t, artifact, policy, evidence):
            raise ApprovalDenied('approval prerequisites unavailable')
        if actor:
            fresh = principals.get(actor[0])
            grant = db.execute("SELECT 1 FROM sfss_v2.channel_grant WHERE principal_id=%s "
                               "AND channel_id=%s AND action='approve' FOR SHARE",
                               (actor[0], t[2])).fetchone()
            if (not fresh or fresh[1:3] != ('human', True) or fresh[3] != approver_subject
                    or actor[0] == t[1] or not grant):
                raise ApprovalDenied('approver unavailable')
        if db.execute('SELECT clock_timestamp()').fetchone()[0] >= t[8]:
            raise ApprovalDenied('approval expired')
        return base, state, revision, actor[0] if actor else None

    def register_request(self, transfer_id, external_approval_id, *, request_id=None):
        """Trusted internal submission adapter only; never expose to browsers.

        Caller must have already authenticated its enterprise relay integration.
        No network submission is performed or implied by this method.
        """
        self._require_config()
        if not isinstance(external_approval_id, str) or not _SAFE.fullmatch(external_approval_id):
            raise ApprovalError('invalid enterprise approval id')
        try:
            with self.connect() as db, db.transaction():
                key = int.from_bytes(hashlib.sha256(
                    f'approval:{self.relay_id}:registration:{external_approval_id}'.encode()).digest()[:8],
                    'big', signed=True)
                db.execute('SELECT pg_advisory_xact_lock(%s)', (key,))
                base, state, revision, _ = self._load(db, transfer_id)
                if state != 'pending_approval':
                    raise ApprovalConflict('approval is not pending')
                t, artifact, _, _ = base
                previous = db.execute('''SELECT id,relay_id,external_id,expected_revision
                    FROM sfss_v2.approval_request WHERE transfer_id=%s FOR SHARE''',
                    (transfer_id,)).fetchone()
                if db.execute('SELECT clock_timestamp()').fetchone()[0] >= t[8]:
                    raise ApprovalDenied('approval expired')
                if previous:
                    if previous[1:3] != (self.relay_id, external_approval_id):
                        raise ApprovalConflict('approval request conflicts')
                    return {'request_id': previous[0], 'expected_revision': previous[3]}
                if db.execute('''SELECT 1 FROM sfss_v2.approval_request
                        WHERE relay_id=%s AND external_id=%s''',
                        (self.relay_id, external_approval_id)).fetchone():
                    raise ApprovalConflict('approval request conflicts')
                identifier = str(uuid.uuid4())
                db.execute('''INSERT INTO sfss_v2.approval_request
                    (id,relay_id,external_id,transfer_id,artifact_id,sha256,source_zone_id,
                     destination_zone_id,policy_id,expected_revision)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)''',
                    (identifier, self.relay_id, external_approval_id, t[0], artifact[0], t[6],
                     t[3], t[4], t[5], revision))
                self._audit(db, t[0], 'approval.request_registered', 'success', request_id)
                return {'request_id': identifier, 'expected_revision': revision}
        except ApprovalError:
            raise
        except Exception:
            raise ApprovalUnavailable('approval registration unavailable') from None

    @staticmethod
    def _audit(db, transfer_id, action, result, request_id):
        db.execute('''INSERT INTO sfss_v2.audit_event(id,request_id,transfer_id,action,result)
            VALUES (%s,%s,%s,%s,%s)''',
            (str(uuid.uuid4()), request_id or str(uuid.uuid4()), transfer_id, action, result))

    def _verify(self, relay_id, body, timestamp, nonce, signature):
        self._require_config()
        if relay_id != self.relay_id:
            raise ApprovalUnauthorized('untrusted approval relay')
        if (not isinstance(body, bytes) or len(body) > self.MAX_BODY
                or not isinstance(timestamp, str) or re.fullmatch(r'[0-9]{1,12}', timestamp) is None
                or abs(int(time.time()) - int(timestamp)) > self.max_skew_seconds
                or not isinstance(nonce, str) or not _SAFE.fullmatch(nonce)
                or not isinstance(signature, str) or re.fullmatch(r'[0-9a-f]{64}', signature) is None
                or not hmac.compare_digest(signature, relay_signature(self.callback_key, timestamp, nonce, body))):
            raise ApprovalUnauthorized('invalid approval signature')
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('duplicate key')
                result[key] = value
            return result
        try:
            event = json.loads(body, object_pairs_hook=unique)
        except Exception:
            raise ApprovalError('invalid approval payload') from None
        fields = {'event_id', 'request_id', 'approval_id', 'transfer_id', 'sha256', 'source_zone_id',
                  'destination_zone_id', 'policy_id', 'expected_revision', 'approver_subject',
                  'decision', 'comment'}
        if not isinstance(event, dict) or set(event) != fields:
            raise ApprovalError('invalid approval fields')
        if (any(not isinstance(event[k], str) or not 1 <= len(event[k]) <= 255
                or any(ord(ch) < 32 for ch in event[k])
                for k in fields - {'expected_revision', 'comment'})
                or not _SAFE.fullmatch(event['event_id']) or not _SAFE.fullmatch(event['approval_id'])
                or re.fullmatch(r'[0-9a-f]{64}', event['sha256']) is None
                or type(event['expected_revision']) is not int or event['expected_revision'] < 1
                or event['decision'] not in {'approved', 'rejected'}
                or not isinstance(event['comment'], str) or len(event['comment']) > 1000
                or '\x00' in event['comment']):
            raise ApprovalError('invalid approval values')
        return event

    def callback(self, *, verified_relay_id, body, timestamp, nonce, signature, request_id=None):
        event = self._verify(verified_relay_id, body, timestamp, nonce, signature)
        payload_hash = hashlib.sha256(body).hexdigest()
        try:
            with self.connect() as db, db.transaction():
                # Stable transaction advisory locks serialize replay keys across
                # different transfers before acquiring business row locks.
                keys = [f'approval:{self.relay_id}:event:{event["event_id"]}',
                        f'approval:{self.relay_id}:nonce:{nonce}']
                locks = sorted({int.from_bytes(hashlib.sha256(key.encode()).digest()[:8],
                                               'big', signed=True) for key in keys})
                for key in locks:
                    db.execute('SELECT pg_advisory_xact_lock(%s)', (key,))
                approval_job = db.execute('''SELECT id,state FROM sfss_v2.job
                    WHERE transfer_id=%s AND kind='approval' ORDER BY id FOR UPDATE''',
                    (event['transfer_id'],)).fetchall()
                base, state, revision, actor = self._load(db, event['transfer_id'], event['approver_subject'])
                t, artifact, _, _ = base
                q = db.execute('''SELECT id,relay_id,external_id,transfer_id,artifact_id,sha256,
                    source_zone_id,destination_zone_id,policy_id,expected_revision
                    FROM sfss_v2.approval_request WHERE id=%s FOR UPDATE''', (event['request_id'],)).fetchone()
                expected = (event['request_id'], self.relay_id, event['approval_id'], t[0], artifact[0],
                            t[6], t[3], t[4], t[5], event['expected_revision'])
                if q != expected or (event['sha256'], event['source_zone_id'], event['destination_zone_id'],
                        event['policy_id']) != (t[6], t[3], t[4], t[5]):
                    raise ApprovalConflict('approval binding conflicts')
                seen_nonce = db.execute('''SELECT payload_hash,receipt_id FROM sfss_v2.approval_nonce
                    WHERE relay_id=%s AND nonce=%s FOR SHARE''', (self.relay_id, nonce)).fetchone()
                receipt = db.execute('''SELECT r.id,r.payload_hash,a.decision FROM sfss_v2.approval_receipt r
                    JOIN sfss_v2.approval a ON a.id=r.approval_id
                    WHERE r.relay_id=%s AND r.event_id=%s FOR SHARE OF r,a''',
                    (self.relay_id, event['event_id'])).fetchone()
                if seen_nonce and seen_nonce[0] != payload_hash:
                    raise ApprovalConflict('approval nonce conflicts')
                if receipt:
                    if receipt[1] != payload_hash:
                        raise ApprovalConflict('approval event conflicts')
                    if seen_nonce and seen_nonce[1] != receipt[0]:
                        raise ApprovalConflict('approval nonce conflicts')
                    if not seen_nonce:
                        db.execute('INSERT INTO sfss_v2.approval_nonce VALUES (%s,%s,%s,%s)',
                                   (self.relay_id, nonce, payload_hash, receipt[0]))
                    return {'status': 'duplicate', 'transfer_id': t[0], 'decision': receipt[2]}
                if (seen_nonce or state != 'pending_approval' or revision != q[9]
                        or len(approval_job) != 1 or approval_job[0][1] != 'pending'):
                    raise ApprovalConflict('approval decision conflicts')
                if db.execute('SELECT 1 FROM sfss_v2.approval WHERE transfer_id=%s FOR SHARE', (t[0],)).fetchone():
                    raise ApprovalConflict('approval already decided')
                approval_id, receipt_id = str(uuid.uuid4()), str(uuid.uuid4())
                db.execute('''INSERT INTO sfss_v2.approval
                    (id,transfer_id,sha256,destination_zone_id,policy_id,approver_id,decision,revision,comment)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,1,%s)''',
                    (approval_id, t[0], t[6], t[4], t[5], actor, event['decision'], event['comment']))
                db.execute('''INSERT INTO sfss_v2.approval_receipt
                    (id,request_id,relay_id,event_id,payload_hash,approval_id,approver_subject)
                    VALUES (%s,%s,%s,%s,%s,%s,%s)''',
                    (receipt_id, q[0], self.relay_id, event['event_id'], payload_hash, approval_id, event['approver_subject']))
                db.execute('INSERT INTO sfss_v2.approval_nonce VALUES (%s,%s,%s,%s)',
                           (self.relay_id, nonce, payload_hash, receipt_id))
                if event['decision'] == 'approved':
                    PostgresJobs.enqueue(db, transfer_id=t[0], kind='release',
                        idempotency_key='transfer:' + t[0] + ':release')
                # Check expiry after every evidence/provenance lock before mutation.
                if db.execute('SELECT clock_timestamp()').fetchone()[0] >= t[8]:
                    raise ApprovalDenied('approval expired')
                db.execute("UPDATE sfss_v2.job SET state='succeeded' WHERE id=%s", (approval_job[0][0],))
                ScanWorker._state(db, t[0], 'pending_release' if event['decision'] == 'approved' else 'rejected')
                self._audit(db, t[0], 'approval.decided', event['decision'], request_id)
                return {'status': 'processed', 'transfer_id': t[0], 'decision': event['decision']}
        except ApprovalError:
            raise
        except Exception:
            raise ApprovalUnavailable('approval callback unavailable') from None
