"""PostgreSQL upload orchestration; storage is injected and never publishes files.

Unreferenced storage candidates are deliberately retained: even a commit error
does not prove that PostgreSQL failed to commit. Reference-aware GC is separate.
"""
from functools import wraps
import re
import uuid

from . import zone_policy as policy
from .pg_jobs import PostgresJobs
from .pg_transfers import AccessDenied, PART_SIZE, Repository, TransferError
from .v2_storage import StorageError, StorageIntegrityError, StoredBlob


class UploadInvalid(TransferError):
    code = 'invalid_upload_request'
    status = 422


class UploadNotFound(TransferError):
    code = 'upload_not_found'
    status = 404


class UploadConflict(TransferError):
    code = 'upload_conflict'
    status = 409


class UploadUnavailable(TransferError):
    code = 'upload_unavailable'
    status = 503


def _safe(operation):
    @wraps(operation)
    def call(*args, **kwargs):
        try:
            return operation(*args, **kwargs)
        except TransferError:
            raise
        except policy.ZoneAccessDenied:
            raise AccessDenied('zone authorization denied') from None
        except Exception:
            raise UploadUnavailable('upload service unavailable') from None
    return call


def _digest(value):
    if not isinstance(value, str) or re.fullmatch('[0-9a-f]{64}', value) is None:
        raise UploadInvalid('invalid SHA-256')


def _request_id(value):
    if value is None:
        return str(uuid.uuid4())
    try:
        valid = (isinstance(value, str) and len(value) == 36
                 and str(uuid.UUID(value)) == value.lower())
    except ValueError:
        valid = False
    if not valid:
        raise UploadInvalid('invalid request ID')
    return value


class UploadService:
    def __init__(self, connect, storage):
        self.connect = connect
        self.storage = storage

    @staticmethod
    def _load(db, principal, identity, upload_id):
        if not isinstance(upload_id, str) or not 1 <= len(upload_id) <= 255:
            raise UploadInvalid('invalid upload ID')
        fresh, source, gateway, zones = Repository._context(db, principal, identity)
        # All entry points lock transfer FIRST, upload SECOND. The subquery is
        # only a locator; every binding is checked again after both locks.
        t = db.execute('''SELECT t.id,t.owner_id,t.channel_id,t.source_zone_id,
            t.destination_zone_id,t.policy_id,t.state,t.sha256,t.size_bytes,t.expires_at
            FROM sfss_v2.transfer t WHERE t.id=(SELECT transfer_id
            FROM sfss_v2.upload_session WHERE id=%s) FOR UPDATE OF t''',
            (upload_id,)).fetchone()
        if not t:
            raise UploadNotFound('upload unavailable')
        u = db.execute('''SELECT id,transfer_id,owner_id,source_zone_id,state,
            total_size,part_size,part_count,expires_at FROM sfss_v2.upload_session
            WHERE id=%s FOR UPDATE''', (upload_id,)).fetchone()
        if not u:
            raise UploadNotFound('upload unavailable')
        channel = db.execute('''SELECT id,source_zone_id,destination_zone_id,enabled
            FROM sfss_v2.channel WHERE id=%s FOR SHARE''', (t[2],)).fetchone()
        if (not channel or t[1] != fresh.id or u[2] != fresh.id
                or u[1] != t[0] or u[3] != t[3] or t[3] != source
                or (t[2], t[3], t[4]) != channel[:3]):
            raise AccessDenied('upload binding denied')
        Repository._authorize(db, fresh, source, zones, channel, creating=True)
        # The transfer's immutable policy, NEVER the channel's new active policy.
        maximum, _ = Repository._policy(db, (*channel, t[5]))
        if (type(t[8]) is not int or not 0 < t[8] <= maximum
                or u[5] != t[8] or u[6] != PART_SIZE
                or u[7] != (u[5] - 1) // u[6] + 1):
            raise UploadConflict('upload plan unavailable')
        now = db.execute('SELECT clock_timestamp()').fetchone()[0]
        if now >= t[9] or now >= u[8]:
            raise UploadConflict('upload expired')
        return t, u, (fresh.id, gateway, source)

    @staticmethod
    def _plan(t, u):
        return (*t[:6], t[8], t[9], *u[:4], *u[5:])

    @staticmethod
    def _uploading(t, u):
        if t[6] != 'uploading' or u[4] != 'uploading' or t[7] is not None:
            raise UploadConflict('upload is not writable')

    @staticmethod
    def _parts(db, upload_id):
        return db.execute('''SELECT part_number,size_bytes,sha256,storage_ref
            FROM sfss_v2.upload_part WHERE upload_id=%s ORDER BY part_number
            FOR SHARE''', (upload_id,)).fetchall()

    @staticmethod
    def _part(row):
        return dict(zip(('part_number', 'size_bytes', 'sha256'), row[:3]))

    @staticmethod
    def _size(u, number):
        if type(number) is not int or not 1 <= number <= u[7]:
            raise UploadInvalid('invalid part number')
        return min(u[6], u[5] - (number - 1) * u[6])

    @staticmethod
    def _blob(blob, size, digest):
        if (type(blob.size_bytes) is not int or blob.size_bytes != size
                or blob.sha256 != digest or not isinstance(blob.ref, str)
                or not blob.ref or '\x00' in blob.ref):
            raise UploadInvalid('storage integrity verification failed')

    @staticmethod
    def _audit(db, actor, transfer_id, action, request_id):
        db.execute('''INSERT INTO sfss_v2.audit_event
            (id,request_id,actor_id,gateway_id,zone_id,transfer_id,action,result)
            VALUES (%s,%s,%s,%s,%s,%s,%s,'success')''',
            (str(uuid.uuid4()), request_id, *actor, transfer_id, action))

    @staticmethod
    def _result(t, u, digest, *, state=None):
        return dict(transfer_id=t[0], upload_id=u[0], state=t[6] if state is None else state,
                    sha256=digest, size_bytes=t[8])

    def _completed(self, db, t, u, digest):
        if u[4] != 'completed':
            return None
        if t[7] != digest:
            raise UploadConflict('completion digest conflicts')
        artifact = db.execute('''SELECT sha256,size_bytes FROM sfss_v2.artifact
            WHERE transfer_id=%s FOR SHARE''', (t[0],)).fetchone()
        if artifact != (digest, t[8]) or t[6] == 'uploading':
            raise UploadConflict('completed upload unavailable')
        return self._result(t, u, digest)

    @_safe
    def describe(self, principal, verified_certificate_identity, upload_id):
        with self.connect() as db, db.transaction():
            t, u, _ = self._load(db, principal, verified_certificate_identity, upload_id)
            metadata = Repository._metadata(db, t[0], u[0])
            metadata['parts'] = [self._part(p) for p in self._parts(db, u[0])]
            return metadata

    @_safe
    def put_part(self, principal, verified_certificate_identity, upload_id,
                 part_number, stream, size_bytes, expected_sha256, *, request_id=None):
        request_id = _request_id(request_id)
        _digest(expected_sha256)
        with self.connect() as db, db.transaction():
            t, u, _ = self._load(db, principal, verified_certificate_identity, upload_id)
            self._uploading(t, u)
            if type(size_bytes) is not int or size_bytes != self._size(u, part_number):
                raise UploadInvalid('part size does not match plan')
            plan = self._plan(t, u)
        try:
            blob = self.storage.write_part(stream, size_bytes=size_bytes,
                                           expected_sha256=expected_sha256)
        except StorageIntegrityError:
            raise UploadInvalid('part integrity verification failed') from None
        except StorageError:
            raise UploadUnavailable('upload storage unavailable') from None
        self._blob(blob, size_bytes, expected_sha256)
        with self.connect() as db, db.transaction():
            t, u, actor = self._load(db, principal, verified_certificate_identity, upload_id)
            self._uploading(t, u)
            if self._plan(t, u) != plan:
                raise UploadConflict('upload plan changed')
            previous = db.execute('''SELECT part_number,size_bytes,sha256
                FROM sfss_v2.upload_part WHERE upload_id=%s AND part_number=%s
                FOR UPDATE''', (upload_id, part_number)).fetchone()
            if previous:
                if previous[1:] != (size_bytes, expected_sha256):
                    raise UploadConflict('part already contains different content')
                return self._part(previous)
            db.execute('''INSERT INTO sfss_v2.upload_part
                (upload_id,part_number,size_bytes,sha256,storage_ref)
                VALUES (%s,%s,%s,%s,%s)''',
                (upload_id, part_number, size_bytes, expected_sha256, blob.ref))
            self._audit(db, actor, t[0], 'upload.part_stored', request_id)
            return self._part((part_number, size_bytes, expected_sha256))

    @_safe
    def complete(self, principal, verified_certificate_identity, upload_id,
                 expected_sha256, *, request_id=None):
        request_id = _request_id(request_id)
        _digest(expected_sha256)
        with self.connect() as db, db.transaction():
            t, u, _ = self._load(db, principal, verified_certificate_identity, upload_id)
            previous = self._completed(db, t, u, expected_sha256)
            if previous is not None:
                return previous
            self._uploading(t, u)
            parts = self._parts(db, upload_id)
            if (len(parts) != u[7] or any(p[0] != n or p[1] != self._size(u, n)
                    for n, p in enumerate(parts, 1))
                    or sum(p[1] for p in parts) != u[5]):
                raise UploadConflict('upload parts incomplete')
            for p in parts:
                _digest(p[2])
                if not p[3]:
                    raise UploadConflict('upload part unavailable')
            plan = self._plan(t, u)
            total = u[5]
        try:
            blob = self.storage.assemble(
                [StoredBlob(p[3], p[2], p[1]) for p in parts],
                total_size=total, expected_sha256=expected_sha256)
        except StorageIntegrityError:
            raise UploadInvalid('assembled integrity verification failed') from None
        except StorageError:
            raise UploadUnavailable('upload storage unavailable') from None
        self._blob(blob, total, expected_sha256)
        with self.connect() as db, db.transaction():
            t, u, actor = self._load(db, principal, verified_certificate_identity, upload_id)
            previous = self._completed(db, t, u, expected_sha256)
            if previous is not None:
                return previous
            self._uploading(t, u)
            if self._plan(t, u) != plan or self._parts(db, upload_id) != parts:
                raise UploadConflict('upload changed during assembly')
            db.execute('''UPDATE sfss_v2.transfer SET sha256=%s,state='pending_scan',
                revision=revision+1,updated_at=clock_timestamp() WHERE id=%s''',
                (expected_sha256, t[0]))
            db.execute('''INSERT INTO sfss_v2.artifact
                (id,transfer_id,sha256,size_bytes,isolation_ref) VALUES (%s,%s,%s,%s,%s)''',
                (str(uuid.uuid4()), t[0], expected_sha256, total, blob.ref))
            db.execute("UPDATE sfss_v2.upload_session SET state='completed' WHERE id=%s",
                       (upload_id,))
            PostgresJobs.enqueue(db, transfer_id=t[0], kind='scan',
                                 idempotency_key='transfer:' + t[0] + ':scan')
            self._audit(db, actor, t[0], 'upload.completed', request_id)
            return self._result(t, u, expected_sha256, state='pending_scan')
