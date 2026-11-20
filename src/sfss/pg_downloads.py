"""Authorized released-object downloads; caller retains locks through ASGI start.

Local storage must be private to the service UID. Verification pins an open
file, but cannot protect against a privileged writer modifying that same inode.
"""
import hashlib
import logging
import math
import os
import re
import uuid
from urllib.parse import quote

import anyio
from starlette.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from . import zone_policy as policy
from .pg_approvals import approved_provenance
from .pg_transfers import AccessDenied, Repository, TransferError
from .pg_uploads import _request_id


logger = logging.getLogger(__name__)


class DownloadNotFound(TransferError):
    code = 'download_not_found'
    status = 404


class DownloadUnavailable(TransferError):
    code = 'download_unavailable'
    status = 503


def _identity(stream):
    info = os.fstat(stream.fileno())
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


class DownloadService:
    def __init__(self, connect, storage, *, start_timeout=10):
        if (isinstance(start_timeout, bool) or not isinstance(start_timeout, (int, float))
                or not math.isfinite(start_timeout) or start_timeout <= 0):
            raise ValueError('start timeout must be finite and positive')
        self.connect, self.storage = connect, storage
        self.start_timeout = start_timeout

    def _load(self, db, principal, identity, transfer_id):
        fresh, current, gateway, zones = Repository._context(db, principal, identity)
        row = db.execute('''SELECT id,owner_id,channel_id,source_zone_id,
            destination_zone_id,policy_id,sha256,state,expires_at,filename,size_bytes
            FROM sfss_v2.transfer WHERE id=%s FOR SHARE''', (transfer_id,)).fetchone()
        if not row or row[1] != fresh.id or row[4] != current:
            raise DownloadNotFound('download unavailable')
        channel = db.execute('''SELECT id,source_zone_id,destination_zone_id,enabled
            FROM sfss_v2.channel WHERE id=%s FOR SHARE''', (row[2],)).fetchone()
        if not channel:
            raise AccessDenied('download unavailable')
        grants = frozenset(r[0] for r in db.execute('''SELECT action FROM sfss_v2.channel_grant
            WHERE principal_id=%s AND channel_id=%s ORDER BY action FOR SHARE''',
            (fresh.id, channel[0])).fetchall())
        now = db.execute('SELECT clock_timestamp()').fetchone()[0]
        policy.authorize_download(principal=fresh, current_zone_id=current,
            channel=policy.Channel(*channel), grant=policy.ChannelGrant(fresh.id, channel[0], grants),
            source=zones[channel[1]], destination=zones[channel[2]],
            transfer=policy.Transfer(*row[:9]), now=now)
        blob = db.execute('''SELECT released_ref,sha256,size_bytes,id FROM sfss_v2.artifact
            WHERE transfer_id=%s FOR SHARE''', (transfer_id,)).fetchone()
        if (not blob or not isinstance(blob[0], str)
                or re.fullmatch(r'released/[0-9a-f-]{36}', blob[0]) is None
                or blob[1:3] != (row[6], row[10])):
            raise DownloadUnavailable('released content unavailable')
        version = db.execute("""SELECT required_scanners,approval_required FROM sfss_v2.policy_version
            WHERE id=%s AND channel_id=%s FOR SHARE""", (row[5], row[2])).fetchone()
        if (not version or not version[0]
                or any(not isinstance(name, str) or not 1 <= len(name) <= 255
                       or not name.strip() for name in version[0])):
            raise AccessDenied('release evidence unavailable')
        if version[1] and not approved_provenance(db, transfer_id=row[0], artifact_id=blob[3],
                sha256=row[6], source_zone_id=row[3], destination_zone_id=row[4],
                policy_id=row[5], owner_id=row[1]):
            raise AccessDenied('approval evidence unavailable')
        evidence = db.execute("""SELECT scanner,artifact_id,sha256,policy_id,
            rule_version,outcome,integrity_verified FROM sfss_v2.scan_evidence
            WHERE transfer_id=%s ORDER BY id FOR SHARE""", (transfer_id,)).fetchall()
        for name in set(version[0]):
            matching = [entry for entry in evidence if entry[0] == name]
            if not matching or any(entry[1:4] != (blob[3], row[6], row[5])
                    or not isinstance(entry[4], str) or not 1 <= len(entry[4]) <= 255
                    or not entry[4].strip() or entry[5:] != ('passed', True)
                    for entry in matching):
                raise AccessDenied('release evidence unavailable')
        return row, blob, (fresh.id, gateway, current)

    def _prepare(self, principal, identity, transfer_id):
        with self.connect() as db:
            row, blob, actor = self._load(db, principal, identity, transfer_id)
        stream = self.storage.open_read(blob[0])
        try:
            before = _identity(stream)
            digest, size = hashlib.sha256(), 0
            while block := stream.read(1024 * 1024):
                size += len(block)
                if size > blob[2]:
                    raise DownloadUnavailable('content integrity failed')
                digest.update(block)
            after = _identity(stream)
            if (size != blob[2] or digest.hexdigest() != blob[1]
                    or before != after):
                raise DownloadUnavailable('content integrity failed')
            stream.seek(0)
            return row, blob, stream, before
        except BaseException:
            stream.close()
            raise

    @staticmethod
    def _audit(db, actor, transfer_id, request_id, action, result):
        db.execute('''INSERT INTO sfss_v2.audit_event
            (id,request_id,actor_id,gateway_id,zone_id,transfer_id,action,result)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s)''',
            (str(uuid.uuid4()), request_id, *actor, transfer_id, action, result))

    def response(self, principal, identity, transfer_id, request_id):
        return DownloadResponse(self, principal, identity, transfer_id, _request_id(request_id))


class DownloadResponse(Response):
    """No body is emitted until the authorization audit commits after start."""
    def __init__(self, service, principal, identity, transfer_id, request_id):
        super().__init__(content=b'')
        self.args = service, principal, identity, transfer_id, request_id

    async def __call__(self, scope, receive, send):
        service, principal, identity, transfer_id, request_id = self.args
        stream = db = None
        started = committed = False
        actor = None
        result = 'interrupted'
        try:
            row, blob, stream, verified_identity = await run_in_threadpool(service._prepare, principal, identity, transfer_id)
            db = await run_in_threadpool(service.connect)
            current, current_blob, actor = await run_in_threadpool(
                service._load, db, principal, identity, transfer_id)
            if (current != row or current_blob != blob
                    or await run_in_threadpool(_identity, stream) != verified_identity):
                raise DownloadUnavailable('content changed')
            await run_in_threadpool(service._audit, db, actor, transfer_id,
                                    request_id, 'download.authorized', 'success')
            now = await run_in_threadpool(
                lambda: db.execute('SELECT clock_timestamp()').fetchone()[0])
            if now >= row[8]:
                raise AccessDenied('authorization expired')
            if await run_in_threadpool(_identity, stream) != verified_identity:
                raise DownloadUnavailable('content changed')
            headers = [(b'content-type', b'application/octet-stream'),
                       (b'x-content-type-options', b'nosniff'),
                       (b'content-length', str(blob[2]).encode()),
                       (b'content-disposition', ("attachment; filename=\"download\"; filename*=UTF-8''" +
                                                quote(row[9], safe='')).encode('ascii'))]
            # Mark BEFORE send: a failed send may already have transmitted headers.
            started = True
            with anyio.fail_after(service.start_timeout):
                await send({'type': 'http.response.start', 'status': 200, 'headers': headers})
            await run_in_threadpool(db.commit)
            committed = True
            await run_in_threadpool(db.close)
            db = None
            remaining = blob[2]
            while remaining:
                block = await run_in_threadpool(stream.read, min(256 * 1024, remaining))
                if (not block or len(block) > remaining
                        or await run_in_threadpool(_identity, stream) != verified_identity):
                    raise DownloadUnavailable('content changed')
                remaining -= len(block)
                await send({'type': 'http.response.body', 'body': block, 'more_body': True})
            if (await run_in_threadpool(stream.read, 1)
                    or await run_in_threadpool(_identity, stream) != verified_identity):
                raise DownloadUnavailable('content changed')
            await send({'type': 'http.response.body', 'body': b'', 'more_body': False})
            result = 'success'
        except Exception as exc:
            if started:
                raise DownloadUnavailable('download interrupted') from None
            status = (404 if isinstance(exc, DownloadNotFound) else
                      403 if isinstance(exc, (AccessDenied, policy.ZoneAccessDenied)) else 503)
            code = {404: 'download_not_found', 403: 'access_denied', 503: 'download_unavailable'}[status]
            message = {404: 'Object unavailable', 403: 'Access denied', 503: 'Service unavailable'}[status]
            await JSONResponse(status_code=status, content={'error': {
                'code': code, 'message': message},
                'request_id': request_id})(scope, receive, send)
        finally:
            # Cancellation must not leak a transaction, descriptor, or row lock.
            with anyio.CancelScope(shield=True):
                for resource in (db, stream):
                    if resource is not None:
                        try:
                            await run_in_threadpool(resource.close)
                        except Exception as exc:
                            logger.error('V2 download cleanup failure type=%s request_id=%s',
                                         type(exc).__name__, request_id)
                if committed:
                    def finish():
                        with service.connect() as audit_db:
                            service._audit(audit_db, actor, transfer_id, request_id,
                                           'download.completed' if result == 'success'
                                           else 'download.interrupted', result)
                    try:
                        await run_in_threadpool(finish)
                    except Exception as exc:
                        logger.error('V2 completion audit failure type=%s request_id=%s',
                                     type(exc).__name__, request_id)
                        # The committed authorization remains durable; completion is
                        # best effort after bytes have already left the process.
