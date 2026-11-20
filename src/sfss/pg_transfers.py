"""Metadata-only v2 creation repository; no HTTP, certificate verification or IO.

The trusted ingress MUST authenticate the certificate and the session/token before
calling this adapter. A browser-supplied identity string is never authentication.
Connections must be fresh psycopg connections, with default READ COMMITTED
isolation and tuple rows. No v1 SQLite data is automatically migrated.
"""
import hashlib
import json
import unicodedata
import uuid

from . import zone_policy as policy


class TransferError(Exception):
    """Safe public domain error; adapters may map code/status to HTTP later."""
    code = 'transfer_error'
    status = 400


class InvalidRequest(TransferError):
    code = 'invalid_request'


class AccessDenied(TransferError):
    code = 'access_denied'
    status = 403


class IdempotencyConflict(TransferError):
    code = 'idempotency_conflict'
    status = 409


class LimitExceeded(TransferError):
    code = 'limit_exceeded'
    status = 413


class PolicyUnavailable(TransferError):
    code = 'policy_unavailable'
    status = 503


class RepositoryUnavailable(TransferError):
    code = 'repository_unavailable'
    status = 503


PART_SIZE = 4 * 1024 * 1024


def _text(value, maximum):
    return (isinstance(value, str) and 1 <= len(value) <= maximum
            and not any(unicodedata.category(c).startswith('C') for c in value))


class Repository:
    def __init__(self, connect):
        self.connect = connect

    @staticmethod
    def _context(db, principal, identity):
        gateway = db.execute('''SELECT id,zone_id,certificate_identity,enabled
            FROM sfss_v2.gateway WHERE certificate_identity=%s FOR SHARE''',
            (identity,)).fetchone()
        if not gateway:
            raise AccessDenied('gateway unavailable')
        # Stable zone ordering prevents opposite-direction requests deadlocking.
        zones = {r[0]: policy.Zone(*r) for r in db.execute(
            'SELECT id,enabled FROM sfss_v2.zone ORDER BY id FOR SHARE').fetchall()}
        source = zones.get(gateway[1])
        if source is None:
            raise AccessDenied('source unavailable')
        current = policy.gateway_zone(verified_certificate_identity=identity,
                                      gateway=policy.Gateway(*gateway), zone=source)
        # Serializes this owner's creations, including concurrent idempotent retries.
        # Row locks also fence direct user disable/kind changes, not just this adapter.
        row = db.execute('''SELECT id,enabled,kind FROM sfss_v2.principal
            WHERE id=%s FOR UPDATE''', (principal.id,)).fetchone()
        if not row or not row[1] or row[2] != principal.kind:
            raise AccessDenied('principal unavailable')
        fresh = policy.Principal(row[0], principal.session_zone_id, row[1], row[2],
                                 principal.token_channel_ids, principal.token_actions)
        if fresh.session_zone_id != current:
            raise AccessDenied('source session mismatch')
        return fresh, current, gateway[0], zones

    @staticmethod
    def _authorize(db, principal, current, zones, row, *, creating=False):
        channel = policy.Channel(*row[:4])
        grants = frozenset(r[0] for r in db.execute('''SELECT action
            FROM sfss_v2.channel_grant WHERE principal_id=%s AND channel_id=%s
            ORDER BY action FOR SHARE''', (principal.id, channel.id)).fetchall())
        policy.authorize_send(principal=principal, current_zone_id=current,
            channel=channel, grant=policy.ChannelGrant(principal.id, channel.id, grants),
            source=zones[channel.source_zone_id], destination=zones[channel.destination_zone_id])
        # Receive is an owner grant, NOT an additional source service-token scope.
        if creating and not {'send', 'receive'}.issubset(grants):
            raise AccessDenied('owner requires send and receive grants')

    @staticmethod
    def _policy(db, row):
        value = db.execute('''SELECT restrictions,required_scanners,ttl_seconds
            FROM sfss_v2.policy_version WHERE id=%s AND channel_id=%s FOR SHARE''',
            (row[4], row[0])).fetchone()
        if not value:
            raise PolicyUnavailable('active policy unavailable')
        restrictions, scanners, ttl = value
        maximum = restrictions.get('max_bytes') if isinstance(restrictions, dict) else None
        if (type(maximum) is not int or maximum <= 0 or not scanners
                or any(not isinstance(s, str) or not s.strip() for s in scanners)):
            raise PolicyUnavailable('active policy is incomplete')
        return maximum, ttl

    def list_channels(self, principal: policy.Principal, verified_certificate_identity: str):
        try:
            with self.connect() as db, db.transaction():
                fresh, current, _, zones = self._context(db, principal, verified_certificate_identity)
                rows = db.execute('''SELECT id,source_zone_id,destination_zone_id,enabled,active_policy_id
                    FROM sfss_v2.channel WHERE source_zone_id=%s ORDER BY id FOR SHARE''',
                    (current,)).fetchall()
                result = []
                for row in rows:
                    try:
                        self._authorize(db, fresh, current, zones, row, creating=True)
                        maximum, _ = self._policy(db, row)
                    except (policy.ZoneAccessDenied, AccessDenied, PolicyUnavailable):
                        continue
                    result.append(dict(id=row[0], source_zone_id=row[1],
                        destination_zone_id=row[2], policy_id=row[4], max_bytes=maximum))
                return result
        except TransferError:
            raise
        except policy.ZoneAccessDenied:
            raise AccessDenied('zone authorization denied') from None
        except Exception:
            raise RepositoryUnavailable('transfer repository unavailable') from None

    def create_transfer(self, principal, verified_certificate_identity, destination_zone_id,
                        filename, size_bytes, purpose, idempotency_key, *, request_id=None):
        if request_id is None:
            request_id = str(uuid.uuid4())
        else:
            try:
                valid_request_id = (isinstance(request_id, str) and len(request_id) == 36
                                    and str(uuid.UUID(request_id)) == request_id.lower())
            except ValueError:
                valid_request_id = False
            if not valid_request_id:
                raise InvalidRequest('invalid request ID')
        if (not _text(destination_zone_id, 255) or not _text(filename, 255)
                or filename in {'.', '..'} or '/' in filename or '\\' in filename
                or type(size_bytes) is not int or not 0 < size_bytes <= 9223372036854775807
                or not _text(purpose, 1000) or not _text(idempotency_key, 200)):
            raise InvalidRequest('invalid transfer request')
        digest = hashlib.sha256(json.dumps(dict(destination_zone_id=destination_zone_id,
            filename=filename, size_bytes=size_bytes, purpose=purpose), sort_keys=True,
            separators=(',', ':'), ensure_ascii=True).encode('utf-8')).hexdigest()
        try:
            with self.connect() as db, db.transaction():
                fresh, source, gateway, zones = self._context(db, principal, verified_certificate_identity)
                row = db.execute('''SELECT id,source_zone_id,destination_zone_id,enabled,active_policy_id
                    FROM sfss_v2.channel WHERE source_zone_id=%s AND destination_zone_id=%s
                    FOR SHARE''', (source, destination_zone_id)).fetchone()
                if not row:
                    raise AccessDenied('channel unavailable')
                self._authorize(db, fresh, source, zones, row, creating=True)
                previous = db.execute('''SELECT request_sha256,transfer_id,upload_id
                    FROM sfss_v2.transfer_creation_key WHERE owner_id=%s AND source_zone_id=%s
                    AND operation='create_transfer' AND key=%s''',
                    (fresh.id, source, idempotency_key)).fetchone()
                if previous:
                    if previous[0] != digest:
                        raise IdempotencyConflict('key is bound to another request')
                    return self._metadata(db, previous[1], previous[2])
                maximum, ttl = self._policy(db, row)
                if size_bytes > maximum or (size_bytes - 1) // PART_SIZE + 1 > 2147483647:
                    raise LimitExceeded('file exceeds transfer limits')
                transfer, upload = str(uuid.uuid4()), str(uuid.uuid4())
                # One timestamp: transfer and upload have identical policy-derived expiry.
                now = db.execute('SELECT clock_timestamp()').fetchone()[0]
                db.execute('''INSERT INTO sfss_v2.transfer
                    (id,owner_id,channel_id,source_zone_id,destination_zone_id,policy_id,
                     state,filename,size_bytes,purpose,created_at,expires_at)
                    VALUES (%s,%s,%s,%s,%s,%s,'uploading',%s,%s,%s,%s,
                        %s + make_interval(secs=>%s))''',
                    (transfer, fresh.id, row[0], source, destination_zone_id, row[4],
                     filename, size_bytes, purpose, now, now, ttl))
                db.execute('''INSERT INTO sfss_v2.upload_session
                    (id,transfer_id,owner_id,source_zone_id,state,total_size,part_size,
                     part_count,created_at,expires_at)
                    SELECT %s,id,owner_id,source_zone_id,'uploading',size_bytes,%s,%s,created_at,expires_at
                    FROM sfss_v2.transfer WHERE id=%s''',
                    (upload, PART_SIZE, (size_bytes - 1) // PART_SIZE + 1, transfer))
                db.execute('''INSERT INTO sfss_v2.transfer_creation_key
                    (owner_id,source_zone_id,operation,key,request_sha256,transfer_id,upload_id)
                    VALUES (%s,%s,'create_transfer',%s,%s,%s,%s)''',
                    (fresh.id, source, idempotency_key, digest, transfer, upload))
                db.execute('''INSERT INTO sfss_v2.audit_event
                    (id,request_id,actor_id,gateway_id,zone_id,transfer_id,action,result)
                    VALUES (%s,%s,%s,%s,%s,%s,'transfer.created','success')''',
                    (str(uuid.uuid4()), request_id, fresh.id, gateway, source, transfer))
                return self._metadata(db, transfer, upload)
        except TransferError:
            raise
        except policy.ZoneAccessDenied:
            raise AccessDenied('zone authorization denied') from None
        except Exception:
            raise RepositoryUnavailable('transfer repository unavailable') from None

    @staticmethod
    def _metadata(db, transfer, upload):
        row = db.execute('''SELECT t.id,t.owner_id,t.channel_id,t.source_zone_id,
            t.destination_zone_id,t.policy_id,t.state,t.filename,t.size_bytes,t.purpose,
            t.expires_at,u.id,u.state,u.part_size,u.part_count,u.expires_at
            FROM sfss_v2.transfer t JOIN sfss_v2.upload_session u ON u.transfer_id=t.id
            WHERE t.id=%s AND u.id=%s''', (transfer, upload)).fetchone()
        if not row:
            raise RepositoryUnavailable('transfer metadata unavailable')
        return {'transfer': dict(zip(('id', 'owner_id', 'channel_id', 'source_zone_id',
            'destination_zone_id', 'policy_id', 'state', 'filename', 'size_bytes', 'purpose',
            'expires_at'), (*row[:10], row[10].isoformat()))),
            'upload': dict(id=row[11], state=row[12], part_size=row[13],
                           part_count=row[14], expires_at=row[15].isoformat())}
