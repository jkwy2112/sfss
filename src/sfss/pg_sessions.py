"""PostgreSQL human sessions, deliberately not connected to HTTP or passwords.

Only a trusted server-side AD/OIDC adapter, AFTER verifying authentication and
mapping the external subject to a local principal, may call
``issue_authenticated_human``. Never pass a browser's self-reported principal
ID into that method. This module DOES NOT implement AD/OIDC authentication,
certificate verification, cookies, CSRF protection, or service tokens. Scoped
service-token issuance/verification remains an explicit implementation gap.

``connect`` must return a fresh psycopg-compatible connection with tuple rows;
connections are owned, committed/rolled back, and closed here. No driver is
imported or added as a runtime dependency. Apply migrations 001 and 003 first.
Certificate identities and backend names must come from trusted server context,
never browser headers. All public operation failures are sanitized domain errors.
"""

from contextlib import contextmanager
import hashlib
import json
import re
import secrets
import uuid

from .zone_policy import Principal, ZoneAccessDenied


class SessionError(ZoneAccessDenied):
    """Invalid/unavailable session or session store; contains no DB diagnostics."""


class PostgresSessions:
    def __init__(self, connect, ttl_seconds=3600, idle_seconds=900,
                 max_sessions_per_user=8):
        for value in (ttl_seconds, idle_seconds, max_sessions_per_user):
            if type(value) is not int or not 0 < value <= 2147483647:
                raise ValueError('session limits must be positive PostgreSQL integers')
        self.connect = connect
        self.ttl_seconds = ttl_seconds
        self.idle_seconds = idle_seconds
        self.max_sessions_per_user = max_sessions_per_user

    @contextmanager
    def _transaction(self):
        try:
            with self.connect() as connection:
                with connection.transaction():
                    with connection.cursor() as cursor:
                        yield cursor
        except Exception:
            raise SessionError('human session unavailable') from None

    @staticmethod
    def _require(value):
        if not value:
            raise SessionError('human session unavailable')

    @staticmethod
    def _text(value):
        return isinstance(value, str) and bool(value.strip())

    def _digest(self, token):
        self._require(isinstance(token, str)
                      and re.fullmatch(r'[A-Za-z0-9_-]{43}', token))
        return hashlib.sha256(token.encode('ascii')).hexdigest()

    def _principal(self, cursor, principal_id, *, exclusive=False):
        self._require(self._text(principal_id))
        cursor.execute(
            'SELECT id, enabled, kind FROM sfss_v2.principal WHERE id = %s '
            + ('FOR UPDATE' if exclusive else 'FOR SHARE'), (principal_id,))
        row = cursor.fetchone()
        self._require(row and row[1] and row[2] == 'human')

    def _gateway(self, cursor, identity, backend):
        self._require(self._text(identity) and self._text(backend))
        cursor.execute('''
            SELECT g.id, z.id FROM sfss_v2.gateway g
            JOIN sfss_v2.zone z ON z.id = g.zone_id
            WHERE g.certificate_identity = %s AND g.enabled AND z.enabled
            FOR SHARE OF g, z
        ''', (identity,))
        row = cursor.fetchone()
        self._require(row)
        return row

    @staticmethod
    def _audit(cursor, *, actor_id, action, gateway_id=None, zone_id=None,
               target_principal_id=None):
        # Never log token material, token hashes, or caller-controlled details.
        details = ({} if target_principal_id is None else
                   {'target_principal_id': target_principal_id})
        cursor.execute('''
            INSERT INTO sfss_v2.audit_event
                (id, request_id, actor_id, gateway_id, zone_id, action, result, details)
            VALUES (%s, %s, %s, %s, %s, %s, 'success', %s::jsonb)
        ''', (str(uuid.uuid4()), str(uuid.uuid4()), actor_id,
              gateway_id, zone_id, action, json.dumps(details)))

    def ensure_human_principal(self, *, external_subject: str, display_name: str) -> str:
        """JIT 供给：按 (kind='human', external_subject) 查找或创建 principal。

        只允许身份适配器在真实口令验证之后调用。已存在但停用的主体拒绝
        登录（fail closed），不自动重新启用。
        """
        subject = external_subject if isinstance(external_subject, str) else ""
        name = display_name if isinstance(display_name, str) else ""
        subject = subject.strip()
        name = name.strip() or subject
        if not 1 <= len(subject) <= 255 or not 1 <= len(name) <= 255:
            raise SessionError('principal subject is invalid')
        with self._transaction() as cursor:
            cursor.execute("SELECT id, enabled FROM sfss_v2.principal "
                           "WHERE kind='human' AND external_subject=%s", (subject,))
            row = cursor.fetchone()
            if row:
                if not row[1]:
                    raise SessionError('principal is disabled')
                return row[0]
            principal_id = str(uuid.uuid4())
            cursor.execute("INSERT INTO sfss_v2.principal(id, kind, external_subject, display_name) "
                           "VALUES(%s, 'human', %s, %s)", (principal_id, subject, name))
            self._audit(cursor, actor_id=principal_id, action='principal.provision')
            return principal_id

    def issue_authenticated_human(self, *, principal_id,
                                  verified_certificate_identity, auth_backend):
        """Issue after trusted AD/OIDC verification; NEVER trust browser principal IDs.

        Returns the raw bearer secret once. The caller must deliver it securely.
        The limit is per principal across all zones/backends; oldest live sessions
        are revoked under a principal row lock. Expired/idle sessions do not count.
        """
        with self._transaction() as cursor:
            self._principal(cursor, principal_id, exclusive=True)
            gateway_id, zone_id = self._gateway(
                cursor, verified_certificate_identity, auth_backend)
            cursor.execute('SELECT clock_timestamp()')
            now = cursor.fetchone()[0]
            cursor.execute('''
                SELECT token_hash FROM sfss_v2.human_session
                WHERE principal_id = %s AND revoked_at IS NULL
                    AND expires_at > %s
                    AND last_seen_at + idle_seconds * interval '1 second' > %s
                ORDER BY issued_at, token_hash FOR UPDATE
            ''', (principal_id, now, now))
            live = cursor.fetchall()
            for (digest,) in live[:max(0, len(live) - self.max_sessions_per_user + 1)]:
                cursor.execute('''UPDATE sfss_v2.human_session
                    SET revoked_at = %s WHERE token_hash = %s''', (now, digest))
                self._audit(cursor, actor_id=principal_id,
                            action='human_session.evict', gateway_id=gateway_id,
                            zone_id=zone_id)
            token = secrets.token_urlsafe(32)
            digest = self._digest(token)
            cursor.execute('''
                INSERT INTO sfss_v2.human_session
                    (token_hash, principal_id, zone_id, auth_backend, issued_at,
                     expires_at, last_seen_at, idle_seconds)
                VALUES (%s, %s, %s, %s, %s,
                        %s + %s * interval '1 second', %s, %s)
            ''', (digest, principal_id, zone_id, auth_backend, now, now,
                  self.ttl_seconds, now, self.idle_seconds))
            self._audit(cursor, actor_id=principal_id,
                        action='human_session.issue', gateway_id=gateway_id,
                        zone_id=zone_id)
        return token

    def _bound_session(self, cursor, token, identity, backend):
        digest = self._digest(token)
        cursor.execute('SELECT principal_id FROM sfss_v2.human_session '
                       'WHERE token_hash = %s', (digest,))
        row = cursor.fetchone()
        self._require(row)
        principal_id = row[0]
        # Common lock order: principal, gateway/zone, session. In particular,
        # revoke_user/issuance cannot deadlock authentication by reversing it.
        self._principal(cursor, principal_id)
        gateway_id, zone_id = self._gateway(cursor, identity, backend)
        cursor.execute('''
            SELECT zone_id, auth_backend, revoked_at FROM sfss_v2.human_session
            WHERE token_hash = %s FOR UPDATE
        ''', (digest,))
        row = cursor.fetchone()
        self._require(row and row[0] == zone_id and row[1] == backend)
        return digest, principal_id, gateway_id, zone_id, row[2]

    def authenticate_human(self, *, token, verified_certificate_identity,
                           auth_backend):
        """Check current bindings/state and atomically refresh idle time.

        A different enabled gateway in the SAME zone is accepted. Cross-zone or
        backend mismatch rolls back without refreshing or revoking the session.
        Returned Principal is a request snapshot, not a reusable authorization.
        """
        with self._transaction() as cursor:
            digest, principal_id, _, zone_id, revoked = self._bound_session(
                cursor, token, verified_certificate_identity, auth_backend)
            self._require(revoked is None)
            cursor.execute('SELECT clock_timestamp()')
            now = cursor.fetchone()[0]
            cursor.execute('''
                UPDATE sfss_v2.human_session SET last_seen_at = %s
                WHERE token_hash = %s AND revoked_at IS NULL AND expires_at > %s
                    AND last_seen_at + idle_seconds * interval '1 second' > %s
                RETURNING principal_id
            ''', (now, digest, now, now))
            self._require(cursor.fetchone())
        return Principal(id=principal_id, session_zone_id=zone_id)

    def revoke(self, token, *, verified_certificate_identity, auth_backend):
        """Logout in the bound zone/backend; idempotent, even after TTL/idle expiry.

        Invalid or foreign-context tokens fail without altering any session.
        Returns whether this call newly revoked a session.
        """
        with self._transaction() as cursor:
            digest, principal_id, gateway_id, zone_id, revoked = self._bound_session(
                cursor, token, verified_certificate_identity, auth_backend)
            if revoked is not None:
                return False
            cursor.execute('''UPDATE sfss_v2.human_session
                SET revoked_at = clock_timestamp() WHERE token_hash = %s''', (digest,))
            self._audit(cursor, actor_id=principal_id,
                        action='human_session.revoke', gateway_id=gateway_id,
                        zone_id=zone_id)
        return True

    def revoke_user(self, principal_id, *, actor_id=None):
        """Trusted ADMIN/server lifecycle API, not a browser-authorized operation.

        The caller must independently authorize this action; actor existence is
        NOT a management permission check. None explicitly denotes a system
        lifecycle call; otherwise actor_id must identify an enabled principal.
        Audit actor_id is the actual actor (or NULL), with the separate target
        recorded in fixed details. This never changes principal permissions.
        Revokes all zones and backends, including expired sessions, even for a
        disabled target. Both principal rows are locked in ID order to avoid
        deadlocks and keep the actor's enabled state current until commit.
        Returns the number newly revoked; issuance uses the same principal lock.
        """
        with self._transaction() as cursor:
            self._require(self._text(principal_id))
            self._require(actor_id is None or self._text(actor_id))
            identities = sorted({principal_id} if actor_id is None else
                                {principal_id, actor_id})
            cursor.execute('SELECT id, kind, enabled FROM sfss_v2.principal '
                           'WHERE id = ANY(%s) ORDER BY id FOR UPDATE', (identities,))
            principals = {row[0]: row for row in cursor.fetchall()}
            target = principals.get(principal_id)
            self._require(target and target[1] == 'human')
            if actor_id is not None:
                actor = principals.get(actor_id)
                self._require(actor and actor[2])
            cursor.execute('''UPDATE sfss_v2.human_session
                SET revoked_at = clock_timestamp()
                WHERE principal_id = %s AND revoked_at IS NULL''', (principal_id,))
            count = cursor.rowcount
            self._audit(cursor, actor_id=actor_id,
                        action='human_session.revoke_user',
                        target_principal_id=principal_id)
        return count
