"""PostgreSQL V2 service tokens: issuance, zone-bound authentication, revocation.

令牌只绑定服务主体与区域；通道/动作作用域不在令牌上存储，每次认证都从
channel_grant 实时读取——撤销授权立即收窄令牌（契约 §事务授权约定）。
认证要求令牌区域与受信网关解析出的区域一致：同一令牌不能跨区域重放。

``connect`` 必须返回新的 psycopg 兼容连接；失败一律收敛为 ServiceTokenError，
不带数据库诊断。仅实现仓储，不实现签发 HTTP 入口（管理面另行评审）。
"""
from contextlib import contextmanager
import hashlib
import json
import re
import secrets
import uuid

from .zone_policy import Principal, ZoneAccessDenied

TOKEN_PATTERN = re.compile(r'[A-Za-z0-9_-]{43}')


class ServiceTokenError(ZoneAccessDenied):
    """无效/不可用服务令牌；不含数据库诊断。"""


def _audit(cursor, *, actor_id, action, zone_id=None, target=None):
    cursor.execute('''
        INSERT INTO sfss_v2.audit_event
            (id, request_id, actor_id, gateway_id, zone_id, action, result, details)
        VALUES (%s, %s, %s, NULL, %s, %s, 'success', %s::jsonb)
    ''', (str(uuid.uuid4()), str(uuid.uuid4()), actor_id, zone_id, action,
          json.dumps({} if target is None else {'target': target})))


class ServiceTokens:
    def __init__(self, connect, *, max_ttl_seconds=30 * 24 * 3600):
        self.connect = connect
        if not 3600 <= max_ttl_seconds <= 365 * 24 * 3600:
            raise ValueError('service token max TTL out of range')
        self.max_ttl_seconds = max_ttl_seconds

    @contextmanager
    def _transaction(self):
        try:
            with self.connect() as db, db.transaction():
                yield db.cursor()
        except ServiceTokenError:
            raise
        except Exception:
            raise ServiceTokenError('service token store unavailable') from None

    @staticmethod
    def _digest(token: str) -> str:
        if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
            raise ServiceTokenError('invalid service token')
        return hashlib.sha256(token.encode('ascii')).hexdigest()

    def issue(self, *, principal_id: str, zone_id: str, label: str,
              ttl_seconds: int, created_by_principal_id=None) -> dict:
        """签发并返回 {token(明文一次), id, expires_at}；仅限服务主体与启用区域。"""
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ServiceTokenError('principal is required')
        if not isinstance(zone_id, str) or not zone_id.strip():
            raise ServiceTokenError('zone is required')
        if not isinstance(label, str) or not 1 <= len(label.strip()) <= 128:
            raise ServiceTokenError('label is invalid')
        if not isinstance(ttl_seconds, int) or not 3600 <= ttl_seconds <= self.max_ttl_seconds:
            raise ServiceTokenError('token TTL out of range')
        token = secrets.token_urlsafe(32)
        digest = self._digest(token)
        token_id = str(uuid.uuid4())
        with self._transaction() as cursor:
            cursor.execute("SELECT kind, enabled FROM sfss_v2.principal WHERE id=%s", (principal_id,))
            principal = cursor.fetchone()
            if not principal or principal[0] != 'service' or not principal[1]:
                raise ServiceTokenError('token owner must be an enabled service principal')
            cursor.execute("SELECT enabled FROM sfss_v2.zone WHERE id=%s", (zone_id,))
            zone = cursor.fetchone()
            if not zone or not zone[0]:
                raise ServiceTokenError('token zone is disabled or unknown')
            cursor.execute('''
                INSERT INTO sfss_v2.service_token
                    (id, principal_id, zone_id, label, token_hash, expires_at,
                     created_by_principal_id)
                VALUES (%s, %s, %s, %s, %s, clock_timestamp() + %s * interval '1 second', %s)
                RETURNING expires_at
            ''', (token_id, principal_id, zone_id, label.strip(), digest,
                  ttl_seconds, created_by_principal_id))
            expires_at = cursor.fetchone()[0]
            _audit(cursor, actor_id=principal_id, action='service_token.issue',
                   zone_id=zone_id, target=token_id)
        return {'token': token, 'id': token_id, 'expires_at': expires_at}

    def authenticate(self, *, token: str, verified_certificate_identity: str) -> Principal:
        """校验令牌并返回服务 Principal；作用域实时取自 channel_grant。

        失败关闭：哈希不匹配、已撤销、已过期、主体停用、区域停用、或令牌
        区域与受信网关区域不一致，一律拒绝且不区分原因。
        """
        digest = self._digest(token)
        with self._transaction() as cursor:
            cursor.execute('''
                SELECT t.id, t.principal_id, t.zone_id, t.revoked_at, t.expires_at,
                       p.kind, p.enabled, z.enabled
                FROM sfss_v2.service_token t
                JOIN sfss_v2.principal p ON p.id = t.principal_id
                JOIN sfss_v2.zone z ON z.id = t.zone_id
                WHERE t.token_hash = %s
            ''', (digest,))
            row = cursor.fetchone()
            if not row:
                raise ServiceTokenError('invalid service token')
            (token_id, principal_id, zone_id, revoked_at, expires_at,
             kind, principal_enabled, zone_enabled) = row
            cursor.execute("SELECT clock_timestamp()")
            now = cursor.fetchone()[0]
            if (revoked_at is not None or expires_at <= now or kind != 'service'
                    or not principal_enabled or not zone_enabled):
                raise ServiceTokenError('invalid service token')
            cursor.execute("SELECT zone_id FROM sfss_v2.gateway WHERE certificate_identity=%s",
                           (verified_certificate_identity,))
            gateway = cursor.fetchone()
            if not gateway or gateway[0] != zone_id:
                raise ServiceTokenError('service token is not valid for this gateway zone')
            cursor.execute('''SELECT channel_id, action FROM sfss_v2.channel_grant
                              WHERE principal_id=%s''', (principal_id,))
            grants = cursor.fetchall()
            cursor.execute("UPDATE sfss_v2.service_token SET last_used_at=%s WHERE id=%s",
                           (now, token_id))
            return Principal(principal_id, zone_id, enabled=True, kind='service',
                             token_channel_ids=frozenset(g[0] for g in grants),
                             token_actions=frozenset(g[1] for g in grants))

    def revoke(self, *, token_id: str, actor_principal_id) -> bool:
        """撤销令牌；幂等，返回是否发生了状态变更。"""
        if not isinstance(token_id, str) or not token_id.strip():
            raise ServiceTokenError('token id is required')
        with self._transaction() as cursor:
            cursor.execute('''
                UPDATE sfss_v2.service_token SET revoked_at = clock_timestamp()
                WHERE id=%s AND revoked_at IS NULL
                RETURNING principal_id, zone_id
            ''', (token_id,))
            row = cursor.fetchone()
            if not row:
                return False
            _audit(cursor, actor_id=actor_principal_id or row[0],
                   action='service_token.revoke', zone_id=row[1], target=token_id)
            return True
