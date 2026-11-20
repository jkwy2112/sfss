"""真实 PostgreSQL 服务令牌仓储测试（pgserver/psycopg 为可选测试依赖）。

覆盖：签发/认证/撤销、区域绑定（跨区网关重放拒绝）、过期、主体与区域停用、
channel_grant 实时作用域（撤销授权立即收窄令牌）。只安装 001 + 005。
"""
from pathlib import Path
import tempfile
import unittest

from sfss.pg_service_tokens import ServiceTokens, ServiceTokenError

try:
    import pgserver
    import psycopg
except ImportError:
    pgserver = None
    psycopg = None

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(pgserver and psycopg, 'optional pgserver and psycopg required')
class ServiceTokenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix='sfss-service-tokens-',
                                                     dir='/tmp/opencode')
        cls.addClassCleanup(cls.directory.cleanup)
        cls.server = pgserver.get_server(Path(cls.directory.name) / 'pgdata')
        cls.addClassCleanup(cls.server.cleanup)
        cls.uri = cls.server.get_uri()
        with psycopg.connect(cls.uri) as conn:
            conn.execute((ROOT / 'deploy/postgresql/001_multi_zone.sql').read_text())
            conn.execute((ROOT / 'deploy/postgresql/005_service_tokens.sql').read_text())

    def connect(self):
        return psycopg.connect(self.uri)

    def setUp(self):
        with self.connect() as conn:
            conn.execute('''TRUNCATE sfss_v2.service_token, sfss_v2.audit_event,
                         sfss_v2.channel_grant, sfss_v2.channel, sfss_v2.principal,
                         sfss_v2.gateway, sfss_v2.zone CASCADE''')
            conn.execute("INSERT INTO sfss_v2.zone(id, name) VALUES ('office', 'Office'), ('lab', 'Lab')")
            conn.execute('''INSERT INTO sfss_v2.gateway(id, zone_id, certificate_identity)
                VALUES ('office-a', 'office', 'cert-office-a'),
                       ('lab-a', 'lab', 'cert-lab-a')''')
            conn.execute('''INSERT INTO sfss_v2.principal(id, kind, display_name)
                VALUES ('alice', 'human', 'Alice'), ('robot', 'service', 'Robot'),
                       ('owner', 'human', 'Owner')''')
            conn.execute('''INSERT INTO sfss_v2.channel(id, source_zone_id, destination_zone_id, active_policy_id)
                VALUES ('ch1', 'office', 'lab', 'p1')''')
            conn.execute('''INSERT INTO sfss_v2.policy_version
                (id, channel_id, version, required_scanners, ttl_seconds)
                VALUES ('p1', 'ch1', 1, ARRAY['av'], 3600)''')
            conn.execute('''INSERT INTO sfss_v2.channel_grant(principal_id, channel_id, action)
                VALUES ('robot', 'ch1', 'send'), ('robot', 'ch1', 'receive')''')
        self.tokens = ServiceTokens(self.connect)

    def issue(self, **overrides):
        parameters = dict(principal_id='robot', zone_id='office', label='lab agent',
                          ttl_seconds=3600, created_by_principal_id='owner')
        parameters.update(overrides)
        return self.tokens.issue(**parameters)

    def test_issue_returns_raw_token_once_and_audits(self):
        record = self.issue()
        self.assertEqual(43, len(record['token']))
        with self.connect() as conn:
            row = conn.execute("SELECT principal_id, zone_id, label, revoked_at "
                               "FROM sfss_v2.service_token WHERE id=%s", (record['id'],)).fetchone()
            self.assertEqual(('robot', 'office', 'lab agent', None), row)
            action = conn.execute("SELECT action FROM sfss_v2.audit_event "
                                  "ORDER BY occurred_at DESC LIMIT 1").fetchone()
        self.assertEqual('service_token.issue', action[0])

    def test_issue_rejects_human_principals_and_bad_inputs(self):
        for overrides in (dict(principal_id='alice'), dict(zone_id='missing'),
                          dict(label=''), dict(label='x' * 200),
                          dict(ttl_seconds=10), dict(ttl_seconds=10 ** 9)):
            with self.subTest(overrides=overrides):
                with self.assertRaises(ServiceTokenError):
                    self.issue(**overrides)

    def test_authenticate_binds_principal_zone_and_live_grants(self):
        record = self.issue()
        principal = self.tokens.authenticate(token=record['token'],
                                             verified_certificate_identity='cert-office-a')
        self.assertEqual('robot', principal.id)
        self.assertEqual('office', principal.session_zone_id)
        self.assertEqual('service', principal.kind)
        self.assertEqual({'ch1'}, set(principal.token_channel_ids))
        self.assertEqual({'send', 'receive'}, set(principal.token_actions))

    def test_token_replay_through_a_foreign_zone_gateway_is_rejected(self):
        record = self.issue()
        with self.assertRaises(ServiceTokenError):
            self.tokens.authenticate(token=record['token'],
                                     verified_certificate_identity='cert-lab-a')

    def test_revoked_tokens_and_expired_tokens_are_rejected(self):
        record = self.issue()
        self.assertTrue(self.tokens.revoke(token_id=record['id'], actor_principal_id='owner'))
        self.assertFalse(self.tokens.revoke(token_id=record['id'], actor_principal_id='owner'))
        with self.assertRaises(ServiceTokenError):
            self.tokens.authenticate(token=record['token'],
                                     verified_certificate_identity='cert-office-a')
        expired = self.issue(ttl_seconds=3600)
        with self.connect() as conn:
            conn.execute("UPDATE sfss_v2.service_token SET expires_at = clock_timestamp() "
                         "WHERE id=%s", (expired['id'],))
        with self.assertRaises(ServiceTokenError):
            self.tokens.authenticate(token=expired['token'],
                                     verified_certificate_identity='cert-office-a')

    def test_disabled_principal_or_zone_fails_closed(self):
        record = self.issue()
        with self.connect() as conn:
            conn.execute("UPDATE sfss_v2.principal SET enabled=false WHERE id='robot'")
        with self.assertRaises(ServiceTokenError):
            self.tokens.authenticate(token=record['token'],
                                     verified_certificate_identity='cert-office-a')
        with self.connect() as conn:
            conn.execute("UPDATE sfss_v2.principal SET enabled=true WHERE id='robot'")
        record = self.issue()
        with self.connect() as conn:
            conn.execute("UPDATE sfss_v2.zone SET enabled=false WHERE id='office'")
        with self.assertRaises(ServiceTokenError):
            self.tokens.authenticate(token=record['token'],
                                     verified_certificate_identity='cert-office-a')

    def test_grant_revocation_immediately_narrows_the_token_scope(self):
        record = self.issue()
        with self.connect() as conn:
            conn.execute("DELETE FROM sfss_v2.channel_grant "
                         "WHERE principal_id='robot' AND action='send'")
        principal = self.tokens.authenticate(token=record['token'],
                                             verified_certificate_identity='cert-office-a')
        self.assertEqual({'receive'}, set(principal.token_actions))

    def test_unknown_gateway_identity_or_malformed_token_is_rejected(self):
        record = self.issue()
        for token, identity in ((record['token'], 'cert-unknown'),
                                ('short', 'cert-office-a'),
                                ('x' * 43, 'cert-office-a')):
            with self.subTest(token=len(token), identity=identity):
                with self.assertRaises(ServiceTokenError):
                    self.tokens.authenticate(token=token,
                                             verified_certificate_identity=identity)

    def test_last_used_at_is_recorded(self):
        record = self.issue()
        self.tokens.authenticate(token=record['token'],
                                 verified_certificate_identity='cert-office-a')
        with self.connect() as conn:
            used = conn.execute("SELECT last_used_at IS NOT NULL FROM sfss_v2.service_token "
                                "WHERE id=%s", (record['id'],)).fetchone()
        self.assertTrue(used[0])


if __name__ == '__main__':
    unittest.main()
