"""Real isolated PostgreSQL tests; optional pgserver/psycopg are test-only.

No network identity provider or production database is contacted. These tests
exercise storage and trusted-adapter boundaries, NOT AD/OIDC authentication.
Only migrations 001 and 003 are installed; 002 is deliberately independent.
"""

from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import tempfile
import threading
import unittest

from sfss.pg_sessions import PostgresSessions, SessionError
from sfss.zone_policy import Principal

try:
    import pgserver
    import psycopg
except ImportError:
    pgserver = None
    psycopg = None


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(pgserver and psycopg, 'optional pgserver and psycopg required')
class PostgresSessionsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix='sfss-sessions-',
                                                     dir='/tmp/opencode')
        cls.addClassCleanup(cls.directory.cleanup)
        cls.server = pgserver.get_server(Path(cls.directory.name) / 'pgdata')
        cls.addClassCleanup(cls.server.cleanup)
        cls.uri = cls.server.get_uri()
        cls.migration = (ROOT / 'deploy/postgresql/003_zone_sessions.sql').read_text()
        with psycopg.connect(cls.uri) as conn:
            conn.execute((ROOT / 'deploy/postgresql/001_multi_zone.sql').read_text())
            conn.execute(cls.migration)

    def connect(self):
        return psycopg.connect(self.uri)

    def setUp(self):
        with self.connect() as conn:
            conn.execute('''TRUNCATE sfss_v2.human_session, sfss_v2.audit_event,
                         sfss_v2.principal, sfss_v2.gateway, sfss_v2.zone CASCADE''')
            conn.execute("INSERT INTO sfss_v2.zone(id, name) VALUES ('office', 'Office'), ('lab', 'Lab')")
            conn.execute('''INSERT INTO sfss_v2.gateway(id, zone_id, certificate_identity)
                VALUES ('office-a', 'office', 'cert-office-a'),
                       ('office-b', 'office', 'cert-office-b'),
                       ('lab-a', 'lab', 'cert-lab-a')''')
            conn.execute('''INSERT INTO sfss_v2.principal(id, kind, display_name)
                VALUES ('alice', 'human', 'Alice'), ('bob', 'human', 'Bob'),
                       ('robot', 'service', 'Robot')''')
        self.sessions = PostgresSessions(self.connect)
        self.office = dict(verified_certificate_identity='cert-office-a', auth_backend='oidc')
        self.lab = dict(verified_certificate_identity='cert-lab-a', auth_backend='oidc')

    def issue(self, principal_id='alice', **context):
        return self.sessions.issue_authenticated_human(
            principal_id=principal_id, **(context or self.office))

    def authenticate(self, token, **context):
        return self.sessions.authenticate_human(token=token, **(context or self.office))

    def one(self, sql, params=()):
        with self.connect() as conn:
            return conn.execute(sql, params).fetchone()

    def test_hash_only_and_principal_result(self):
        token = self.issue()
        self.assertEqual(len(token), 43)
        digest = hashlib.sha256(token.encode()).hexdigest()
        row = self.one('SELECT token_hash, principal_id, zone_id, auth_backend, '
                       'idle_seconds, row_to_json(h)::text FROM sfss_v2.human_session h')
        self.assertEqual(row[:5], (digest, 'alice', 'office', 'oidc', 900))
        self.assertNotIn(token, row[5])
        self.assertEqual(self.authenticate(token), Principal('alice', 'office'))
        audit = self.one('SELECT json_agg(a)::text FROM sfss_v2.audit_event a')[0]
        self.assertNotIn(token, audit)
        self.assertNotIn(digest, audit)
        self.assertIn('human_session.issue', audit)

    def test_cross_zone_failure_does_not_revoke_or_refresh(self):
        token = self.issue()
        before = self.one('SELECT last_seen_at FROM sfss_v2.human_session')[0]
        with self.assertRaises(SessionError):
            self.authenticate(token, **self.lab)
        self.assertEqual(self.one('SELECT last_seen_at, revoked_at FROM '
                                  'sfss_v2.human_session'), (before, None))
        self.assertEqual(self.authenticate(token).session_zone_id, 'office')

    def test_backend_mismatch_and_same_zone_gateway(self):
        token = self.issue()
        with self.assertRaises(SessionError):
            self.authenticate(token, verified_certificate_identity='cert-office-a',
                              auth_backend='ad')
        result = self.authenticate(token, verified_certificate_identity='cert-office-b',
                                   auth_backend='oidc')
        self.assertEqual(result, Principal('alice', 'office'))

    def test_lab_issuance_has_lab_binding(self):
        token = self.issue(**self.lab)
        self.assertEqual(self.authenticate(token, **self.lab).session_zone_id, 'lab')
        with self.assertRaises(SessionError):
            self.authenticate(token)

    def test_logout_and_idempotency(self):
        token = self.issue()
        self.assertTrue(self.sessions.revoke(token, **self.office))
        self.assertFalse(self.sessions.revoke(token, **self.office))
        with self.assertRaises(SessionError):
            self.authenticate(token)
        self.assertEqual(self.one("SELECT count(*) FROM sfss_v2.audit_event "
                                  "WHERE action = 'human_session.revoke'")[0], 1)

    def test_foreign_logout_cannot_revoke(self):
        token = self.issue()
        for context in (self.lab, dict(self.office, auth_backend='ad')):
            with self.assertRaises(SessionError):
                self.sessions.revoke(token, **context)
        self.authenticate(token)

    def test_ttl_expiry_and_logout_after_expiry(self):
        token = self.issue()
        with self.connect() as conn:
            conn.execute("UPDATE sfss_v2.human_session SET expires_at = issued_at + interval '1 microsecond'")
        with self.assertRaises(SessionError):
            self.authenticate(token)
        self.assertTrue(self.sessions.revoke(token, **self.office))

    def test_idle_expiry(self):
        token = self.issue()
        with self.connect() as conn:
            conn.execute('''UPDATE sfss_v2.human_session
                SET issued_at = clock_timestamp() - interval '901 seconds',
                    last_seen_at = clock_timestamp() - interval '901 seconds' ''')
        with self.assertRaises(SessionError):
            self.authenticate(token)

    def test_success_refreshes_idle_without_extending_ttl(self):
        token = self.issue()
        with self.connect() as conn:
            conn.execute('''UPDATE sfss_v2.human_session
                SET issued_at = clock_timestamp() - interval '60 seconds',
                    last_seen_at = clock_timestamp() - interval '60 seconds' ''')
        before = self.one('SELECT last_seen_at, expires_at FROM sfss_v2.human_session')
        self.authenticate(token)
        after = self.one('SELECT last_seen_at, expires_at FROM sfss_v2.human_session')
        self.assertGreater(after[0], before[0])
        self.assertEqual(after[1], before[1])

    def test_current_disabled_principal_gateway_zone(self):
        for table, identity in (('principal', 'alice'), ('gateway', 'office-a'),
                                ('zone', 'office')):
            with self.subTest(table=table):
                token = self.issue()
                with self.connect() as conn:
                    conn.execute(f'UPDATE sfss_v2.{table} SET enabled = false WHERE id = %s', (identity,))
                with self.assertRaises(SessionError):
                    self.authenticate(token)
                with self.assertRaises(SessionError):
                    self.issue()
                with self.connect() as conn:
                    conn.execute(f'UPDATE sfss_v2.{table} SET enabled = true WHERE id = %s', (identity,))
                self.authenticate(token)

    def test_unknown_or_rotated_gateway_identity(self):
        token = self.issue()
        with self.connect() as conn:
            conn.execute("UPDATE sfss_v2.gateway SET certificate_identity = 'rotated' WHERE id = 'office-a'")
        with self.assertRaises(SessionError):
            self.authenticate(token)
        self.authenticate(token, verified_certificate_identity='rotated', auth_backend='oidc')

    def test_service_and_unknown_principal_cannot_issue(self):
        for principal in ('robot', 'missing', '', None):
            with self.subTest(principal=principal), self.assertRaises(SessionError):
                self.issue(principal_id=principal)
        self.assertEqual(self.one('SELECT count(*) FROM sfss_v2.human_session')[0], 0)

    def test_current_kind_checked_not_only_issuance(self):
        token = self.issue()
        with self.connect() as conn:
            conn.execute("UPDATE sfss_v2.principal SET kind = 'service' WHERE id = 'alice'")
        with self.assertRaises(SessionError):
            self.authenticate(token)

    def test_invalid_tokens_context_and_database_failures_are_sanitized(self):
        for token in (None, '', 'unknown', 'x' * 43, "' OR 1=1 --", 42):
            with self.subTest(token=token), self.assertRaisesRegex(SessionError, '^human session unavailable$'):
                self.authenticate(token)
        for context in (dict(self.office, auth_backend=''),
                        dict(self.office, verified_certificate_identity='spoofed')):
            with self.assertRaises(SessionError):
                self.issue(**context)

        def fail_connect():
            raise RuntimeError('password=secret database internal error')

        with self.assertRaisesRegex(SessionError, '^human session unavailable$') as error:
            PostgresSessions(fail_connect).authenticate_human(token='x' * 43, **self.office)
        self.assertTrue(error.exception.__suppress_context__)

    def test_login_limit_evicts_oldest_across_zones_and_backends(self):
        self.sessions = PostgresSessions(self.connect, max_sessions_per_user=2)
        oldest = self.issue()
        second = self.issue(**self.lab)
        newest = self.issue(verified_certificate_identity='cert-office-b', auth_backend='ad')
        with self.assertRaises(SessionError):
            self.authenticate(oldest)
        self.authenticate(second, **self.lab)
        self.authenticate(newest, verified_certificate_identity='cert-office-b', auth_backend='ad')
        self.assertEqual(self.one("SELECT count(*) FROM sfss_v2.audit_event WHERE action='human_session.evict'")[0], 1)

    def test_concurrent_login_limit_serializes_on_principal(self):
        self.sessions = PostgresSessions(self.connect, max_sessions_per_user=2)
        barrier = threading.Barrier(8)

        def issue(_):
            barrier.wait(timeout=15)
            return self.issue()

        with ThreadPoolExecutor(max_workers=8) as executor:
            tokens = list(executor.map(issue, range(8)))
        self.assertEqual(len(set(tokens)), 8)
        self.assertEqual(self.one('SELECT count(*) FROM sfss_v2.human_session WHERE revoked_at IS NULL')[0], 2)
        authenticated = 0
        for token in tokens:
            try:
                self.authenticate(token)
                authenticated += 1
            except SessionError:
                pass
        self.assertEqual(authenticated, 2)

    def test_expired_sessions_do_not_consume_limit(self):
        self.sessions = PostgresSessions(self.connect, max_sessions_per_user=1)
        self.issue()
        with self.connect() as conn:
            conn.execute("UPDATE sfss_v2.human_session SET expires_at = issued_at + interval '1 microsecond'")
        token = self.issue()
        self.authenticate(token)
        self.assertEqual(self.one("SELECT count(*) FROM sfss_v2.audit_event WHERE action='human_session.evict'")[0], 0)

    def test_revoke_user_all_zones_backends_even_if_disabled(self):
        alice = [self.issue(), self.issue(**self.lab)]
        bob = self.issue(principal_id='bob')
        with self.connect() as conn:
            conn.execute("UPDATE sfss_v2.principal SET enabled = false WHERE id = 'alice'")
        self.assertEqual(self.sessions.revoke_user('alice'), 2)
        self.assertEqual(self.sessions.revoke_user('alice'), 0)
        with self.connect() as conn:
            conn.execute("UPDATE sfss_v2.principal SET enabled = true WHERE id = 'alice'")
        for token in alice:
            with self.assertRaises(SessionError):
                self.authenticate(token)
        self.assertEqual(self.authenticate(bob).id, 'bob')

    def install_failed_audit(self):
        with self.connect() as conn:
            conn.execute('''CREATE FUNCTION sfss_v2.test_session_audit_failure()
                RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                RAISE EXCEPTION 'private database diagnostic'; END $$;
                CREATE TRIGGER test_session_audit_failure BEFORE INSERT ON sfss_v2.audit_event
                FOR EACH ROW EXECUTE FUNCTION sfss_v2.test_session_audit_failure()''')
        self.addCleanup(self.remove_failed_audit)

    def test_revoke_user_audit_actual_actor_and_separate_target(self):
        token = self.issue()
        digest = hashlib.sha256(token.encode()).hexdigest()
        before = self.one('SELECT json_agg(p ORDER BY id) FROM sfss_v2.principal p')[0]
        self.assertEqual(self.sessions.revoke_user('alice', actor_id='bob'), 1)
        self.assertEqual(self.one("SELECT actor_id, details FROM sfss_v2.audit_event "
                                  "WHERE action='human_session.revoke_user'"),
                         ('bob', {'target_principal_id': 'alice'}))
        audit = self.one('SELECT json_agg(a)::text FROM sfss_v2.audit_event a')[0]
        self.assertNotIn(token, audit)
        self.assertNotIn(digest, audit)
        self.assertEqual(self.one('SELECT json_agg(p ORDER BY id) FROM sfss_v2.principal p')[0], before)
        with self.assertRaises(SessionError):
            self.authenticate(token)

    def test_revoke_user_system_actor_is_null(self):
        self.issue()
        self.assertEqual(self.sessions.revoke_user('alice'), 1)
        self.assertEqual(self.one("SELECT actor_id, details FROM sfss_v2.audit_event "
                                  "WHERE action='human_session.revoke_user'"),
                         (None, {'target_principal_id': 'alice'}))

    def test_revoke_user_invalid_or_disabled_actor_cannot_revoke(self):
        token = self.issue()
        with self.connect() as conn:
            conn.execute("UPDATE sfss_v2.principal SET enabled=false WHERE id='bob'")
        for actor in ('missing', 'bob', '', ' ', 42):
            with self.subTest(actor=actor), self.assertRaises(SessionError):
                self.sessions.revoke_user('alice', actor_id=actor)
            self.authenticate(token)
        self.assertEqual(self.one("SELECT count(*) FROM sfss_v2.audit_event "
                                  "WHERE action='human_session.revoke_user'")[0], 0)

    def test_revoke_user_crossed_actors_lock_in_same_order(self):
        self.issue()
        self.issue(principal_id='bob')
        barrier = threading.Barrier(2)

        def revoke(pair):
            target, actor = pair
            barrier.wait(timeout=15)
            return self.sessions.revoke_user(target, actor_id=actor)

        with ThreadPoolExecutor(max_workers=2) as executor:
            counts = list(executor.map(revoke, [('alice', 'bob'), ('bob', 'alice')]))
        self.assertEqual(counts, [1, 1])
        self.assertEqual(self.one('SELECT count(*) FROM sfss_v2.human_session '
                                  'WHERE revoked_at IS NULL')[0], 0)

    def remove_failed_audit(self):
        with self.connect() as conn:
            conn.execute('''DROP TRIGGER IF EXISTS test_session_audit_failure ON sfss_v2.audit_event;
                DROP FUNCTION IF EXISTS sfss_v2.test_session_audit_failure()''')

    def test_audit_failure_rolls_back_issue(self):
        self.install_failed_audit()
        with self.assertRaisesRegex(SessionError, '^human session unavailable$'):
            self.issue()
        self.assertEqual(self.one('SELECT count(*) FROM sfss_v2.human_session')[0], 0)

    def test_audit_failure_rolls_back_eviction_and_revocations(self):
        self.sessions = PostgresSessions(self.connect, max_sessions_per_user=1)
        token = self.issue()
        self.install_failed_audit()
        for operation in (self.issue,
                          lambda: self.sessions.revoke(token, **self.office),
                          lambda: self.sessions.revoke_user('alice'),
                          lambda: self.sessions.revoke_user('alice', actor_id='bob')):
            with self.subTest(operation=operation), self.assertRaises(SessionError):
                operation()
            self.authenticate(token)
        self.assertEqual(self.one('SELECT count(*) FROM sfss_v2.human_session')[0], 1)
        self.assertIsNone(self.one('SELECT revoked_at FROM sfss_v2.human_session')[0])
        self.assertEqual(self.one("SELECT count(*) FROM sfss_v2.audit_event "
                                  "WHERE action='human_session.revoke_user'")[0], 0)

    def test_migration_ledger_and_duplicate_rejected(self):
        self.assertEqual(self.one('SELECT array_agg(version ORDER BY version) '
                                  'FROM sfss_v2.schema_migration')[0],
                         ['001_multi_zone', '003_zone_sessions'])
        with self.assertRaises(psycopg.Error):
            with self.connect() as conn:
                conn.execute(self.migration)
        self.issue()

    def test_migration_requires_001_ledger_entry(self):
        with self.connect() as conn:
            conn.execute("DELETE FROM sfss_v2.schema_migration WHERE version='001_multi_zone'")
        try:
            with self.assertRaisesRegex(psycopg.Error, 'requires 001_multi_zone'):
                with self.connect() as conn:
                    conn.execute(self.migration)
        finally:
            with self.connect() as conn:
                conn.execute("INSERT INTO sfss_v2.schema_migration(version) VALUES ('001_multi_zone')")

    def test_schema_constraints(self):
        token = self.issue()
        digest = hashlib.sha256(token.encode()).hexdigest()
        for sql, params in (
            ('UPDATE sfss_v2.human_session SET idle_seconds=0', ()),
            ("UPDATE sfss_v2.human_session SET token_hash='raw-secret'", ()),
            ("UPDATE sfss_v2.human_session SET auth_backend=' '", ()),
            ("UPDATE sfss_v2.human_session SET principal_id='missing'", ()),
            ("UPDATE sfss_v2.human_session SET zone_id='missing'", ()),
            ('UPDATE sfss_v2.human_session SET expires_at=issued_at', ()),
            ("UPDATE sfss_v2.human_session SET revoked_at=issued_at - interval '1 second' WHERE token_hash=%s", (digest,)),
        ):
            with self.subTest(sql=sql), self.assertRaises(psycopg.Error):
                with self.connect() as conn:
                    conn.execute(sql, params)

    def test_positive_integer_configuration(self):
        for option in ('ttl_seconds', 'idle_seconds', 'max_sessions_per_user'):
            for value in (0, -1, True, 1.5, 2147483648):
                with self.subTest(option=option, value=value), self.assertRaises(ValueError):
                    PostgresSessions(self.connect, **{option: value})


if __name__ == '__main__':
    unittest.main()
