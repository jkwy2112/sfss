"""区域注册表（zones.py）与区域派生逻辑测试。"""
import sqlite3
import unittest
from pathlib import Path

from sfss.auth import human_session_zone
from sfss.config import Settings
from sfss.db import Store
from sfss.zones import (CAPABILITIES, DEFAULT_SPEC, ZoneRegistry, ZoneSpecError, parse_zones)

from email.message import Message


def headers(zone="", role=""):
    message = Message()
    if zone: message["X-SFSS-Zone"] = zone
    if role: message["X-SFSS-Gateway-Role"] = role
    return message


class ZoneRegistryTest(unittest.TestCase):
    def test_default_registry_matches_existing_semantics(self):
        registry = parse_zones("")
        self.assertEqual(frozenset({"green", "red", "admin"}), registry.ids)
        self.assertEqual(frozenset({"green", "red"}), registry.data_ids)
        self.assertEqual(frozenset({"admin"}), registry.management_ids)
        self.assertEqual(frozenset({"green"}), registry.zones_with("inbound_upload"))
        self.assertEqual(frozenset({"red"}), registry.zones_with("inbound_download"))
        self.assertEqual(frozenset({"red"}), registry.zones_with("outbound_upload"))
        self.assertEqual(frozenset({"green"}), registry.zones_with("outbound_download"))
        self.assertTrue(registry.is_data("green"))
        self.assertTrue(registry.is_management("admin"))
        self.assertIn("development", registry.session_ids)

    def test_custom_registry_supports_new_zones_without_code_changes(self):
        spec = ("office:data:inbound_upload+outbound_download,"
                "lab:data:inbound_download+outbound_upload,"
                "secops:management")
        registry = parse_zones(spec)
        self.assertEqual(frozenset({"office", "lab", "secops"}), registry.ids)
        self.assertEqual(frozenset({"office"}), registry.zones_with("inbound_upload"))
        self.assertEqual(frozenset({"lab"}), registry.zones_with("outbound_upload"))
        self.assertEqual(frozenset({"secops"}), registry.management_ids)
        self.assertEqual(sorted(["inbound_upload", "outbound_download"]),
                         sorted(registry.capabilities_of("office")))
        public = registry.as_public_list()
        self.assertEqual({"id", "kind", "capabilities"}, set(public[0]))

    def test_v10_auth_sessions_check_rebuild_accepts_oidc(self):
        import sqlite3 as _sq
        import tempfile as _tf
        temp_dir = _tf.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        path = Path(temp_dir.name) / "legacy-auth.db"
        connection = _sq.connect(path)
        connection.executescript("""
            CREATE TABLE schema_metadata (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, updated_at INTEGER NOT NULL);
            INSERT INTO schema_metadata VALUES(1, 10, 0);
            CREATE TABLE users (username TEXT PRIMARY KEY, global_admin INTEGER DEFAULT 0,
              approver INTEGER DEFAULT 0, principal_type TEXT DEFAULT 'human',
              enabled INTEGER DEFAULT 1, ldap_synced INTEGER DEFAULT 0);
            INSERT INTO users VALUES('u1',0,0,'human',1,0);
            CREATE TABLE auth_sessions (
              token_hash TEXT PRIMARY KEY,
              username TEXT NOT NULL REFERENCES users(username),
              auth_backend TEXT NOT NULL DEFAULT 'legacy' CHECK(auth_backend IN ('local','ldap','legacy')),
              zone TEXT NOT NULL DEFAULT 'legacy',
              created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
              last_seen_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
            );
        """)
        connection.commit(); connection.close()
        store = Store(path)
        self.assertEqual(15, store.schema_version())
        store.execute("INSERT INTO auth_sessions(token_hash,username,auth_backend,zone,created_at,expires_at,last_seen_at,revoked)"
                      " VALUES('h','u1','oidc','green',0,9999999999,0,0)")
        self.assertEqual("oidc", store.one("SELECT auth_backend FROM auth_sessions WHERE token_hash='h'")["auth_backend"])

    def test_v13_sessions_drop_ldap_backend_and_reject_it(self):
        """v12 → v13：移除 LDAP 认证后端——其会话被删除，SSO 会话保留，CHECK 不再接受 ldap。"""
        import tempfile
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / "v12.db"
        connection = sqlite3.connect(path)
        connection.executescript("""
            CREATE TABLE schema_metadata (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, updated_at INTEGER NOT NULL);
            INSERT INTO schema_metadata VALUES(1, 12, 0);
            CREATE TABLE users (username TEXT PRIMARY KEY, global_admin INTEGER NOT NULL DEFAULT 0,
              approver INTEGER NOT NULL DEFAULT 0, principal_type TEXT NOT NULL DEFAULT 'human', enabled INTEGER NOT NULL DEFAULT 1);
            INSERT INTO users VALUES('u1',0,0,'human',1);
            CREATE TABLE auth_sessions (
              token_hash TEXT PRIMARY KEY,
              username TEXT NOT NULL REFERENCES users(username),
              auth_backend TEXT NOT NULL DEFAULT 'legacy' CHECK(auth_backend IN ('local','ldap','oidc','legacy')),
              zone TEXT NOT NULL DEFAULT 'legacy',
              created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
              last_seen_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO auth_sessions VALUES('old','u1','ldap','green',0,9999999999,0,0);
            INSERT INTO auth_sessions VALUES('sso','u1','oidc','green',0,9999999999,0,0);
        """)
        connection.commit(); connection.close()
        store = Store(path)
        self.assertEqual(15, store.schema_version())
        self.assertEqual(["sso"], [row["token_hash"] for row in store.all("SELECT token_hash FROM auth_sessions")])
        self.assertIn("auth_sessions_expiry_idx",                  # 重建后过期索引仍在（另有一项是 TEXT 主键的自动索引）
                      {row["name"] for row in store.all("PRAGMA index_list(auth_sessions)")})
        raw = sqlite3.connect(path)
        with self.assertRaises(sqlite3.IntegrityError):
            raw.execute("INSERT INTO auth_sessions(token_hash,username,auth_backend,zone,created_at,expires_at,last_seen_at,revoked)"
                        " VALUES('x','u1','ldap','green',0,9999999999,0,0)")
        raw.close()
        self.assertEqual(15, Store(path).schema_version())                          # 幂等

    def test_v9_scan_jobs_check_rebuild_accepts_cancelled(self):
        import tempfile
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / "legacy.db"
        connection = sqlite3.connect(path)
        connection.executescript("""
            CREATE TABLE schema_metadata (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, updated_at INTEGER NOT NULL);
            INSERT INTO schema_metadata VALUES(1, 9, 0);
            CREATE TABLE scan_jobs (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              kind TEXT NOT NULL CHECK(kind IN ('scan_object','scan_outbound')),
              object_id TEXT NOT NULL,
              state TEXT NOT NULL CHECK(state IN ('queued','running','completed','failed')),
              attempts INTEGER NOT NULL DEFAULT 0,
              available_at INTEGER NOT NULL,
              lease_until INTEGER,
              lease_owner TEXT,
              created_at INTEGER NOT NULL,
              updated_at INTEGER NOT NULL,
              last_error TEXT NOT NULL DEFAULT ''
            );
            INSERT INTO scan_jobs(kind,object_id,state,attempts,available_at,created_at,updated_at)
              VALUES('scan_object','legacy-1','running',1,0,0,0);
        """)
        connection.commit(); connection.close()

        store = Store(path)
        self.assertEqual(15, store.schema_version())
        store.execute("UPDATE scan_jobs SET state='cancelled' WHERE object_id='legacy-1'")
        self.assertEqual("cancelled", store.one(
            "SELECT state FROM scan_jobs WHERE object_id='legacy-1'")["state"])
        # 旧行保留、索引仍在：重复对象+kind 的活跃唯一约束继续生效
        with self.assertRaises(sqlite3.IntegrityError):
            store.execute("INSERT INTO scan_jobs(kind,object_id,state,attempts,available_at,created_at,updated_at)"
                          " VALUES('scan_object','legacy-1','queued',0,0,0,0)")

    def test_invalid_specs_fail_closed(self):
        for spec in ("green:data",                                  # 数据区无能力
                     "secops:management:inbound_upload",             # 管理区带能力
                     "green:data:teleport",                          # 未知能力
                     "green:data:inbound_upload,green:data:inbound_upload",  # 重复区域
                     "Blue:data:inbound_upload",                     # 非法 id
                     "blue:data:inbound_upload",                     # 保留字
                     "green:transport:inbound_upload",               # 未知类型
                     "secops:management",                            # 无数据区
                     "green:data:inbound_upload",                    # 无管理区
                     ):
            with self.subTest(spec=spec):
                with self.assertRaises(ZoneSpecError):
                    parse_zones(spec)

    def test_registry_is_cached_per_spec(self):
        self.assertIs(parse_zones(DEFAULT_SPEC), parse_zones(DEFAULT_SPEC))


class SettingsZonesTest(unittest.TestCase):
    def test_settings_exposes_registry_and_rejects_bad_spec(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temp:
            settings = Settings(data_dir=Path(temp),
                                zones_spec="office:data:inbound_upload,lab:data:inbound_download,secops:management")
            self.assertIn("office", settings.zone_registry.ids)
            settings.validate()  # 合法清单不影响其余校验
            with self.assertRaises(ZoneSpecError):
                Settings(data_dir=Path(temp), zones_spec="bad spec")

    def test_zone_registry_is_not_part_of_the_configuration_fingerprint(self):
        import tempfile
        from pathlib import Path
        from sfss.zones import parse_zones
        with tempfile.TemporaryDirectory() as temp:
            settings = Settings(data_dir=Path(temp))
            before = settings.configuration_fingerprint([])
            # 换成完全不同的注册表实例：派生对象不进入配置指纹
            object.__setattr__(settings, "zone_registry",
                               parse_zones("office:data:inbound_upload,"
                                           "lab:data:inbound_download,secops:management"))
            self.assertEqual(before, settings.configuration_fingerprint([]))


class SessionZoneDerivationTest(unittest.TestCase):
    def test_legacy_green_red_headers_still_bind(self):
        self.assertEqual("green", human_session_zone(headers(zone="green")))
        self.assertEqual("red", human_session_zone(headers(zone="red")))

    def test_management_role_maps_to_admin(self):
        self.assertEqual("admin", human_session_zone(headers(role="admin")))

    def test_custom_zones_require_paired_role_and_zone(self):
        self.assertEqual("office", human_session_zone(headers(zone="office", role="office")))
        # 未配对的区域头不是可信入口：退回开发控制台
        self.assertEqual("development", human_session_zone(headers(zone="office")))
        self.assertEqual("development", human_session_zone(headers()))


class SchemaV4ZoneMigrationTest(unittest.TestCase):
    """v3 固定区域 CHECK → v4 注册表驱动：旧库打开即迁移，数据保留。"""

    def test_v3_database_is_migrated_and_rows_survive(self):
        import sqlite3
        import tempfile
        from pathlib import Path
        from sfss.db import Store
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sfss.db"
            connection = sqlite3.connect(path)
            connection.executescript("""
                CREATE TABLE schema_metadata (id INTEGER PRIMARY KEY CHECK(id=1),
                    version INTEGER NOT NULL, updated_at INTEGER NOT NULL);
                INSERT INTO schema_metadata VALUES(1,3,1);
                CREATE TABLE users (username TEXT PRIMARY KEY, global_admin INTEGER NOT NULL DEFAULT 0,
                    approver INTEGER NOT NULL DEFAULT 0,
                    principal_type TEXT NOT NULL DEFAULT 'human', enabled INTEGER NOT NULL DEFAULT 1,
                    ldap_synced INTEGER NOT NULL DEFAULT 0);
                INSERT INTO users(username) VALUES('alice');
                CREATE TABLE auth_sessions (token_hash TEXT PRIMARY KEY,
                    username TEXT NOT NULL REFERENCES users(username),
                    auth_backend TEXT NOT NULL DEFAULT 'legacy',
                    zone TEXT NOT NULL DEFAULT 'legacy'
                        CHECK(zone IN ('green','red','admin','development','legacy')),
                    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
                    last_seen_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
                INSERT INTO auth_sessions VALUES('h1','alice','local','green',1,2,1,0);
                CREATE TABLE service_tokens (id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE,
                    label TEXT NOT NULL, username TEXT NOT NULL REFERENCES users(username),
                    zone TEXT NOT NULL CHECK(zone IN ('green','red')),
                    permissions TEXT NOT NULL, created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL, last_used_at INTEGER,
                    created_by TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
                INSERT INTO service_tokens VALUES('t1','x','agent','alice','green',
                    '["inbound_upload"]',1,9999999999,NULL,'admin',0);
            """)
            connection.commit(); connection.close()

            store = Store(path)
            self.assertEqual(15, store.schema_version())
            session = store.one("SELECT zone FROM auth_sessions WHERE token_hash='h1'")
            self.assertEqual("green", session["zone"])
            token = store.one("SELECT zone FROM service_tokens WHERE id='t1'")
            self.assertEqual("green", token["zone"])
            # 注册表驱动的自定义区域现在可以直接写入（应用层校验合法性）
            store.execute("INSERT INTO auth_sessions(token_hash,username,auth_backend,zone,"
                          "created_at,expires_at,last_seen_at,revoked) "
                          "VALUES('h2','alice','local','office',1,2,1,0)")
            store.execute("INSERT INTO service_tokens(id,token_hash,label,username,zone,"
                          "permissions,created_at,expires_at,created_by) "
                          "VALUES('t2','y','lab-agent','alice','lab','[\"outbound_upload\"]',1,9999999999,'admin')")
            reopened = sqlite3.connect(path)
            self.assertNotIn("CHECK(zone", reopened.execute(
                "SELECT sql FROM sqlite_master WHERE name='service_tokens'").fetchone()[0])
            self.assertNotIn("CHECK(zone", reopened.execute(
                "SELECT sql FROM sqlite_master WHERE name='auth_sessions'").fetchone()[0])
            reopened.close()


if __name__ == "__main__":
    unittest.main()
