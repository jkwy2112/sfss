import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from sfss.config import Settings
from sfss.db import Store
from sfss.jobs import InlineJobQueue
from sfss.operations import (OperationError, acquire_runtime_lock, backup, config_fingerprint,
                             export_audit, init_admin, initialize_data, migrate_data, preflight, release_manifest,
                             record_release_change, restore, revoke_local_password, verify_audit_export, verify_data)
from sfss.auth import AuthenticationError, LocalAuthenticator
from sfss.scanners import MockScanner
from sfss.service import SFSSService


class OperationsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "data"
        settings = Settings(data_dir=self.root)
        store = Store(self.root / "sfss.db"); store.ensure_user("admin", True)
        self.service = SFSSService(settings, store, [MockScanner()], InlineJobQueue())
        self.service.upload("safe.txt", io.BytesIO(b"safe backup payload"), 19, "admin")

    def tearDown(self):
        self.temp.cleanup()

    def test_offline_verify_backup_and_restore_round_trip(self):
        verification = verify_data(self.root)
        self.assertEqual("ok", verification["status"])
        self.assertEqual(1, verification["payloads"])
        archive = Path(self.temp.name) / "backup.tar"
        result = backup(self.root, archive)
        self.assertEqual(64, len(result["sha256"]))
        self.assertEqual(0o600, archive.stat().st_mode & 0o777)
        restored = Path(self.temp.name) / "restored"
        restored_result = restore(archive, restored, result["sha256"])
        self.assertEqual(result["sha256"], restored_result["archive_sha256"])
        self.assertEqual("ok", restored_result["verified"]["status"])
        self.assertEqual(verification["audit"]["head"], verify_data(restored)["audit"]["head"])
        restored_payload = restored / Path(self.service.get_object(self.service.store.one(
            "SELECT id FROM objects LIMIT 1")["id"])["storage_path"]).relative_to(self.root)
        self.assertEqual(0o700, restored.stat().st_mode & 0o777)
        self.assertEqual(0o600, (restored / "sfss.db").stat().st_mode & 0o777)
        self.assertEqual(0o400, restored_payload.stat().st_mode & 0o777)

    def test_restore_preserves_object_storage_payload_paths(self):
        object_id = self.service.store.one("SELECT id FROM objects LIMIT 1")["id"]
        s3_path = f"s3://sfss-inbound-released/{object_id}/payload"
        self.service.store.execute("UPDATE objects SET storage_path=? WHERE id=?", (s3_path, object_id))
        head = verify_data(self.root, verify_s3=False)["audit"]["head"]
        archive = Path(self.temp.name) / "s3-backup.tar"
        with tarfile.open(archive, "w") as tar:
            tar.add(self.root, arcname="sfss-data")
            manifest = json.dumps({"format": 1, "original_data_dir": str(self.root), "audit_head": head},
                                  sort_keys=True).encode()
            info = tarfile.TarInfo("sfss-data/backup-manifest.json")
            info.size = len(manifest); info.mode = 0o600
            tar.addfile(info, io.BytesIO(manifest))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        restored = Path(self.temp.name) / "restored-s3"
        result = restore(archive, restored, digest)
        self.assertEqual("ok", result["verified"]["status"])
        store = Store(restored / "sfss.db", read_only=True)
        self.assertEqual(s3_path, store.one("SELECT storage_path FROM objects WHERE id=?", (object_id,))["storage_path"])

    def test_explicit_initialization_and_configuration_fingerprint(self):
        root = Path(self.temp.name) / "fresh-data"
        initialized = initialize_data(root)
        self.assertEqual(Store.SCHEMA_VERSION, initialized["schema"])
        with self.assertRaisesRegex(OperationError, "already initialized"):
            initialize_data(root)
        settings = Settings(data_dir=root, release_id="candidate-1")
        first = config_fingerprint(root, settings)
        self.assertEqual(64, len(first["sha256"]))
        Store(root / "sfss.db").set_config("max_upload_bytes", "42", "test")
        second = config_fingerprint(root, settings)
        self.assertNotEqual(first["sha256"], second["sha256"])

    def test_backup_refuses_a_data_directory_in_use(self):
        lock = acquire_runtime_lock(self.root)
        try:
            with self.assertRaisesRegex(OperationError, "in use"):
                backup(self.root, Path(self.temp.name) / "blocked.tar")
        finally:
            lock.close()

    def test_restore_checks_trusted_digest_and_refuses_archive_symlink(self):
        archive = Path(self.temp.name) / "backup.tar"
        result = backup(self.root, archive)
        with self.assertRaisesRegex(OperationError, "trusted expected value"):
            restore(archive, Path(self.temp.name) / "wrong-digest", "0" * 64)
        link = Path(self.temp.name) / "backup-link.tar"; link.symlink_to(archive)
        with self.assertRaisesRegex(OperationError, "unavailable or unsafe"):
            restore(link, Path(self.temp.name) / "linked-restore", result["sha256"])

    def test_restore_rejects_duplicate_archive_paths(self):
        import tarfile
        archive = Path(self.temp.name) / "duplicate.tar"
        with tarfile.open(archive, "w") as output:
            info = tarfile.TarInfo("sfss-data"); info.type = tarfile.DIRTYPE; info.mode = 0o700
            output.addfile(info)
            for value in (b"first", b"second"):
                info = tarfile.TarInfo("sfss-data/backup-manifest.json")
                info.mode = 0o600; info.size = len(value); output.addfile(info, io.BytesIO(value))
        with self.assertRaisesRegex(OperationError, "duplicate path"):
            restore(archive, Path(self.temp.name) / "duplicate-restore")
        self.assertFalse((Path(self.temp.name) / "duplicate-restore").exists())

    def test_restore_rejects_file_directory_path_conflicts(self):
        import tarfile
        for order in (0, 1):
            with self.subTest(order=order):
                archive = Path(self.temp.name) / f"path-conflict-{order}.tar"
                with tarfile.open(archive, "w") as output:
                    root = tarfile.TarInfo("sfss-data"); root.type = tarfile.DIRTYPE; root.mode = 0o700
                    output.addfile(root)
                    entries = [("sfss-data/node", b"file"),
                               ("sfss-data/node/child", b"child"),
                               ("sfss-data/backup-manifest.json", b"{}")]
                    if order: entries.reverse()
                    for name, contents in entries:
                        info = tarfile.TarInfo(name); info.mode = 0o600; info.size = len(contents)
                        output.addfile(info, io.BytesIO(contents))
                target = Path(self.temp.name) / f"path-conflict-restore-{order}"
                with self.assertRaisesRegex(OperationError, "file/directory path conflict"):
                    restore(archive, target)
                self.assertFalse(target.exists())

    def test_restore_rejects_traversal_links_and_special_members(self):
        import tarfile
        malicious = (("sfss-data/../outside", tarfile.REGTYPE, ""),
                     ("sfss-data/symlink", tarfile.SYMTYPE, "../../outside"),
                     ("sfss-data/hardlink", tarfile.LNKTYPE, "sfss-data/backup-manifest.json"),
                     ("sfss-data/fifo", tarfile.FIFOTYPE, ""))
        for index, (name, kind, linkname) in enumerate(malicious):
            with self.subTest(name=name):
                archive = Path(self.temp.name) / f"malicious-{index}.tar"
                with tarfile.open(archive, "w") as output:
                    root = tarfile.TarInfo("sfss-data"); root.type = tarfile.DIRTYPE; root.mode = 0o700
                    output.addfile(root)
                    info = tarfile.TarInfo(name); info.type = kind; info.mode = 0o600
                    info.linkname = linkname; info.size = 1 if kind == tarfile.REGTYPE else 0
                    output.addfile(info, io.BytesIO(b"x") if kind == tarfile.REGTYPE else None)
                target = Path(self.temp.name) / f"malicious-restore-{index}"
                with self.assertRaises(OperationError): restore(archive, target)
                self.assertFalse(target.exists())

    def test_offline_audit_export_is_chained_restricted_and_content_addressed(self):
        output = Path(self.temp.name) / "audit.jsonl"
        result = export_audit(self.root, output)
        self.assertEqual(0o600, output.stat().st_mode & 0o777)
        self.assertEqual(self.service.store.verify_audit_chain()["head"], result["audit_head"])
        lines = output.read_text(encoding="utf-8").splitlines()
        self.assertEqual(result["events"], len(lines))
        self.assertTrue(all('"event_hash"' in line and '"prev_hash"' in line for line in lines))
        self.assertEqual(64, len(result["sha256"]))
        with self.assertRaises(FileExistsError):
            export_audit(self.root, output)

    def test_audit_export_refuses_live_data_directory(self):
        lock = acquire_runtime_lock(self.root)
        try:
            with self.assertRaisesRegex(OperationError, "in use"):
                export_audit(self.root, Path(self.temp.name) / "blocked-audit.jsonl")
        finally:
            lock.close()

    def test_audit_export_can_be_independently_verified_against_trusted_values(self):
        output = Path(self.temp.name) / "independent-audit.jsonl"
        exported = export_audit(self.root, output)
        verified = verify_audit_export(
            output, exported["sha256"], exported["audit_head"], exported["events"])
        self.assertEqual(exported["sha256"], verified["sha256"])
        self.assertEqual(exported["audit_head"], verified["audit_head"])
        self.assertEqual(exported["events"], verified["events"])

        with self.assertRaisesRegex(OperationError, "trusted expected value"):
            verify_audit_export(output, "0" * 64, exported["audit_head"], exported["events"])

        lines = output.read_bytes().splitlines(keepends=True)
        truncated = Path(self.temp.name) / "truncated-audit.jsonl"
        truncated.write_bytes(b"".join(lines[:-1]))
        with self.assertRaisesRegex(OperationError, "event count|chain head"):
            verify_audit_export(truncated, expected_head=exported["audit_head"],
                                expected_events=exported["events"])

        document = json.loads(lines[0]); document["event"]["actor"] = "mallory"
        lines[0] = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()
        tampered = Path(self.temp.name) / "tampered-audit.jsonl"; tampered.write_bytes(b"".join(lines))
        with self.assertRaisesRegex(OperationError, "verification failed"):
            verify_audit_export(tampered)

        link = Path(self.temp.name) / "audit-link.jsonl"; link.symlink_to(output)
        with self.assertRaisesRegex(OperationError, "symbolic link"):
            verify_audit_export(link)

    def test_release_manifest_is_canonical_restricted_and_detects_links(self):
        artifact = Path(self.temp.name) / "artifact"; artifact.mkdir()
        (artifact / "app.py").write_bytes(b"print('sealed')\n")
        nested = artifact / "deploy"; nested.mkdir(); (nested / "unit").write_bytes(b"unit")
        output = Path(self.temp.name) / "release-manifest.json"
        result = release_manifest(artifact, output)
        self.assertEqual(2, result["files"])
        self.assertEqual(0o600, output.stat().st_mode & 0o777)
        document = __import__("json").loads(output.read_text(encoding="utf-8"))
        self.assertEqual(["app.py", "deploy/unit"], [item["path"] for item in document["files"]])
        self.assertTrue(all(len(item["sha256"]) == 64 for item in document["files"]))
        with self.assertRaises(FileExistsError): release_manifest(artifact, output)
        link_root = Path(self.temp.name) / "linked"; link_root.mkdir()
        (link_root / "link").symlink_to(artifact / "app.py")
        with self.assertRaisesRegex(OperationError, "symbolic link"):
            release_manifest(link_root, Path(self.temp.name) / "linked.json")

    def test_release_manifest_must_be_written_outside_artifact(self):
        artifact = Path(self.temp.name) / "artifact-inside"; artifact.mkdir()
        (artifact / "file").write_bytes(b"content")
        with self.assertRaisesRegex(OperationError, "outside"):
            release_manifest(artifact, artifact / "manifest.json")

    def test_preflight_is_no_port_machine_readable_and_strict_by_default(self):
        development = preflight(self.service.settings, require_production=False)
        self.assertEqual("ok", development["status"])
        self.assertFalse(development["production_candidate"])
        self.assertEqual("ok", development["checks"]["data"]["status"])
        self.assertEqual("ok", development["checks"]["scanners"]["status"])
        strict = preflight(self.service.settings)
        self.assertEqual("degraded", strict["status"])
        self.assertIn("configuration", strict["failed_checks"])

    def test_record_release_change_only_adds_an_audit_event(self):
        """发布包变更（原地升级及其回退）只增加一条审计记录，不改动任何数据；类型、编号或摘要不合法时拒绝。"""
        tables = ("users", "objects", "system_config", "auth_sessions")
        counts = lambda: {name: self.service.store.one(f"SELECT COUNT(*) AS n FROM {name}")["n"] for name in tables}
        before = counts()
        upgraded = record_release_change(str(self.root), "upgraded", "REL-A", "REL-B", "a" * 64)
        self.assertEqual(("recorded", "platform.release.upgraded"), (upgraded["status"], upgraded["action"]))
        event = self.service.store.one(
            "SELECT actor, action, outcome, source_zone, details FROM audit_events ORDER BY id DESC LIMIT 1")
        self.assertEqual(("system", "platform.release.upgraded", "success", "local"),
                         (event["actor"], event["action"], event["outcome"], event["source_zone"]))
        self.assertEqual({"previous": "REL-A", "release": "REL-B", "backup_sha256": "a" * 64}, json.loads(event["details"]))
        self.assertEqual(before, counts())                                     # 除了审计记录（及其链），什么都没变
        record_release_change(str(self.root), "rolled_back", "REL-B", "REL-A")
        rolled = self.service.store.one("SELECT action, details FROM audit_events ORDER BY id DESC LIMIT 1")
        self.assertEqual(("platform.release.rolled_back", {"previous": "REL-B", "release": "REL-A"}),
                         (rolled["action"], json.loads(rolled["details"])))
        for arguments, message in ((("unknown", "REL-A", "REL-B"), "未知的发布包变更类型"),
                                   (("upgraded", "bad id!", "REL-B"), "不合法"),
                                   (("rolled_back", "REL-B", "REL-A", "xyz"), "备份摘要")):
            with self.subTest(arguments=arguments), self.assertRaisesRegex(OperationError, message):
                record_release_change(str(self.root), *arguments)
        self.assertEqual(2, self.service.store.one(
            "SELECT COUNT(*) AS n FROM audit_events WHERE action LIKE 'platform.release.%'")["n"])
        self.assertEqual(self.service.store.one("SELECT COUNT(*) AS n FROM audit_events")["n"],
                         self.service.store.verify_audit_chain()["events"])           # 审计链覆盖全部事件，仍然完整

    def test_offline_migrate_retires_ldap_sync_without_touching_users_or_leaking_secrets(self):
        """v11 → v12：清除 LDAP 同步的表/列/配置键并留审计；同步导入的用户原样保留。"""
        import sqlite3
        legacy = Path(self.temp.name) / "legacy"; legacy.mkdir()
        database = legacy / "sfss.db"
        connection = sqlite3.connect(database)
        connection.executescript("""
            CREATE TABLE schema_metadata (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, updated_at INTEGER NOT NULL);
            INSERT INTO schema_metadata VALUES(1, 11, 0);
            CREATE TABLE users (username TEXT PRIMARY KEY, global_admin INTEGER NOT NULL DEFAULT 0,
              approver INTEGER NOT NULL DEFAULT 0, principal_type TEXT NOT NULL DEFAULT 'human',
              enabled INTEGER NOT NULL DEFAULT 1, ldap_synced INTEGER NOT NULL DEFAULT 0);
            INSERT INTO users VALUES('synced-user',0,1,'human',1,1);
            CREATE TABLE system_config (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL, updated_by TEXT NOT NULL);
            INSERT INTO system_config VALUES('ldap_sync_uri','ldaps://ad.example:636',0,'admin');
            CREATE TABLE ldap_sync_state (id INTEGER PRIMARY KEY CHECK(id=1), last_run_at INTEGER NOT NULL DEFAULT 0,
              last_status TEXT NOT NULL DEFAULT '', last_summary TEXT NOT NULL DEFAULT '', bind_secret TEXT NOT NULL DEFAULT '');
            INSERT INTO ldap_sync_state VALUES(1,0,'ok','{}','legacy-credential-sentinel');
        """)
        connection.commit(); connection.close()
        result = migrate_data(legacy)
        self.assertEqual((11, 15), (result["schema_version_before"], result["schema_version_after"]))
        store = Store(database, read_only=True)
        self.assertNotIn("ldap_sync_state", {row["name"] for row in store.all("SELECT name FROM sqlite_master WHERE type='table'")})
        self.assertNotIn("ldap_synced", {row["name"] for row in store.all("PRAGMA table_info(users)")})
        self.assertEqual(0, store.one("SELECT COUNT(*) AS n FROM system_config WHERE key LIKE 'ldap_sync_%'")["n"])
        synced_user = store.one("SELECT enabled,approver FROM users WHERE username='synced-user'")
        self.assertEqual((1, 1), (synced_user["enabled"], synced_user["approver"]))
        event = store.one("SELECT details FROM audit_events WHERE action='ldap_sync.retired'")
        self.assertEqual({"state_rows": 1, "legacy_credentials": 1, "synced_users": 1, "config_keys": 1}, json.loads(event["details"]))
        self.assertNotIn("legacy-credential-sentinel", json.dumps(dict(store.all("SELECT * FROM audit_events")[0])))
        self.assertEqual(15, migrate_data(legacy)["schema_version_before"])       # 幂等：可重复执行
        self.assertEqual(1, Store(database, read_only=True).one(
            "SELECT COUNT(*) AS n FROM audit_events WHERE action='ldap_sync.retired'")["n"])

    def test_migrate_refuses_uninitialized_or_in_use_data_directory(self):
        with self.assertRaises(OperationError): migrate_data(Path(self.temp.name) / "missing")
        self.assertFalse((Path(self.temp.name) / "missing").exists())               # 未初始化时不创建目录
        lock = acquire_runtime_lock(self.root)
        try:
            with self.assertRaises(OperationError): migrate_data(self.root)
        finally:
            lock.close()
        self.assertEqual(15, Store(self.root / "sfss.db", read_only=True).schema_version())   # 被拒绝时不改动

    def test_preflight_refuses_a_running_data_directory(self):
        lock = acquire_runtime_lock(self.root)
        try:
            with self.assertRaisesRegex(OperationError, "in use"):
                preflight(self.service.settings, require_production=False)
        finally:
            lock.close()

    def test_offline_verify_rejects_readable_sqlite_sidecar(self):
        sidecar = self.root / "sfss.db-shm"
        sidecar.write_bytes(b"unsafe test sidecar")
        sidecar.chmod(0o644)
        with self.assertRaisesRegex(OperationError, "broader than 0600"):
            verify_data(self.root)

    def test_offline_verify_rejects_any_broadly_readable_data_entry(self):
        extra = self.root / "unexpected.txt"; extra.write_text("sensitive"); extra.chmod(0o644)
        with self.assertRaisesRegex(OperationError, "group or other access"):
            verify_data(self.root)

    def test_restore_rejects_archive_supplied_broad_or_special_permissions(self):
        import tarfile
        archive = Path(self.temp.name) / "unsafe-mode.tar"
        with tarfile.open(archive, "w") as output:
            root = tarfile.TarInfo("sfss-data"); root.type = tarfile.DIRTYPE; root.mode = 0o755
            output.addfile(root)
            manifest = b'{}'
            info = tarfile.TarInfo("sfss-data/backup-manifest.json")
            info.mode = 0o4755; info.size = len(manifest)
            output.addfile(info, io.BytesIO(manifest))
        with self.assertRaisesRegex(OperationError, "unsafe filesystem permissions"):
            restore(archive, Path(self.temp.name) / "unsafe-mode-restore")

    def test_offline_verify_does_not_modify_database_bytes(self):
        with self.service.store.connect() as db:
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        database = self.root / "sfss.db"
        before = database.read_bytes()
        verification = verify_data(self.root)
        self.assertEqual("ok", verification["status"])
        self.assertEqual(before, database.read_bytes())

    def test_older_binary_refuses_future_database_schema(self):
        self.service.store.execute("UPDATE schema_metadata SET version=999 WHERE id=1")
        with self.assertRaisesRegex(RuntimeError, "newer than supported"):
            Store(self.root / "sfss.db")


class EmergencyAdministratorTest(unittest.TestCase):
    """本机应急管理员：口令只能在主机上用 sfss-admin 设置或撤销；登录框只留给持有本地口令的账号。"""
    PASSWORD = "emergency-passphrase-1"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "data"
        initialize_data(self.root)
        self.store = Store(self.root / "sfss.db")
        self.password_file = Path(self.temp.name) / "password"
        self.password_file.write_text(self.PASSWORD + "\n")

    def tearDown(self):
        self.temp.cleanup()

    def test_init_admin_creates_a_dedicated_local_emergency_administrator(self):
        result = init_admin(str(self.root), str(self.password_file))
        self.assertEqual(("initialized", "admin", True), (result["status"], result["username"], result["created"]))
        row = self.store.one("SELECT global_admin,enabled,principal_type,role FROM users WHERE username='admin'")
        self.assertEqual((1, 1, "human", "admin"), (row["global_admin"], row["enabled"], row["principal_type"], row["role"]))
        self.assertEqual("1", self.store.get_config("admin_initialized", ""))
        auth = LocalAuthenticator({}, None, self.store)
        self.assertTrue(auth.login("admin", self.PASSWORD, "admin"))           # 登录框对应急管理员可用
        with self.assertRaisesRegex(AuthenticationError, "invalid username or password"):
            auth.login("wangwei1", self.PASSWORD, "admin")                     # 经 SSO 创建的账号没有本地口令
        self.assertFalse(init_admin(str(self.root), str(self.password_file))["created"])   # 再次执行即重置

    def test_init_admin_never_promotes_an_existing_ordinary_account(self):
        self.store.ensure_user("ops")                                           # 例如经 SSO 自动创建的普通账号
        with self.assertRaisesRegex(ValueError, "不是在用的平台管理员"):
            init_admin(str(self.root), str(self.password_file), "ops")
        self.assertIsNone(self.store.one("SELECT username FROM local_accounts WHERE username='ops'"))
        self.store.ensure_user("wangwei1", global_admin=True, role="admin")     # 已有的平台管理员可以被指定
        result = init_admin(str(self.root), str(self.password_file), "wangwei1")
        self.assertEqual(("wangwei1", False), (result["username"], result["created"]))
        self.password_file.write_text("short\n")
        with self.assertRaisesRegex(ValueError, "至少 8 位"):
            init_admin(str(self.root), str(self.password_file))

    def test_revoke_local_password_leaves_the_account_to_single_sign_on(self):
        init_admin(str(self.root), str(self.password_file))
        self.store.ensure_user("ops")
        with self.assertRaisesRegex(ValueError, "没有本地口令"):
            revoke_local_password(str(self.root), "ops")
        with self.assertRaisesRegex(ValueError, "至少保留一个"):
            revoke_local_password(str(self.root), "admin")                      # 此时它是唯一持有口令的管理员，不能撤
        init_admin(str(self.root), str(self.password_file), "wangwei1")
        auth = LocalAuthenticator({}, None, self.store)
        token = auth.login("wangwei1", self.PASSWORD, "admin")
        result = revoke_local_password(str(self.root), "wangwei1")
        self.assertEqual(("revoked", "wangwei1"), (result["status"], result["username"]))
        self.assertIsNone(self.store.one("SELECT username FROM local_accounts WHERE username='wangwei1'"))
        self.assertTrue(self.store.is_global_admin("wangwei1"))                 # SSO 平台管理员身份不受影响
        with self.assertRaisesRegex(AuthenticationError, "invalid username or password"):
            auth.login("wangwei1", self.PASSWORD, "admin")
        with self.assertRaises(AuthenticationError):
            auth.sessions.authenticate(token, "admin")                          # 已签发的本地会话随之失效
        self.assertTrue(auth.login("admin", self.PASSWORD, "admin"))
        event = self.store.one("SELECT actor,details FROM audit_events WHERE action='admin.local_password_revoked'")
        self.assertEqual("system", event["actor"]); self.assertIn("wangwei1", event["details"])


if __name__ == "__main__": unittest.main()
