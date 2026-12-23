"""unify_merge 双系统合并工具测试：停写/纯度/冲突失败关闭与审计锚点核对。"""
import importlib.util
import sqlite3
import tempfile
import unittest

import os  # noqa: E402
import stat  # noqa: E402
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("unify_merge", ROOT / "scripts/unify_merge.py")
MERGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MERGE)

from sfss.db import Store  # noqa: E402

OBJECT_ROW = ("INSERT INTO objects(id,uploader,filename,size,sha256,media_type,type_known,"
              "type_conflict,state,storage_path,created_at,updated_at,expires_at) "
              "VALUES('o1','alice','design.txt',4,'h','text/plain',1,0,'released','none',1,1,9999999999)")
TRANSFER_ROW = ("INSERT INTO outbound_transfers(id,uploader,filename,size,sha256,media_type,"
                "type_known,type_conflict,state,storage_path,created_at,updated_at) "
                "VALUES('t1','bob','release.txt',4,'h','text/plain',1,0,'released_to_green','none',1,1)")


class Fixture:
    """构造一对干净的单向系统数据库。"""

    def __init__(self, root: Path):
        self.root = root
        self.inbound_path = root / "inbound.db"
        self.outbound_path = root / "outbound.db"
        self.inbound = Store(self.inbound_path)
        self.outbound = Store(self.outbound_path)
        self.inbound.ensure_user("alice")
        self.outbound.ensure_user("bob")
        self.inbound.execute(OBJECT_ROW)
        self.outbound.execute(TRANSFER_ROW)
        self.outbound.execute("INSERT INTO outbound_policy(id,enabled,approval_provider,"
                              "updated_at,updated_by) VALUES(1,1,'local',1,'admin')")
        self.inbound.execute("INSERT INTO service_tokens(id,token_hash,label,username,zone,"
                             "permissions,created_at,expires_at,created_by) "
                             "VALUES('ti1','x','in-agent','alice','green','[\"inbound_upload\"]',1,9999999999,'admin')")
        self.outbound.execute("INSERT INTO service_tokens(id,token_hash,label,username,zone,"
                              "permissions,created_at,expires_at,created_by) "
                              "VALUES('to1','y','out-agent','bob','red','[\"outbound_upload\"]',1,9999999999,'admin')")
        self.inbound.audit(request_id="r1", actor="alice", action="object.upload",
                           object_id=None, outcome="success", source_zone="green",
                           remote_addr="127.0.0.1", details={})
        self.outbound.audit(request_id="r2", actor="bob", action="outbound.upload",
                            object_id=None, outcome="success", source_zone="red",
                            remote_addr="127.0.0.1", details={})
        self.quiesce(self.inbound_path)
        self.quiesce(self.outbound_path)

    @staticmethod
    def quiesce(path: Path):
        """模拟停写：checkpoint 并截断 WAL（生产中等价于停机后自动回收）。"""
        connection = sqlite3.connect(str(path))
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        connection.close()


class UnifyMergeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def make_fixture(self):
        return Fixture(self.root / "source")

    def run_merge(self, fixture, **kwargs):
        quiesce = kwargs.pop("quiesce", True)
        if quiesce:
            Fixture.quiesce(fixture.inbound_path)
            Fixture.quiesce(fixture.outbound_path)
        target = kwargs.pop("target", self.root / "merged.db")
        return MERGE.run(fixture.inbound_path, fixture.outbound_path, target,
                         kwargs.pop("backup_dir", self.root / "backup"), kwargs.pop("dry_run", False))

    def test_clean_merge_preserves_rows_and_anchors(self):
        fixture = self.make_fixture()
        report = self.run_merge(fixture)
        self.assertFalse(report["dry_run"])
        merged = Store(self.root / "merged.db")
        self.assertEqual(1, merged.one("SELECT COUNT(*) AS n FROM objects")["n"])
        self.assertEqual(1, merged.one("SELECT COUNT(*) AS n FROM outbound_transfers")["n"])
        self.assertEqual(2, merged.one("SELECT COUNT(*) AS n FROM users")["n"])
        self.assertEqual(2, merged.one("SELECT COUNT(*) AS n FROM service_tokens")["n"])
        marker = merged.one("SELECT details FROM audit_events WHERE action='system.merge'")
        self.assertIsNotNone(marker)
        self.assertIn("head", marker["details"])
        verify = merged.verify_audit_chain()
        self.assertEqual(fixture.inbound.verify_audit_chain()["events"] +
                         fixture.outbound.verify_audit_chain()["events"] + 1, verify["events"])

    def test_identical_shared_user_rows_merge_once(self):
        fixture = self.make_fixture()
        fixture.outbound.ensure_user("alice")
        report = self.run_merge(fixture)
        merged = Store(self.root / "merged.db")
        self.assertEqual(2, merged.one("SELECT COUNT(*) AS n FROM users")["n"])

    def test_active_sessions_abort_the_merge(self):
        fixture = self.make_fixture()
        fixture.inbound.execute("INSERT INTO auth_sessions(token_hash,username,auth_backend,zone,"
                                "created_at,expires_at,last_seen_at,revoked) "
                                "VALUES('x','alice','local','green',1,2,1,0)")
        with self.assertRaisesRegex(MERGE.MergeRefused, "logged out"):
            self.run_merge(fixture)
        self.assertFalse((self.root / "merged.db").exists())

    def test_conflicting_user_rows_abort_the_merge(self):
        fixture = self.make_fixture()
        fixture.outbound.ensure_user("alice", True)
        with self.assertRaisesRegex(MERGE.MergeRefused, "differ on both sides"):
            self.run_merge(fixture)
        self.assertFalse((self.root / "merged.db").exists())

    def test_cross_direction_records_abort_the_merge(self):
        fixture = self.make_fixture()
        fixture.outbound.execute(OBJECT_ROW.replace("'alice'", "'bob'"))
        with self.assertRaisesRegex(MERGE.MergeRefused, "purity"):
            self.run_merge(fixture)

    def test_conflicting_system_config_aborts(self):
        fixture = self.make_fixture()
        fixture.inbound.set_config("retention_hours", "24", "admin")
        fixture.outbound.set_config("retention_hours", "48", "admin")
        with self.assertRaisesRegex(MERGE.MergeRefused, "system_config"):
            self.run_merge(fixture)

    def test_nonempty_wal_aborts(self):
        fixture = self.make_fixture()
        Fixture.quiesce(fixture.inbound_path)
        Fixture.quiesce(fixture.outbound_path)
        (self.root / "source" / "inbound.db-wal").write_bytes(b"stale")
        with self.assertRaisesRegex(MERGE.MergeRefused, "wal"):
            self.run_merge(fixture, quiesce=False)

    def test_existing_target_aborts(self):
        fixture = self.make_fixture()
        target = self.root / "merged.db"
        target.write_bytes(b"existing")
        with self.assertRaisesRegex(MERGE.MergeRefused, "target"):
            MERGE.run(fixture.inbound_path, fixture.outbound_path, target, None, False)

    def test_dry_run_writes_nothing_and_reports_anchors(self):
        fixture = self.make_fixture()
        report = MERGE.run(fixture.inbound_path, fixture.outbound_path,
                           self.root / "merged.db", None, True)
        self.assertTrue(report["dry_run"])
        self.assertIn("head", report["anchors"]["inbound"])
        self.assertFalse((self.root / "merged.db").exists())

    def test_cli_reports_success_and_refusal(self):
        import subprocess, sys, json
        fixture = self.make_fixture()
        Fixture.quiesce(fixture.inbound_path)
        Fixture.quiesce(fixture.outbound_path)
        ok = subprocess.run([sys.executable, str(ROOT / "scripts/unify_merge.py"),
                             "--inbound", str(fixture.inbound_path),
                             "--outbound", str(fixture.outbound_path),
                             "--target", str(self.root / "cli.db")],
                            capture_output=True, text=True)
        self.assertEqual(0, ok.returncode, ok.stderr)
        self.assertIn('"target_audit"', ok.stdout)
        refused = subprocess.run([sys.executable, str(ROOT / "scripts/unify_merge.py"),
                                  "--inbound", str(fixture.inbound_path),
                                  "--outbound", str(fixture.outbound_path),
                                  "--target", str(self.root / "cli.db")],
                                 capture_output=True, text=True)
        self.assertEqual(2, refused.returncode)
        self.assertIn("merge refused", refused.stderr)


    def test_backups_of_the_databases_are_private(self):
        """合并前两份生产数据库的完整副本：目录 0700、文件一创建就是 0600。此前按进程掩码创建（0644），主机上任何
        账号都读得到红区文件名、审批记录和口令哈希（2026-12 的安全审计）。"""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sources = [root / name for name in ("inbound.db", "outbound.db")]
            for source in sources:
                source.write_bytes(b"sqlite format 3\0" + source.name.encode())
            previous = os.umask(0)
            try:
                MERGE.backup(sources, root / "backups")
            finally:
                os.umask(previous)
            self.assertEqual(0o700, stat.S_IMODE((root / "backups").stat().st_mode))
            self.assertEqual([0o600, 0o600], [stat.S_IMODE(path.stat().st_mode) for path in sorted((root / "backups").iterdir())])
            self.assertEqual(b"sqlite format 3\0inbound.db", (root / "backups" / "inbound.db").read_bytes())


if __name__ == "__main__":
    unittest.main()
