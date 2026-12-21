"""审计日志：动作名的覆盖、按条件查询与导出、封存指纹与启动停止的审计记录（2026-12-21）。

- 管理台「审计日志」此前只有最近 500 条、不能筛选，要完整的只能停服后在主机上 export-audit。现在 GET /v1/admin/audit
  支持按动作、操作者、结果、区域、对象、起止时间查询，format=csv 导出当前条件下的全部事件（上限 AUDIT_EXPORT_LIMIT 条）。
- 主机命令 fingerprint（sfss-admin config-fingerprint）和核心的启动、停止此前不写审计，在系统里查不到；现在各记一条。
- 有 13 个一直在写的审计动作没有中文名称，页面上显示的是英文键名；这里按语法树扫一遍，守住“每个动作都有名称”。
"""
import ast
import csv
import io
import json
import re
import tempfile
import threading
import time
import unittest
from email.message import Message
from pathlib import Path
from types import MethodType
from unittest.mock import patch
from urllib.parse import quote

from sfss import labels, server
from sfss.auth import LocalAuthenticator
from sfss.config import Settings
from sfss.db import Store
from sfss.jobs import InlineJobQueue
from sfss.operations import config_fingerprint
from sfss.scanners import MockScanner
from sfss.server import make_handler, record_lifecycle, shutdown_handler
from sfss.service import SFSSService


class AuditNamesTest(unittest.TestCase):
    """代码里写进审计的每个动作、每个场所，在 labels 里都要有名称，否则「审计日志」显示英文键名。"""

    ACTION = re.compile(r"^(object|outbound|upload|session|request|admin|platform|approval|scan|payload|storage|audit"
                        r"|service_token|ldap_sync|agent|release)\.[a-z][a-z0-9_.]+$")
    NOT_ACTIONS = {"admin.object.", "admin.outbound."}        # 路由前缀，不是审计动作

    def written_actions(self):
        found = {}
        class Visitor(ast.NodeVisitor):
            def visit_Constant(self, node):
                if isinstance(node.value, str) and self.ACTION.match(node.value) and node.value not in self.NOT_ACTIONS:
                    found.setdefault(node.value, set()).add(self.module)
        for path in sorted((Path(__file__).resolve().parents[1] / "src" / "sfss").glob("*.py")):
            if path.name.startswith(("pg_", "v2_", "api_v2", "labels")):
                continue
            visitor = Visitor(); visitor.ACTION, visitor.NOT_ACTIONS, visitor.module = self.ACTION, self.NOT_ACTIONS, path.name
            visitor.visit(ast.parse(path.read_text(encoding="utf-8")))
        return found

    def test_every_audit_action_written_by_the_code_has_a_name(self):
        written = self.written_actions()
        self.assertGreater(len(written), 100)
        missing = sorted(action for action in written if action not in labels.AUDIT_ACTIONS)
        self.assertEqual([], missing, f"audit actions without a name in labels.py (the console shows the raw key): {missing}")

    def test_every_place_written_into_the_audit_log_has_a_name(self):
        zones = set()
        for path in (Path(__file__).resolve().parents[1] / "src" / "sfss").glob("*.py"):
            if path.name.startswith(("pg_", "v2_", "api_v2", "labels")):
                continue
            zones.update(re.findall(r"source_zone\s*=\s*[\"']([a-z]+)[\"']", path.read_text(encoding="utf-8")))
        known = set(labels.AUDIT_PLACES) | set(labels.ZONES) | {"red", "green", "admin", "inbound", "outbound", "development"}
        self.assertEqual([], sorted(zones - known), "audit places without a name")
        self.assertIn("shutdown", labels.AUDIT_PLACES)

    def test_the_host_operations_are_named_in_people_s_words(self):
        names = labels.vocabulary()["audit_actions"]
        for action in ("admin.access_policy.updated", "admin.initialized", "platform.configuration.resealed",
                       "platform.started", "platform.stopped", "audit.export", "object.payload_purged", "outbound.scan.error"):
            self.assertTrue(names.get(action), action)


class AuditLogCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.settings = Settings(data_dir=Path(self.temp.name), retention_seconds=60)
        self.store = Store(self.settings.data_dir / "sfss.db")
        self.store.ensure_user("admin", True)
        self.store.ensure_user("alice")
        self.service = SFSSService(self.settings, self.store, [MockScanner()], InlineJobQueue())
        self.handler_type = make_handler(self.service, LocalAuthenticator({"a": "alice"}, {"admin": "admin123"}, self.store))
        body = json.dumps({"username": "admin", "password": "admin123"}).encode()
        self.admin = json.loads(self.request("POST", "/v1/auth/login", body)[2])["token"]
        self.base = self.store.one("SELECT COUNT(*) AS n FROM audit_events")["n"]
        self.event(1, "object.upload", "alice", "green", details={"filename": "a.txt"})
        self.event(2, "object.upload", "bob", "green", details={"filename": "b.txt"})
        self.event(3, "object.download", "alice", "red", outcome="denied")

    def tearDown(self):
        self.temp.cleanup()

    def event(self, offset, action, actor, zone, outcome="success", details=None):
        self.store.audit(request_id=f"event-{offset}-{time.time_ns()}", actor=actor, action=action, object_id=None,
                         outcome=outcome, source_zone=zone, remote_addr="127.0.0.1", details=details or {})

    def request(self, method, path, body=None, token=None):
        handler = object.__new__(self.handler_type)
        handler.path = path
        handler.client_address = ("127.0.0.1", 12345)
        handler.rfile = io.BytesIO(body or b"")
        handler.wfile = io.BytesIO()
        handler.headers = Message()
        if token:
            handler.headers["Authorization"] = f"Bearer {token}"
        if body is not None:
            handler.headers["Content-Length"] = str(len(body))
        captured = {"status": None, "headers": {}}
        handler.send_response = MethodType(lambda this, status: captured.update(status=status), handler)
        handler.send_header = MethodType(lambda this, key, value: captured["headers"].__setitem__(key, value), handler)
        handler.end_headers = MethodType(lambda this: None, handler)
        handler.handle_method(method)
        return captured["status"], captured["headers"], handler.wfile.getvalue()


class AuditQueryTest(AuditLogCase):
    def test_without_filters_the_latest_events_come_first(self):
        status, _, payload = self.request("GET", "/v1/admin/audit", token=self.admin)
        document = json.loads(payload)
        self.assertEqual(200, status)
        self.assertEqual([500, {}], [document["limit"], document["filters"]])
        actions = [event["action"] for event in document["events"]]
        self.assertEqual(["object.download", "object.upload"], actions[:2])      # 最新的在前
        self.assertLessEqual(len(document["events"]), 500)

    def test_filters_narrow_the_list_and_are_echoed_back(self):
        status, _, payload = self.request("GET", "/v1/admin/audit?action=object.upload&actor=alice", token=self.admin)
        document = json.loads(payload)
        self.assertEqual([event["actor"] for event in document["events"]], ["alice"])
        self.assertEqual({"action": "object.upload", "actor": "alice"}, document["filters"])
        status, _, payload = self.request("GET", "/v1/admin/audit?outcome=denied", token=self.admin)
        document = json.loads(payload)
        self.assertEqual([event["action"] for event in document["events"]], ["object.download"])
        status, _, payload = self.request("GET", "/v1/admin/audit?zone=green&limit=1", token=self.admin)
        document = json.loads(payload)
        self.assertEqual([len(document["events"]), document["limit"]], [1, 1])
        future = int(time.time()) + 3600
        status, _, payload = self.request("GET", f"/v1/admin/audit?since={future}", token=self.admin)
        self.assertEqual([], json.loads(payload)["events"])

    def test_bad_filters_are_refused_before_the_database_is_read(self):
        for query in ("limit=0", "limit=1001", "limit=abc", "since=yesterday", "until=-5", "since=" + "1" * 13):
            status, _, payload = self.request("GET", f"/v1/admin/audit?{query}", token=self.admin)
            self.assertEqual(400, status, query)
            self.assertIn("error", json.loads(payload))

    def test_reading_the_audit_log_is_for_platform_administrators_and_is_audited(self):
        self.assertEqual(403, self.request("GET", "/v1/admin/audit", token="a")[0])
        before = self.store.one("SELECT COUNT(*) AS n FROM audit_events WHERE action='audit.list'")["n"]
        self.request("GET", "/v1/admin/audit?action=object.upload", token=self.admin)
        latest = self.store.one("SELECT details FROM audit_events WHERE action='audit.list' ORDER BY id DESC LIMIT 1")
        self.assertEqual({"filters": {"action": "object.upload"}, "count": 2}, json.loads(latest["details"]))
        self.assertEqual(before + 1, self.store.one("SELECT COUNT(*) AS n FROM audit_events WHERE action='audit.list'")["n"])


class AuditExportTest(AuditLogCase):
    def export(self, query="", token=None):
        status, headers, payload = self.request("GET", f"/v1/admin/audit?format=csv{query}", token=token or self.admin)
        return status, headers, payload

    def test_csv_holds_the_matching_events_with_a_header_and_a_byte_order_mark(self):
        status, headers, payload = self.export("&action=object.upload")
        self.assertEqual(200, status)
        self.assertEqual(headers["Content-Type"], "text/csv; charset=utf-8")
        self.assertRegex(headers["Content-Disposition"], r'^attachment; filename="sfss-audit-\d{8}-\d{6}\.csv"$')
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertTrue(payload.startswith(b"\xef\xbb\xbf"))                         # 表格软件靠 BOM 认出 UTF-8
        rows = list(csv.reader(io.StringIO(payload.decode("utf-8-sig"))))
        self.assertEqual(rows[0], ["编号", "时间（UTC）", "纪元秒", "操作者", "动作", "结果", "区域", "对象", "来源地址", "请求编号", "详情"])
        self.assertEqual([[row[3], row[4]] for row in rows[1:]], [["bob", "object.upload"], ["alice", "object.upload"]])
        self.assertEqual(json.loads(rows[1][10]), {"filename": "b.txt"})
        self.assertRegex(rows[1][1], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        export_event = self.store.one("SELECT details FROM audit_events WHERE action='audit.export' ORDER BY id DESC LIMIT 1")
        self.assertEqual({"filters": {"action": "object.upload"}, "count": 2}, json.loads(export_event["details"]))

    def test_cells_that_a_spreadsheet_would_take_for_a_formula_are_neutralised(self):
        self.store.audit(request_id=f"formula-{time.time_ns()}", actor="=1+1", action="object.upload", object_id="@cmd",
                         outcome="success", source_zone="green", remote_addr="127.0.0.1", details={"note": "-2+3", "plain": "ok"})
        status, _, payload = self.export(f"&actor={quote('=1+1')}")
        row = list(csv.reader(io.StringIO(payload.decode("utf-8-sig"))))[1]
        self.assertEqual([row[3], row[7]], ["'=1+1", "'@cmd"])                       # 操作者、对象来自用户输入
        self.assertEqual(json.loads(row[10]), {"note": "-2+3", "plain": "ok"})        # 详情是原样的 JSON，不改动
        self.assertEqual(403, self.export(token="a")[0])

    def test_an_export_that_would_be_too_large_is_refused_not_truncated(self):
        with patch.object(server, "AUDIT_EXPORT_LIMIT", 2):
            status, _, payload = self.export()
        self.assertEqual(413, status)
        self.assertIn("narrow the filter", json.loads(payload)["error"])
        self.assertEqual(0, self.store.one("SELECT COUNT(*) AS n FROM audit_events WHERE action='audit.export'")["n"])
        with patch.object(server, "AUDIT_EXPORT_LIMIT", 3):
            self.assertEqual(200, self.export("&action=object.upload")[0])          # 正好等于上限：可以导出


class LifecycleAuditTest(AuditLogCase):
    def latest(self, action):
        return self.store.one("SELECT actor, source_zone, outcome, details FROM audit_events WHERE action=? ORDER BY id DESC LIMIT 1", (action,))

    def test_starting_and_stopping_leave_a_record(self):
        record_lifecycle(self.service, "started", listener="http://127.0.0.1:8080")
        row = self.latest("platform.started")
        details = json.loads(row["details"])
        self.assertEqual([row["actor"], row["source_zone"], row["outcome"]], ["system", "startup", "success"])
        self.assertEqual([details["listener"], details["scanners"], details["auth_backend"]], ["http://127.0.0.1:8080", ["mock"], "local"])
        self.assertEqual(details["configuration"]["accepted"], True)                  # 开发模式没有封存：总是已接受
        self.assertEqual(details["configuration"]["sha256"], self.settings.configuration_fingerprint(
            self.settings.sealed_configuration(self.store)))
        calls = []
        server = type("Server", (), {"shutdown": lambda self: calls.append("shutdown")})()
        event = threading.Event()
        shutdown_handler(server, event, lambda signum: record_lifecycle(self.service, "stopped", signal=signum))(15, None)
        row = self.latest("platform.stopped")
        self.assertEqual([row["source_zone"], json.loads(row["details"])["signal"]], ["shutdown", 15])
        self.assertTrue(event.is_set())
        shutdown_handler(server, threading.Event())(2, None)                          # 没给回调：照常停止
        shutdown_handler(server, threading.Event(), lambda signum: (_ for _ in ()).throw(RuntimeError("x")))(9, None)   # 回调出错也照常
        deadline = time.time() + 5
        while len(calls) < 3 and time.time() < deadline:
            time.sleep(0.01)
        self.assertEqual(3, len(calls))

    def test_a_start_that_cannot_write_the_record_still_starts(self):
        with patch.object(Store, "audit", side_effect=OSError("disk full")):
            record_lifecycle(self.service, "started")                                  # 不抛出：启动不被一条审计记录挡住
        self.assertIsNone(self.latest("platform.started"))

    def test_sealing_the_fingerprint_is_recorded_with_the_new_fingerprint(self):
        before = self.store.one("SELECT COUNT(*) AS n FROM audit_events WHERE action='platform.configuration.resealed'")["n"]
        first = config_fingerprint(self.settings.data_dir, self.settings)
        second = config_fingerprint(self.settings.data_dir, self.settings)
        self.assertEqual(first["sha256"], second["sha256"])                            # 审计事件不计入指纹
        row = self.latest("platform.configuration.resealed")
        self.assertEqual([row["actor"], row["source_zone"]], ["system", "local"])
        self.assertEqual(json.loads(row["details"]), {"sha256": first["sha256"], "release_id": first["release_id"], "python": first["python"]})
        self.assertEqual(before + 2, self.store.one("SELECT COUNT(*) AS n FROM audit_events WHERE action='platform.configuration.resealed'")["n"])

    def test_the_new_records_show_up_in_the_console_with_their_names(self):
        record_lifecycle(self.service, "started")
        config_fingerprint(self.settings.data_dir, self.settings)
        status, _, payload = self.request("GET", "/v1/admin/audit?action=platform.started", token=self.admin)
        self.assertEqual([len(json.loads(payload)["events"])], [1])
        names = labels.vocabulary()["audit_actions"]
        self.assertEqual([names["platform.started"], names["platform.configuration.resealed"]], ["服务启动", "重新封存配置指纹（主机命令）"])


if __name__ == "__main__":
    unittest.main()
