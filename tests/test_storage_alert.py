"""存储空间占用显示与提醒（2026-12-19）。

占用比例按“总容量 − 安全余量”算；提醒阈值保存即生效、不计入配置指纹；后台维护任务在跨越阈值时记审计并给
带邮箱的平台管理员发邮件，持续超阈值时每天再提醒一次，回落到阈值以下时记一条解除。邮件服务器沿用「审批流程」页
的设置，发不出去不影响提醒本身的状态，原因留在审计详情里。
"""
import io
import json
import tempfile
import unittest
from collections import namedtuple
from email.message import Message
from pathlib import Path
from types import MethodType
from unittest.mock import patch

from sfss import approval_workflow, labels, notify_email
from sfss.auth import LocalAuthenticator
from sfss.config import Settings
from sfss.db import Store
from sfss.jobs import InlineJobQueue
from sfss.scanners import MockScanner
from sfss.server import make_handler
from sfss.service import SFSSService

GIB = 1024 ** 3
Usage = namedtuple("usage", "total used free")
DAY = 24 * 3600


def disk(total_gib, free_gib):
    """一块 total_gib 的盘、剩 free_gib 可用：shutil.disk_usage 的替身。"""
    total, free = total_gib * GIB, free_gib * GIB
    return patch("shutil.disk_usage", return_value=Usage(total, total - free, free))


class StorageAlertCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.settings = Settings(data_dir=Path(self.temp.name), retention_seconds=60)
        self.store = Store(self.settings.data_dir / "sfss.db")
        self.store.ensure_user("admin", True)
        self.store.ensure_user("alice")
        self.store.ensure_user("bob", True)                  # 平台管理员，但没有邮箱地址
        self.service = SFSSService(self.settings, self.store, [MockScanner()], InlineJobQueue())
        self.handler_type = make_handler(self.service, LocalAuthenticator({"a": "alice"}, {"admin": "admin123"}, self.store))
        self.store.set_config("min_free_bytes", str(100 * GIB), "admin")

    def tearDown(self):
        self.temp.cleanup()

    def request(self, method, path, body=None, headers=None):
        handler = object.__new__(self.handler_type)
        handler.path = path
        handler.client_address = ("127.0.0.1", 12345)
        handler.rfile = io.BytesIO(body or b"")
        handler.wfile = io.BytesIO()
        handler.headers = Message()
        for key, value in (headers or {}).items():
            handler.headers[key] = value                 # Message 的赋值是追加：同一个头只能设一次
        if body is not None and "Content-Length" not in (headers or {}):
            handler.headers["Content-Length"] = str(len(body))
        captured = {"status": None}
        handler.send_response = MethodType(lambda this, status: captured.update(status=status), handler)
        handler.send_header = MethodType(lambda this, key, value: None, handler)
        handler.end_headers = MethodType(lambda this: None, handler)
        handler.handle_method(method)
        return captured["status"], handler.wfile.getvalue()

    def admin_token(self):
        body = json.dumps({"username": "admin", "password": "admin123"}).encode()
        status, payload = self.request("POST", "/v1/auth/login", body, {
            "Content-Type": "application/json", "Content-Length": str(len(body))})
        self.assertEqual(200, status)
        return json.loads(payload)["token"]

    def events(self, prefix="storage."):
        return [(row["action"], json.loads(row["details"])) for row in self.store.all(
            "SELECT action, details FROM audit_events WHERE action LIKE ? ORDER BY id", (prefix + "%",))]

    def enable_mail(self):
        clean = approval_workflow.validate({"enabled": False, "name": "外发审批", "levels": [], "portals": {"green": True}, "email": {
            "notify": True, "host": "smtp.example.internal", "sender": "sfss@example.internal"}}, self.settings.zone_registry)
        approval_workflow.save(self.store, clean, "admin", self.settings.zone_registry)


class StorageSpaceTest(StorageAlertCase):
    def test_used_percent_is_taken_against_the_capacity_left_after_the_reserve(self):
        with disk(200, 194):                                  # 200 GiB 的盘，安全余量 100 GiB：能放文件的只有 100 GiB
            space = self.service.storage_space()
        self.assertEqual([space["total_bytes"], space["reserve_bytes"], space["capacity_bytes"]],
                         [200 * GIB, 100 * GIB, 100 * GIB])
        self.assertEqual([space["consumed_bytes"], space["used_percent"], space["alert_percent"], space["alert"]],
                         [6 * GIB, 6, 80, False])
        self.assertEqual(space["available_bytes"], 94 * GIB)   # 原有字段不变：空余减去安全余量
        for free, expected in ((101, 99), (100, 100), (15, 100)):   # 空余正好等于安全余量时上传被拒：100%
            with disk(200, free):
                space = self.service.storage_space()
            self.assertEqual([space["used_percent"], space["alert"]], [expected, expected >= 80], free)
        self.store.set_config("min_free_bytes", str(300 * GIB), "admin")   # 安全余量比整块盘还大：没有可用空间
        with disk(200, 150):
            self.assertEqual([self.service.storage_space()["capacity_bytes"], self.service.storage_space()["used_percent"]], [0, 100])

    def test_the_threshold_is_saved_per_deployment_and_is_not_sealed(self):
        self.assertEqual(80, self.service.storage_alert_percent())                 # 没有设置过：80%
        fingerprint = lambda: self.settings.configuration_fingerprint(self.settings.sealed_configuration(self.store))
        before = fingerprint()
        for value, expected in (("90", 90), ("1", 1), ("99", 99), ("0", 80), ("100", 80), ("abc", 80)):
            self.store.set_config("storage_alert_percent", value, "admin")
            self.assertEqual(expected, self.service.storage_alert_percent(), value)
        self.assertEqual(before, fingerprint(), "changing the alert threshold must not break the seal")
        self.store.set_config("min_free_bytes", str(50 * GIB), "admin")            # 安全余量是封存配置：改了指纹就变
        self.assertNotEqual(before, fingerprint())

    def test_the_alert_is_raised_once_reminded_daily_and_cleared(self):
        now = 1_800_000_000
        with disk(200, 150):                                                       # 50%：低于阈值
            self.assertEqual({}, self.service.storage_alert_check(now))
        self.assertEqual([], self.events())
        with disk(200, 15):                                                         # 100%：越过阈值
            stats = self.service.storage_alert_check(now)
        self.assertEqual([stats["storage_alert_raised"], stats["storage_alert_reminded"],
                          stats["storage_alert_mail_sent"], stats["storage_alert_mail_failed"]], [1, 0, 0, 0])
        raised = self.events()
        self.assertEqual([action for action, _ in raised], ["storage.alert_raised"])
        self.assertEqual([raised[0][1]["used_percent"], raised[0][1]["alert_percent"], raised[0][1]["available_bytes"]],
                         [100, 80, 0])
        self.assertEqual(raised[0][1]["mail"], {"skipped": "邮件通知未启用"})          # 没有启用邮件：横幅和审计照常，原因留档
        with disk(200, 15):                                                         # 一直高于阈值：一天之内不再重复
            self.assertEqual({}, self.service.storage_alert_check(now + 60))
        with disk(200, 15):                                                         # 满一天：再提醒一次
            self.assertEqual({"storage_alert_raised": 0, "storage_alert_reminded": 1,
                              "storage_alert_mail_sent": 0, "storage_alert_mail_failed": 0},
                             self.service.storage_alert_check(now + DAY))
        self.assertEqual([action for action, _ in self.events()],
                         ["storage.alert_raised", "storage.alert_reminded"])
        with disk(200, 150):                                                        # 回落：记一条解除，不发邮件
            self.assertEqual({"storage_alert_cleared": 1}, self.service.storage_alert_check(now + DAY + 60))
            self.assertEqual({}, self.service.storage_alert_check(now + DAY + 120))
        with disk(200, 15):                                                         # 再次越过：重新提醒
            self.service.storage_alert_check(now + DAY + 180)
        self.assertEqual([action for action, _ in self.events()],
                         ["storage.alert_raised", "storage.alert_reminded", "storage.alert_cleared", "storage.alert_raised"])

    def test_the_mail_goes_to_administrators_with_an_address_and_failures_are_recorded(self):
        now = 1_800_000_000
        self.store.execute("UPDATE users SET email='admin@example.internal' WHERE username='admin'")
        self.enable_mail()
        with disk(200, 15), patch.object(notify_email, "_password", return_value="secret", create=True), \
                patch.object(notify_email, "send") as send:
            send.side_effect = None
            self.service.storage_alert_check(now)
        self.assertEqual(send.call_count, 1)                                       # bob 没有邮箱：只发给 admin
        self.assertEqual(send.call_args.args[3], "admin@example.internal")
        self.assertEqual([send.call_args.args[4], send.call_args.kwargs["kind"]],
                         ["【SFSS】存储空间提醒：已占用 100%（提醒阈值 80%）", "storage"])
        self.assertIn("还能放 0 B", send.call_args.args[5])
        self.assertEqual(self.events()[0][1]["mail"], {"sent": ["admin@example.internal"], "failed": []})
        with disk(200, 15), patch.object(notify_email, "_password", return_value="secret", create=True), \
                patch.object(notify_email, "send") as send:
            send.side_effect = OSError("connection refused")                        # 发不出去：不抛出，原因记进审计
            stats = self.service.storage_alert_check(now + DAY)
        self.assertEqual([stats["storage_alert_reminded"], stats["storage_alert_mail_failed"]], [1, 1])
        self.assertEqual(self.events()[-1][1]["mail"], {"sent": [], "failed": ["admin@example.internal: OSError: connection refused"]})
        self.store.execute("UPDATE users SET email='' WHERE username='admin'")
        with disk(200, 15), patch.object(notify_email, "_password", return_value="secret", create=True), \
                patch.object(notify_email, "send") as send:
            self.service.storage_alert_check(now + 2 * DAY)                     # 又满一天：要再提醒，但已没有收件人
        self.assertEqual(send.call_count, 0)
        self.assertEqual(self.events()[-1][1]["mail"], {"skipped": "没有带邮箱地址的平台管理员"})

    def test_run_maintenance_runs_the_alert_check_before_the_expiry_work(self):
        with disk(200, 15):
            self.service.run_maintenance()
        self.assertEqual([action for action, _ in self.events()], ["storage.alert_raised"])


class StorageAlertHttpTest(StorageAlertCase):
    def test_the_storage_page_data_the_threshold_endpoint_and_the_me_flag(self):
        token = self.admin_token()
        with disk(200, 15):
            status, payload = self.request("GET", "/v1/admin/storage-config", headers={"Authorization": f"Bearer {token}"})
            self.assertEqual(200, status)
            space = json.loads(payload)["space"]
            self.assertEqual([space["used_percent"], space["alert_percent"], space["alert"]], [100, 80, True])
            status, payload = self.request("GET", "/v1/me", headers={"Authorization": f"Bearer {token}"})
            self.assertEqual(json.loads(payload)["storage_alert"], space)          # 横幅与存储管理页看到的是同一份数据
            status, payload = self.request("PUT", "/v1/admin/storage-alert", json.dumps({"percent": 85}).encode(), {
                "Authorization": f"Bearer {token}", "Content-Type": "application/json"})
            self.assertEqual(200, status)
            self.assertEqual([json.loads(payload)["percent"], json.loads(payload)["space"]["alert_percent"],
                              json.loads(payload)["space"]["alert"]], [85, 85, True])
            self.assertEqual([(row["action"], json.loads(row["details"])) for row in self.store.all(
                "SELECT action, details FROM audit_events WHERE action='admin.storage_alert.update'")],
                [("admin.storage_alert.update", {"before": 80, "after": 85})])
            for value in (0, 100, "abc", None):
                body = json.dumps({} if value is None else {"percent": value}).encode()
                status, _ = self.request("PUT", "/v1/admin/storage-alert", body, {
                    "Authorization": f"Bearer {token}", "Content-Type": "application/json"})
                self.assertEqual(400, status, value)
            self.assertEqual(85, self.service.storage_alert_percent())             # 被拒绝的保存不改动原值
        with disk(200, 150):
            status, payload = self.request("GET", "/v1/admin/storage-config", headers={"Authorization": f"Bearer {token}"})
            self.assertEqual(json.loads(payload)["space"]["alert"], False)
            status, payload = self.request("GET", "/v1/me", headers={"Authorization": f"Bearer {token}"})
            self.assertEqual([json.loads(payload)["storage_alert"]["used_percent"],
                              json.loads(payload)["storage_alert"]["alert"]], [50, False])

    def test_the_threshold_and_the_flag_are_for_platform_administrators_only(self):
        self.assertEqual(403, self.request("PUT", "/v1/admin/storage-alert", b'{"percent": 70}', {
            "Authorization": "Bearer a", "Content-Type": "application/json"})[0])
        self.assertEqual(80, self.service.storage_alert_percent())
        status, payload = self.request("GET", "/v1/me", headers={"Authorization": "Bearer a"})
        self.assertEqual(200, status)
        self.assertIsNone(json.loads(payload)["storage_alert"])                    # 普通用户拿不到这项：页面上不会有横幅

    def test_the_overview_and_the_metrics_carry_the_same_numbers(self):
        token = self.admin_token()
        with disk(200, 15):
            status, payload = self.request("GET", "/v1/admin/overview", headers={"Authorization": f"Bearer {token}"})
            self.assertEqual([json.loads(payload)["storage"]["used_percent"], json.loads(payload)["storage"]["alert"]], [100, True])
            status, payload = self.request("GET", "/metrics")
        text = payload.decode()
        self.assertIn('sfss_storage_bytes{kind="capacity"} 107374182400', text)
        self.assertIn('sfss_storage_used_percent 100', text)
        self.assertIn("sfss_storage_alert 1", text)

    def test_every_new_audit_action_has_a_name_and_the_mail_header_names_its_kind(self):
        names = labels.vocabulary()["audit_actions"]
        for action in ("admin.storage_alert.update", "storage.alert_raised", "storage.alert_reminded", "storage.alert_cleared"):
            self.assertTrue(names.get(action), action)
        self.assertEqual(notify_email.send.__defaults__, ("approval",))              # 审批通知的类别不变


class FormatBytesTest(unittest.TestCase):
    def test_capacities_are_written_in_readable_units(self):
        cases = {0: "0 B", 1023: "1023 B", 1536: "1.5 KB", 200 * GIB: "200.0 GB",
                 2 * 1024 * GIB: "2.0 TB", 5 * 1024 * 1024 * GIB: "5120.0 TB"}
        for count, expected in cases.items():
            self.assertEqual(expected, notify_email.format_bytes(count), count)
