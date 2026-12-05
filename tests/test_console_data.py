"""控制台显示的数据全部来自后端：区域目录、显示名、显示文字、实际生效的策略、网关心跳。

原则：前端不写死任何可配置或可变的值；页面上的修改落进数据库；显示读取接口返回的数据。
"""
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from sfss import labels
from sfss.db import Store
from tests import test_http

JSON = {"Content-Type": "application/json"}


class ConsoleDataTests(unittest.TestCase):
    setUp = test_http.HttpTest.setUp
    tearDown = test_http.HttpTest.tearDown
    request = test_http.HttpTest.request
    admin_token = test_http.HttpTest.admin_token
    restart_with = test_http.HttpTest.restart_with

    def me(self):
        status, _, payload = self.request("GET", "/v1/me", headers={
            "Authorization": "Bearer a", "X-Forwarded-Proto": "https", "X-SFSS-Gateway-Role": "admin"})
        self.assertEqual(200, status)
        return json.loads(payload)

    def zones(self):
        return {zone["id"]: zone for zone in self.me()["zones"]}

    def test_zone_catalogue_vocabulary_and_portal_titles_come_from_the_backend(self):
        me = self.me()
        self.assertEqual({"green": "绿区", "red": "红区", "admin": "管理区"},
                         {zone_id: zone["display_name"] for zone_id, zone in self.zones().items()})
        green = self.zones()["green"]
        self.assertEqual(["inbound_upload", "outbound_download"], green["effective_capabilities"])
        self.assertEqual(("deployment", "not_applicable"), (green["source"], green["health"]["status"]))   # 开发模式没有网关
        for group in ("object_states", "outbound_states", "audit_actions", "capabilities", "deployment_modes", "pages",
                      "scanners", "scanner_details", "kinds", "zone_health", "zone_sources", "directions"):
            self.assertEqual(labels.vocabulary()[group], me["labels"][group], group)
        self.assertEqual({"brand": "SFSS 绿区文件门户", "login": "登录绿区文件门户"}, me["portal_titles"]["green"])
        self.assertEqual("登录管理员后台", me["portal_titles"]["admin"]["login"])

    def test_zone_display_name_is_edited_on_the_page_and_stored_in_the_database(self):
        token = self.admin_token()

        def rename(name, who="admin"):
            body = json.dumps({"display_name": name}).encode()
            return self.request("PUT", "/v1/admin/zones/green", body, {
                "Authorization": f"Bearer {token if who == 'admin' else 'a'}", **JSON, "Content-Length": str(len(body))})

        status, _, payload = rename("  研发办公区 ")
        zone = json.loads(payload)
        self.assertEqual((200, "研发办公区", True), (status, zone["display_name"], zone["renamed"]))
        self.assertEqual("研发办公区", self.zones()["green"]["display_name"])
        self.assertEqual("SFSS 研发办公区文件门户", self.me()["portal_titles"]["green"]["brand"])
        row = self.service.store.one("SELECT display_name, updated_by FROM zone_display_names WHERE zone_id='green'")
        self.assertEqual(("研发办公区", "admin"), (row["display_name"], row["updated_by"]))
        event = self.service.store.one("SELECT details FROM audit_events WHERE action='admin.zone.rename' ORDER BY id DESC LIMIT 1")
        self.assertEqual(("绿区", "研发办公区"), tuple(json.loads(event["details"])[key] for key in ("before", "after")))
        # 改个名字不动配置指纹：生产环境里不该因为改名让数据面关闭
        self.assertEqual(0, self.service.store.one("SELECT COUNT(*) AS n FROM system_config WHERE key LIKE 'zone%'")["n"])
        # 校验与权限
        self.assertEqual(400, rename("x" * 33)[0])
        self.assertEqual(400, rename("bad\x1fname")[0])
        self.assertEqual(403, rename("越权", who="alice")[0])
        body = json.dumps({"display_name": "x"}).encode()
        self.assertEqual(404, self.request("PUT", "/v1/admin/zones/nope", body, {
            "Authorization": f"Bearer {token}", **JSON, "Content-Length": str(len(body))})[0])
        self.assertEqual("研发办公区", self.zones()["green"]["display_name"])
        # 留空即恢复默认名
        status, _, payload = rename("")
        self.assertEqual((200, "绿区", False), (status, json.loads(payload)["display_name"], json.loads(payload)["renamed"]))
        self.assertIsNone(self.service.store.one("SELECT 1 AS ok FROM zone_display_names WHERE zone_id='green'"))

    def test_effective_policy_is_computed_from_the_database(self):
        self.service.set_network_policy({"inbound_upload_cidrs": ["10.11.14.0/24"], "outbound_upload_cidrs": ["10.13.24.0/24"]}, "admin")
        self.service.store.set_config("scanners", "clamav", "admin")
        status, _, payload = self.request("GET", "/v1/admin/effective-policy", headers={"Authorization": f"Bearer {self.admin_token()}"})
        self.assertEqual(200, status)
        policy = json.loads(payload)
        inbound, outbound = policy["directions"]["inbound"], policy["directions"]["outbound"]
        self.assertEqual(("green", "red", True, ["10.11.14.0/24"]),
                         (inbound["source_zone"], inbound["destination_zone"], inbound["enabled"], inbound["upload_source_cidrs"]))
        self.assertEqual(["type_detection", "clamav", "release"], inbound["steps"])
        self.assertEqual((60, "上传后 1 分钟", None, "recognized_types_only"),
                         (inbound["retention_seconds"], inbound["retention_label"], inbound["approval"], inbound["classification"]))
        self.assertEqual(("local", 24), (outbound["approval"]["provider"], outbound["approval"]["timeout_hours"]))
        self.assertEqual(["GENERAL"], outbound["allowed_classifications"])       # 测试夹具的外发策略只允许 GENERAL
        self.assertEqual((["type_detection", "clamav", "classify", "approval", "release"], ["10.13.24.0/24"]),
                         (outbound["steps"], outbound["upload_source_cidrs"]))
        self.assertEqual({"clamav": "ClamAV"}, policy["scanner_names"])
        self.assertEqual("全部（内容类型必须可识别）", policy["classifications"]["recognized_types_only"])
        self.assertEqual(403, self.request("GET", "/v1/admin/effective-policy", headers={"Authorization": "Bearer a"})[0])

    def test_effective_policy_reports_a_direction_that_is_not_deployed(self):
        self.restart_with(replace(self.service.settings, deployment_mode="inbound"))
        self.assertEqual(["inbound_upload"], self.zones()["green"]["effective_capabilities"])
        status, _, payload = self.request("GET", "/v1/admin/effective-policy", headers={"Authorization": f"Bearer {self.admin_token()}"})
        policy = json.loads(payload)
        self.assertEqual((False, {}), (policy["directions"]["outbound"]["deployed"], {k: v for k, v in policy["directions"]["outbound"].items() if k != "deployed"}))

    def test_zone_health_follows_gateway_heartbeats(self):
        self.restart_with(replace(self.service.settings, require_trusted_proxy=True,
                                  trusted_zone_proxy_cidrs="127.0.0.1/32", require_forwarded_https=True))
        self.assertEqual("unknown", self.zones()["green"]["health"]["status"])
        beat = lambda zone=None: self.request("GET", "/v1/gateway/heartbeat", headers={
            "X-Forwarded-Proto": "https", **({"X-SFSS-Zone": zone, "X-SFSS-Gateway-Role": zone} if zone else {})})
        self.assertEqual(403, beat("nope")[0])                 # 不在注册表里的区域
        self.assertEqual(403, beat()[0])                        # 没有区域身份
        status, _, payload = beat("green")
        self.assertEqual((200, "green", 30), (status, json.loads(payload).get("zone"), json.loads(payload).get("interval_seconds")))
        health = self.zones()["green"]["health"]
        self.assertEqual(("healthy", 0), (health["status"], health["last_seen_seconds_ago"]))
        self.assertEqual("unknown", self.zones()["red"]["health"]["status"])
        self.service.gateway_seen["green"] -= self.service.GATEWAY_HEALTHY_SECONDS + 1
        self.assertEqual("stale", self.zones()["green"]["health"]["status"])
        # 管理区网关不带区域标识，身份在网关角色里（蓝区按证书写入）
        status, _, payload = self.request("GET", "/v1/gateway/heartbeat", headers={
            "X-Forwarded-Proto": "https", "X-SFSS-Zone": "", "X-SFSS-Gateway-Role": "admin"})
        self.assertEqual((200, "admin"), (status, json.loads(payload).get("zone")))
        self.assertEqual("healthy", self.zones()["admin"]["health"]["status"])

    def test_existing_database_gains_the_display_name_table_on_upgrade(self):
        with tempfile.TemporaryDirectory() as fresh:
            path = Path(fresh) / "sfss.db"
            Store(path)
            with sqlite3.connect(path) as db:                   # 一份停在 v13 的旧库
                db.execute("DROP TABLE zone_display_names")
                db.execute("UPDATE schema_metadata SET version=13 WHERE id=1")
            store = Store(path)
            self.assertEqual((15, 1), (store.schema_version(), store.one(
                "SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name='zone_display_names'")["n"]))


if __name__ == "__main__":
    unittest.main()
