"""网络访问白名单：数据库记录、校验规则、主机命令、审计与生产预检。

规则：白名单保存在数据库里，只能在主机上用命令写入（网页只读）；管理面的来源检查以这条记录为准。
"""
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from sfss import access_policy
from sfss.config import Settings
from sfss.db import Store
from sfss.operations import (OperationError, acquire_runtime_lock, preflight,
                             set_access_policy, show_access_policy)

FINGERPRINT_ROWS = "SELECT key,value FROM system_config ORDER BY key"


class AccessPolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.settings = Settings(data_dir=self.root)
        self.store = Store(self.root / "sfss.db")

    def tearDown(self):
        self.temp.cleanup()

    def test_rules_reject_unsafe_or_inconsistent_networks(self):
        cases = [([], [], [], "1 to 100"),
                 (["0.0.0.0/0"], [], [], "every address"),
                 (["::/0"], [], [], "every address"),
                 (["not-a-network"], [], [], "invalid network"),
                 ([f"10.{octet}.0.0/16" for octet in range(101)], [], [], "1 to 100"),
                 ("10.0.0.0/8", [], [], "must be a list"),
                 (["10.0.0.0/8"], ["10.1.0.0/16"], [], "both the green and the red"),
                 (["10.0.0.0/8"], [], ["10.1.0.0/16"], "both the green and the red"),
                 (["10.0.0.0/8"], ["10.1.0.0/16"], ["10.1.2.0/24"], "must not overlap")]
        for management, green, red, message in cases:
            with self.subTest(management=management, green=green, red=red), \
                 self.assertRaisesRegex(access_policy.AccessPolicyError, message):
                access_policy.build(management, green, red)
        # 主机位被规范化成网段，重复项与空白被去掉
        record = access_policy.build([" 10.0.0.7/24 ", "10.0.0.0/24"], ["10.11.14.1/24"], ["10.13.24.0/24"])
        self.assertEqual({"management_source_cidrs": ["10.0.0.0/24"], "landing_green_cidrs": ["10.11.14.0/24"],
                          "landing_red_cidrs": ["10.13.24.0/24"], "green_portal_cidrs": [], "red_portal_cidrs": []}, record)
        # 门户自己的访问来源：可以只给一边、可以两边都有同一个网段；主机位被规范化
        portals = access_policy.build(["10.11.70.0/24"], None, None, ["10.13.24.5/24"], ["10.13.24.0/24", "10.11.24.0/24"])
        self.assertEqual((["10.13.24.0/24"], ["10.13.24.0/24", "10.11.24.0/24"]),
                         (portals["green_portal_cidrs"], portals["red_portal_cidrs"]))
        with self.assertRaisesRegex(access_policy.AccessPolicyError, "green portal source networks: invalid network"):
            access_policy.build(["10.11.70.0/24"], None, None, ["10.13.24.0/40"], None)
        with self.assertRaisesRegex(access_policy.AccessPolicyError, "green portal source networks must not include every address"):
            access_policy.build(["10.11.70.0/24"], None, None, ["::/0"], None)
        # 这一版之前的记录没有门户名单这两项：照样读得出来，是空名单（不限制）
        self.store.set_config(access_policy.KEY, json.dumps({"management_source_cidrs": ["10.11.70.0/24"],
                                                            "landing_green_cidrs": ["10.11.14.0/24"], "landing_red_cidrs": ["10.13.24.0/24"]}), "test")
        old = access_policy.read(self.store)
        self.assertEqual(([], []), (old["green_portal_cidrs"], old["red_portal_cidrs"]))

    def test_record_is_written_with_audit_and_counts_toward_the_configuration_fingerprint(self):
        self.assertIsNone(access_policy.read(self.store))
        fallback = access_policy.effective(self.store, self.settings)
        self.assertEqual((False, ["127.0.0.1/32", "::1/128"]), (fallback["recorded"], fallback["management_source_cidrs"]))
        sealed = self.settings.configuration_fingerprint(self.store.all(FINGERPRINT_ROWS))
        written = access_policy.write(self.store, ["10.11.70.0/24", "10.13.70.0/24 "],
                                      ["10.11.14.0/24"], ["10.13.24.0/24"])
        self.assertEqual(["10.11.70.0/24", "10.13.70.0/24"], written["management_source_cidrs"])
        record = access_policy.read(self.store)
        self.assertEqual(("system", True), (record["updated_by"], access_policy.effective(self.store, self.settings)["recorded"]))
        event = self.store.one("SELECT actor, action, details FROM audit_events WHERE action='admin.access_policy.updated'")
        details = json.loads(event["details"])
        self.assertEqual((None, ["10.11.14.0/24"]), (details["before"], details["after"]["landing_green_cidrs"]))
        self.assertNotEqual(sealed, self.settings.configuration_fingerprint(self.store.all(FINGERPRINT_ROWS)))

    def test_damaged_record_fails_closed(self):
        self.store.set_config(access_policy.KEY, "{not json", "test")
        with self.assertRaisesRegex(access_policy.AccessPolicyError, "not valid JSON"):
            access_policy.read(self.store)
        self.store.set_config(access_policy.KEY, json.dumps({"management_source_cidrs": ["0.0.0.0/0"]}), "test")
        with self.assertRaisesRegex(access_policy.AccessPolicyError, "invalid"):
            access_policy.read(self.store)

    def test_host_command_records_the_initial_values_then_changes_only_what_is_given(self):
        seeded = set_access_policy(str(self.root), "10.11.70.0/24,10.13.70.0/24", "10.11.14.0/24", "10.13.24.0/24", initial=True)
        self.assertEqual(("initialized", ["10.11.70.0/24", "10.13.70.0/24"]),
                         (seeded["status"], seeded["access_policy"]["management_source_cidrs"]))
        # --initial 只在没有记录时写入：绝不用部署时的旧值覆盖之后在主机上改过的记录
        self.assertEqual("unchanged", set_access_policy(str(self.root), "192.0.2.0/24", "", "", initial=True)["status"])
        changed = set_access_policy(str(self.root), management="10.11.70.0/24,10.13.13.156/32")
        self.assertEqual(("updated", ["10.11.70.0/24", "10.13.70.0/24"], ["10.11.70.0/24", "10.13.13.156/32"]),
                         (changed["status"], changed["before"]["management_source_cidrs"],
                          changed["access_policy"]["management_source_cidrs"]))
        shown = show_access_policy(str(self.root), self.settings)          # 没给出的列表保持不变
        self.assertEqual((True, ["10.11.70.0/24", "10.13.13.156/32"], ["10.11.14.0/24"], ["10.13.24.0/24"]),
                         (shown["recorded"], shown["management_source_cidrs"], shown["landing_green_cidrs"], shown["landing_red_cidrs"]))
        actions = [row["action"] for row in self.store.all(
            "SELECT action FROM audit_events WHERE action LIKE 'admin.access_policy.%' ORDER BY id")]
        self.assertEqual(["admin.access_policy.initialized", "admin.access_policy.updated"], actions)

    def test_portal_source_lists_are_changed_on_their_own_and_emptiness_lifts_the_restriction(self):
        """各门户允许访问的来源网段：可以单独改，没给出的（包括另外三个名单）保持不变；给空即取消限制。"""
        set_access_policy(str(self.root), "10.11.70.0/24", "", "", initial=True, red_portal="10.13.24.0/24, 10.11.24.0/24")
        record = access_policy.read(self.store)
        self.assertEqual((["10.13.24.0/24", "10.11.24.0/24"], []), (record["red_portal_cidrs"], record["green_portal_cidrs"]))
        changed = set_access_policy(str(self.root), green_portal="10.11.14.0/24")
        self.assertEqual((["10.13.24.0/24", "10.11.24.0/24"], ["10.11.14.0/24"]),
                         (changed["access_policy"]["red_portal_cidrs"], changed["access_policy"]["green_portal_cidrs"]))   # 红区名单没被带走
        self.assertEqual((["10.11.70.0/24"], ["10.13.24.0/24", "10.11.24.0/24"]),
                         (changed["access_policy"]["management_source_cidrs"], changed["before"]["red_portal_cidrs"]))
        set_access_policy(str(self.root), red_portal="")                                            # 清空：取消对红区门户的限制
        self.assertEqual([], access_policy.read(self.store)["red_portal_cidrs"])
        event = self.store.one("SELECT details FROM audit_events WHERE action='admin.access_policy.updated' ORDER BY id DESC LIMIT 1")
        self.assertIn("red_portal_cidrs", json.loads(event["details"])["after"])

    def test_host_command_refuses_unsafe_input_and_a_running_core(self):
        set_access_policy(str(self.root), "10.11.70.0/24", "", "", initial=True)
        for arguments, message in ((dict(management="0.0.0.0/0"), "every address"),
                                   (dict(management=""), "1 to 100"),
                                   (dict(landing_green="10.1.0.0/16"), "both the green and the red"),
                                   (dict(landing_green="10.1.0.0/16", landing_red="10.1.0.0/16"), "must not overlap"),
                                   (dict(), "没有要修改的内容")):
            with self.subTest(arguments=arguments), self.assertRaisesRegex(OperationError, message):
                set_access_policy(str(self.root), **arguments)
        self.assertEqual(["10.11.70.0/24"], access_policy.read(self.store)["management_source_cidrs"])   # 被拒绝的修改没有落库
        lock = acquire_runtime_lock(self.root)                                     # 核心正在运行：数据目录被占用
        try:
            with self.assertRaisesRegex(OperationError, "in use"):
                set_access_policy(str(self.root), management="10.9.0.0/16")
        finally:
            lock.close()
        self.assertEqual(["10.11.70.0/24"], access_policy.read(self.store)["management_source_cidrs"])

    def test_production_preflight_requires_a_record_that_matches_the_rendered_configuration(self):
        set_access_policy(str(self.root), "10.11.70.0/24", "", "", initial=True)
        secret = self.root / "manifest.key"
        secret.write_text("m" * 32, encoding="utf-8"); secret.chmod(0o600)
        production = replace(self.settings, environment="production", manifest_hmac_key="m" * 32,
                             manifest_hmac_key_file=str(secret), admin_source_cidrs="10.11.70.0/24")
        result = preflight(production)
        self.assertEqual(("ok", True), (result["checks"]["access_policy"]["status"], result["checks"]["access_policy"]["recorded"]))
        # 渲染进核心配置的值与记录不一致（改完没有重新渲染）：拒绝启动
        result = preflight(replace(production, admin_source_cidrs="10.9.0.0/16"))
        self.assertEqual("error", result["checks"]["access_policy"]["status"])
        self.assertIn("disagrees", result["checks"]["access_policy"]["detail"])
        # 生产环境还没有记录：拒绝启动，并说明该在主机上怎么做
        with tempfile.TemporaryDirectory() as fresh:
            root = Path(fresh)
            Store(root / "sfss.db")
            result = preflight(replace(production, data_dir=root))
            self.assertIn("not recorded", result["checks"]["access_policy"]["detail"])
            # 非生产环境没有记录时回落到部署配置，不算错误
            development = preflight(replace(self.settings, data_dir=root), require_production=False)
            self.assertEqual(("ok", False), (development["checks"]["access_policy"]["status"],
                                             development["checks"]["access_policy"]["recorded"]))


if __name__ == "__main__":
    unittest.main()
