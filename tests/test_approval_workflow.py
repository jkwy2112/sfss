"""平台内多级审批：流程配置、逐级审批、驳回后重新提交、提醒与过期、邮件通知。

外发申请在扫描与分类通过后进入流程；每一级由指定的审批人处理，同级多人任一人处理即通过；
批准到最后一级才放行到绿区。通知只是辅助，失败不影响审批本身。
"""
import json
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path

from sfss import approval_workflow, labels, notify_email
from sfss import sensitive
from sfss.db import Store
from sfss.service import ServiceError
from sfss.zones import parse_zones
from tests import test_http

JSON = {"Content-Type": "application/json"}
# 外发申请在红区门户提交；审批默认在绿区门户（外发文件落地的一侧）处理——“审批入口”由管理员在流程里设置，见下面的用例。
RED = {"X-SFSS-Zone": "red", **JSON}
TOKENS = {"r1": "approver1", "r2": "approver2", "r3": "approver3", "b": "bob"}


def bearer(who, zone="red"):
    return {"Authorization": f"Bearer {who}", "X-SFSS-Zone": zone, **JSON}


class ApprovalWorkflowTests(unittest.TestCase):
    request = test_http.HttpTest.request
    admin_token = test_http.HttpTest.admin_token
    restart_with = test_http.HttpTest.restart_with
    tearDown = test_http.HttpTest.tearDown

    def setUp(self):
        test_http.HttpTest.setUp(self)
        for token, name in TOKENS.items():
            self.service.store.ensure_user(name)
            self.auth.tokens[token] = name                          # 测试夹具里的静态令牌

    def test_sensitive_keywords_are_maintained_by_platform_administrators_only(self):
        """敏感内容关键词：审批通知里“敏感内容”一行按它和内置规则检查。普通用户与审批人看不到也改不了；
        保存即生效、不计入配置指纹（改一次关键词不需要停机重新封存）；关键词本身不进审计详情；被拒绝的修改不落库。"""
        self.assertEqual(403, self.request("GET", "/v1/admin/sensitive-keywords", headers=bearer("b"))[0])
        self.assertEqual(403, self.request("PUT", "/v1/admin/sensitive-keywords", b'{"keywords": ["ab"]}', bearer("b"))[0])
        status, payload = self.admin("GET", "/v1/admin/sensitive-keywords")
        self.assertEqual((200, [], "8.0 MiB"), (status, payload["keywords"], payload["scan_limit"]))
        self.assertEqual([key for key, _label, _pattern in sensitive.BUILTIN], [rule["key"] for rule in payload["builtin"]])
        self.assertEqual({"keywords": 200, "min_length": 2, "max_length": 64}, payload["limits"])
        settings = self.service.settings
        sealed = settings.configuration_fingerprint(settings.sealed_configuration(self.service.store))
        status, payload = self.admin("PUT", "/v1/admin/sensitive-keywords", {"keywords": ["  项目   代号 ", "Orion-7", "orion-7"]})
        self.assertEqual((200, ["项目 代号", "Orion-7"]), (status, payload["keywords"]))
        self.assertEqual(sealed, settings.configuration_fingerprint(settings.sealed_configuration(self.service.store)))
        self.assertNotEqual(sealed, settings.configuration_fingerprint(
            self.service.store.all("SELECT key,value FROM system_config ORDER BY key")))      # 不排除这个键就算进了指纹：所以五处都用同一个函数
        event = self.service.store.one("SELECT details FROM audit_events WHERE action='admin.sensitive_keywords.updated' ORDER BY id DESC LIMIT 1")
        self.assertEqual({"count": 2}, json.loads(event["details"]))
        self.assertNotIn("Orion", event["details"])
        status, payload = self.admin("PUT", "/v1/admin/sensitive-keywords", {"keywords": ["项目 代号", "a"]})
        self.assertEqual((400, "关键词“a”太短：至少 2 个字符，单个字符几乎处处命中"), (status, payload["error"]))
        self.assertEqual(["项目 代号", "Orion-7"], self.service.sensitive_keywords())

    def admin(self, method, path, payload=None):
        body = json.dumps(payload).encode() if payload is not None else b""
        status, _, payload = self.request(method, path, body, {
            "Authorization": f"Bearer {self.admin_token()}", **JSON, "Content-Length": str(len(body))})
        return status, (json.loads(payload) if payload else None)

    def workflow_body(self, **changes):
        body = {"enabled": True, "name": "外发审批", "remind_after_minutes": 0, "remind_repeat_minutes": 0,
                "levels": [{"name": "部门主管", "approvers": ["approver1", "approver2"]},
                           {"name": "安全负责人", "approvers": ["approver3"]}],
                "email": {"notify": False, "host": "", "port": 587, "security": "starttls", "username": "",
                          "sender": "", "portal_url": ""}}
        body.update(changes)
        return body

    def configure(self, **changes):
        status, payload = self.admin("PUT", "/v1/admin/approval-workflow", self.workflow_body(**changes))
        self.assertEqual(200, status, payload)
        return payload["workflow"]

    def use_workflow(self, **policy):
        """启用平台内审批流程并把外发策略切到它。policy 以外的关键字（如 email）原样传给流程配置。"""
        workflow = {key: policy.pop(key) for key in list(policy)
                    if key in ("email", "channels", "portals", "remind_after_minutes", "remind_repeat_minutes", "levels")}
        self.configure(**workflow)
        settings = {"enabled": True, "approval_provider": "workflow", "allowed_classifications": ["GENERAL"],
                    "approval_timeout_hours": 24, "download_ttl_hours": 24}
        settings.update(policy)
        self.service.set_outbound_policy(settings, "admin")

    def submit(self, who="a", filename="design.txt", supersedes=None, content=b"outbound design notes\n"):
        headers = {"Authorization": f"Bearer {who}", "X-SFSS-Zone": "red", "X-Filename": filename,
                   "Content-Length": str(len(content))}
        status, _, payload = self.request("POST", "/v1/outbound" + (f"?supersedes={supersedes}" if supersedes else ""),
                                          content, headers)
        return status, (json.loads(payload) if payload else None)

    def decide(self, transfer_id, who, approved, comment="ok", zone="green"):
        body = json.dumps({"approved": approved, "comment": comment}).encode()
        status, _, payload = self.request("POST", f"/v1/outbound/{transfer_id}/decision", body, {
            "Authorization": f"Bearer {who}", "X-SFSS-Zone": zone, **JSON, "Content-Length": str(len(body))})
        return status, (json.loads(payload) if payload else None)

    def pending(self, who, zone="green"):
        status, _, payload = self.request("GET", "/v1/approvals/pending", headers=bearer(who, zone))
        self.assertEqual(200, status)
        return json.loads(payload)["requests"]

    def notifications(self, transfer_id):
        return [dict(row) for row in self.service.store.all(
            "SELECT * FROM approval_notifications WHERE request_id=? ORDER BY id", (transfer_id,))]

    def test_workflow_is_configured_on_a_page_and_stored_in_the_database(self):
        status, payload = self.admin("GET", "/v1/admin/approval-workflow")
        self.assertEqual((200, False, [], False), (status, payload["workflow"]["enabled"], payload["workflow"]["levels"],
                                                  payload["password_file_present"]))
        self.assertEqual(403, self.request("GET", "/v1/admin/approval-workflow", headers=bearer("a"))[0])
        self.assertEqual(403, self.request("PUT", "/v1/admin/approval-workflow", b"{}", bearer("a"))[0])
        self.assertEqual(403, self.request("GET", "/v1/admin/approval-requests", headers=bearer("a"))[0])
        self.assertEqual(401, self.request("GET", "/v1/admin/approval-requests")[0])
        cases = [
            ({"levels": [{"approvers": []}, {"approvers": ["approver3"]}]}, "第 1 级至少指定一名审批人"),
            ({"levels": [{"approvers": ["approver1"]}, {"approvers": ["approver1"]}]}, "不能同时是第 1 级和第 2 级"),
            ({"levels": [{"approvers": ["bad name!"]}, {"approvers": ["approver3"]}]}, "不是合法的账号名"),
            ({"levels": []}, "至少需要一个审批级别"),
            ({"remind_repeat_minutes": 30}, "必须设置提醒时间"),
            ({"email": {"notify": True, "host": "smtp.example.internal"}}, "必须填写发件人"),
            ({"email": {"notify": True, "host": "smtp.example.internal", "sender": "not-an-address"}}, "发件人必须是一个邮件地址"),
            ({"email": {"notify": True, "host": "http://smtp.example.internal", "sender": "a@b.example"}}, "只填主机名"),
            ({"email": {"notify": True, "sender": "a@b.example"}}, "必须填写邮件服务器"),
            ({"email": {"portal_url": "http://red.example.internal"}}, "https://"),
            ({"levels": [{"approvers": ["approver1"]}, {"approvers": ["approver3"]}, {"approvers": ["approver2"]},
                         {"approvers": ["approver1"]}, {"approvers": ["approver3"]}, {"approvers": ["approver2"]},
                         {"approvers": ["approver1"]}, {"approvers": ["approver3"]}, {"approvers": ["approver2"]},
                         {"approvers": ["approver1"]}, {"approvers": ["approver3"]}]}, "最多 10 个审批级别")]
        for changes, message in cases:
            with self.subTest(changes=changes):
                status, payload = self.admin("PUT", "/v1/admin/approval-workflow", self.workflow_body(**changes))
                self.assertEqual(400, status)
                self.assertIn(message, payload["error"])
        saved = self.configure(name=" 外发审批 ")
        self.assertEqual(("外发审批", 2), (saved["name"], len(saved["levels"])))
        self.assertEqual(("部门主管", ["approver1", "approver2"]), (saved["levels"][0]["name"], saved["levels"][0]["approvers"]))
        reopened = Store(self.service.store.path, read_only=True)                       # 存在数据库里
        self.assertEqual(("外发审批", 2, 3), (reopened.one("SELECT name FROM approval_workflows WHERE id=1")["name"],
                                           reopened.one("SELECT COUNT(*) AS n FROM approval_levels")["n"],
                                           reopened.one("SELECT COUNT(*) AS n FROM approval_level_approvers")["n"]))
        event = self.service.store.one("SELECT details FROM audit_events WHERE action='admin.approval_workflow.update' ORDER BY id DESC LIMIT 1")
        self.assertEqual({"enabled": True, "levels": 2, "email_notify": False, "wecom_notify": False, "feishu_notify": False,
                         "portals": {"green": True, "red": False}}, json.loads(event["details"]))
        # 整体替换：改成一级后，原来的级别与审批人不再残留
        self.configure(levels=[{"name": "只此一级", "approvers": ["approver3"]}], enabled=False)
        saved = approval_workflow.definition(self.service.store, self.service.settings.zone_registry)
        self.assertEqual((False, 1, ["approver3"]), (saved["enabled"], len(saved["levels"]), saved["levels"][0]["approvers"]))
        self.assertEqual(1, self.service.store.one("SELECT COUNT(*) AS n FROM approval_level_approvers")["n"])

    def test_level_names_are_a_customizable_list_that_levels_select_from(self):
        """级别名称是管理台维护的一份可自定义的列表：各级别从中选，不再手写。列表里可以有暂时没用到的名称；
        给出列表时每一级都必须选一个；没有给出列表的旧调用方保持原有行为。"""
        status, payload = self.admin("GET", "/v1/admin/approval-workflow")
        self.assertEqual((200, []), (status, payload["workflow"]["level_names"]))
        names = ["部门主管", "安全负责人", "法务"]                      # “法务”先定义，暂不使用
        status, payload = self.admin("PUT", "/v1/admin/approval-workflow", self.workflow_body(
            level_names=names, levels=[{"name": "安全负责人", "approvers": ["approver3"]},
                                        {"name": "部门主管", "approvers": ["approver1"]}]))
        self.assertEqual((200, names), (status, payload["workflow"]["level_names"]))
        self.assertEqual(["安全负责人", "部门主管"], [level["name"] for level in payload["workflow"]["levels"]])
        self.assertEqual(names, [row["name"] for row in self.service.store.all(
            "SELECT name FROM approval_level_names ORDER BY rowid")])                  # 按添加顺序存在数据库里
        # 列表随流程整体替换：移除的名称不再可选，新加的立即可选
        status, payload = self.admin("PUT", "/v1/admin/approval-workflow", self.workflow_body(
            level_names=["部门主管", "安全负责人", "保密审查"],
            levels=[{"name": "部门主管", "approvers": ["approver1"]}, {"name": "安全负责人", "approvers": ["approver3"]}]))
        self.assertEqual(["部门主管", "安全负责人", "保密审查"], payload["workflow"]["level_names"])
        two_levels = [{"name": "部门主管", "approvers": ["approver1"]}, {"name": "安全负责人", "approvers": ["approver3"]}]
        for bad, reason in (
                ({"level_names": "部门主管"}, "级别名称必须是一个列表"),
                ({"level_names": ["部门主管", "部门主管"]}, "级别名称“部门主管”重复"),
                ({"level_names": ["部门主管", "  "]}, "级别名称不能为空"),
                ({"level_names": ["部" * 33]}, "超过 32 个字符"),
                ({"level_names": ["部门主管", "法务"]}, "第 2 级的名称“安全负责人”不在级别名称列表里"),
                ({"levels": [{"approvers": ["approver1"]}, two_levels[1]]}, "第 1 级还没有选择级别名称")):
            with self.subTest(bad=bad):
                body = self.workflow_body(level_names=["部门主管", "安全负责人"], levels=two_levels)
                body.update(bad)
                status, reply = self.admin("PUT", "/v1/admin/approval-workflow", body)
                self.assertEqual((400, True), (status, reason in (reply or {}).get("error", "")), reply)
                self.assertEqual(2, self.service.store.one("SELECT COUNT(*) AS n FROM approval_levels")["n"])   # 被拒绝时不改动
        self.assertEqual(["部门主管", "安全负责人", "保密审查"],
                         self.admin("GET", "/v1/admin/approval-workflow")[1]["workflow"]["level_names"])
        # 没有给出列表的旧调用方：各级别的名称就是列表，空名称沿用“第 N 级”的默认值
        status, payload = self.admin("PUT", "/v1/admin/approval-workflow", self.workflow_body(
            levels=[{"approvers": ["approver1"]}, {"name": "安全负责人", "approvers": ["approver3"]}]))
        self.assertEqual((200, ["第 1 级", "安全负责人"]), (status, payload["workflow"]["level_names"]))

    def test_upgrade_puts_the_names_of_existing_levels_into_the_list(self):
        """v15 → v16：已有流程里的级别名称补进列表；重复执行 initialize 不会重复，也不会丢。"""
        self.configure()
        self.service.store.execute("DELETE FROM approval_level_names")
        self.service.store.initialize()
        self.assertEqual(["部门主管", "安全负责人"], approval_workflow.definition(self.service.store, self.service.settings.zone_registry)["level_names"])
        self.service.store.initialize()
        self.assertEqual(["部门主管", "安全负责人"], [row["name"] for row in self.service.store.all(
            "SELECT name FROM approval_level_names ORDER BY rowid")])

    def test_requests_are_approved_level_by_level_by_the_designated_approvers(self):
        self.use_workflow()
        status, transfer = self.submit()
        self.assertEqual(202, status)
        self.assertEqual(("pending_approval", "workflow"), (transfer["state"], transfer["approval_provider"]))
        self.assertEqual((1, 2, "部门主管", ["approver1", "approver2"], [], "pending"),
                         (transfer["approval"]["current_level"], transfer["approval"]["level_count"],
                          transfer["approval"]["level_name"], transfer["approval"]["approvers"],
                          transfer["approval"]["history"], transfer["approval"]["state"]))
        # 页面待办只给当前级别的审批人；审批人身份随 /v1/me 下发
        self.assertEqual([transfer["id"]], [item["id"] for item in self.pending("r1")])
        self.assertEqual([transfer["id"]], [item["id"] for item in self.pending("r2")])
        self.assertEqual([], self.pending("r3"))
        self.assertEqual([], self.pending("a"))
        self.assertEqual(("design.txt", "alice", "部门主管", 1, 2),
                         (self.pending("r1")[0]["filename"], self.pending("r1")[0]["uploader"],
                          self.pending("r1")[0]["level_name"], self.pending("r1")[0]["current_level"], self.pending("r1")[0]["level_count"]))
        me = lambda who: json.loads(self.request("GET", "/v1/me", headers={"Authorization": f"Bearer {who}"})[2])
        self.assertEqual((True, False), (me("r3")["approval_approver"], me("a")["approval_approver"]))
        # 越级、申请人、无关的人都不能处理；被拒绝的决定不留痕、不改变状态
        for who in ("r3", "a", "b", "c"):
            self.assertEqual(403, self.decide(transfer["id"], who, True)[0], who)
        self.assertEqual("pending_approval", self.service.get_outbound(transfer["id"])["state"])
        self.assertEqual([], self.service.approval_view(transfer["id"])["history"])
        # 第一级：两位审批人任一人批准即通过，进入第二级
        status, current = self.decide(transfer["id"], "r2", True, "同意，注意脱敏")
        self.assertEqual(200, status)
        self.assertEqual(("pending_approval", 2, "安全负责人", ["approver3"]),
                         (current["state"], current["approval"]["current_level"], current["approval"]["level_name"],
                          current["approval"]["approvers"]))
        self.assertEqual([("approver2", "approved", "同意，注意脱敏", 1)],
                         [(step["username"], step["decision"], step["comment"], step["level_order"])
                          for step in current["approval"]["history"]])
        self.assertEqual([], self.pending("r1"))
        self.assertEqual([transfer["id"]], [item["id"] for item in self.pending("r3")])
        status, current = self.decide(transfer["id"], "r3", True, "放行")
        self.assertEqual(200, status)
        # 最后一级批准后才放行到绿区
        final = self.service.get_outbound(transfer["id"])
        self.assertEqual(("released_to_green", "approver3"), (final["state"], final["approval_actor"]))
        view = self.service.approval_view(transfer["id"])
        self.assertEqual(("approved", 2), (view["state"], len(view["history"])))
        self.assertEqual(409, self.decide(transfer["id"], "r1", True)[0])                # 已结束
        self.assertEqual([], self.pending("r1"))
        self.assertEqual([("approval.started", "alice"), ("approval.decision", "approver2"), ("approval.decision", "approver3")],
                         [(row["action"], row["actor"]) for row in self.service.store.all(
                             "SELECT action, actor FROM audit_events WHERE action LIKE 'approval.%' AND object_id=? ORDER BY id",
                             (transfer["id"],))])
        # 通知排队：第一级两人、第二级一人各一封“待审批”，申请人一封“进入下一级”，最后申请人一封“已批准”
        self.assertEqual([("pending", "approver1"), ("pending", "approver2"), ("pending", "approver3"),
                          ("next_level", "alice"), ("approved", "alice")],
                         [(row["kind"], row["recipient"]) for row in self.notifications(transfer["id"])])
        # 管理台能看到全部申请及其进度
        status, payload = self.admin("GET", "/v1/admin/approval-requests")
        self.assertEqual((200, 1, "approved", 2), (status, len(payload["requests"]),
                                                 payload["requests"][0]["approval"]["state"], payload["requests"][0]["current_level"]))

    def test_rejection_records_the_reason_and_the_applicant_may_resubmit(self):
        self.use_workflow()
        _, first = self.submit()
        status, rejected = self.decide(first["id"], "r2", False, "含内部项目代号，请脱敏后重提")
        self.assertEqual(200, status)
        self.assertEqual(("approval_rejected", "approver2", "含内部项目代号，请脱敏后重提", True, None),
                         (rejected["state"], rejected["approval_actor"], rejected["approval_comment"],
                          rejected["resubmittable"], rejected["links"]["superseded_by"]))
        self.assertEqual([("approver2", "rejected")], [(step["username"], step["decision"]) for step in rejected["approval"]["history"]])
        self.assertEqual("rejected", self.service.approval_view(first["id"])["state"])
        self.assertEqual([("pending", "approver1"), ("pending", "approver2"), ("rejected", "alice")],
                         [(row["kind"], row["recipient"]) for row in self.notifications(first["id"])])
        # 只有本人的、被驳回的申请才能重新提交
        self.assertEqual(409, self.submit(who="b", supersedes=first["id"])[0])
        status, second = self.submit(filename="design-redacted.txt", supersedes=first["id"])
        self.assertEqual(202, status)
        self.assertEqual((first["id"], "pending_approval"), (second["links"]["supersedes"], second["state"]))
        self.assertEqual(second["id"], approval_workflow.links(self.service.store, first["id"])["superseded_by"])
        self.assertEqual(409, self.submit(supersedes=second["id"])[0])                       # 审批中的不能重提
        self.assertEqual(409, self.submit(supersedes="00000000-0000-0000-0000-000000000000")[0])
        # 分片上传通道（生产环境只有这一条）同样带上关联，并在创建会话时就校验
        body = json.dumps({"direction": "outbound", "filename": "again.txt", "total_size": 4, "supersedes": first["id"]}).encode()
        status, _, payload = self.request("POST", "/v1/uploads", body, {"Authorization": "Bearer a", "X-SFSS-Zone": "red",
                                                                        **JSON, "Content-Length": str(len(body))})
        self.assertEqual(201, status)
        session = self.service.get_upload_session(json.loads(payload)["id"], "alice")
        self.assertEqual(first["id"], session["supersedes"])
        body = json.dumps({"direction": "outbound", "filename": "steal.txt", "total_size": 4, "supersedes": first["id"]}).encode()
        status, _, _ = self.request("POST", "/v1/uploads", body, {"Authorization": "Bearer b", "X-SFSS-Zone": "red",
                                                                  **JSON, "Content-Length": str(len(body))})
        self.assertEqual(409, status)
        self.assertEqual(2, self.service.store.one("SELECT COUNT(*) AS n FROM approval_requests")["n"])   # 两次有效的重新提交各一个实例

    def test_reminders_and_expiry_are_serviced_by_maintenance(self):
        self.use_workflow()
        self.configure(remind_after_minutes=60)                                           # 申请期间修改流程不影响进行中的申请
        _, transfer = self.submit()
        self.assertEqual(0, self.service.service_approvals(int(time.time()))["approval_reminders"])   # 还没到提醒时间
        self.service.store.execute("UPDATE approval_requests SET level_entered_at=level_entered_at-3601 WHERE id=?", (transfer["id"],))
        self.service.store.execute("UPDATE approval_requests SET snapshot=json_set(snapshot,'$.remind_after_minutes',60) WHERE id=?", (transfer["id"],))
        now = int(time.time())
        stats = self.service.service_approvals(now)
        self.assertEqual(1, stats["approval_reminders"])
        self.assertEqual([("pending", "approver1"), ("pending", "approver2"), ("reminder", "approver1"), ("reminder", "approver2")],
                         [(row["kind"], row["recipient"]) for row in self.notifications(transfer["id"])])
        self.service.service_approvals(now + 1800)
        self.assertEqual(4, len(self.notifications(transfer["id"])))                      # 默认只提醒一次
        self.assertEqual(1, self.service.approval_view(transfer["id"])["reminded_count"])
        # 设了重复提醒间隔：每次到了时间再提醒一次
        self.service.store.execute("UPDATE approval_requests SET snapshot=json_set(snapshot,'$.remind_repeat_minutes',30) WHERE id=?", (transfer["id"],))
        self.service.store.execute("UPDATE approval_requests SET last_reminded_at=? WHERE id=?", (now - 1801, transfer["id"]))
        self.service.service_approvals(now + 3600)
        self.assertEqual(2, self.service.approval_view(transfer["id"])["reminded_count"])
        # 整体时限到了：申请过期，审批实例随之结束并通知申请人；之后不能再处理
        self.service.store.execute("UPDATE outbound_transfers SET approval_expires_at=? WHERE id=?", (now - 1, transfer["id"]))
        self.service.run_maintenance()
        self.assertEqual(("expired", "expired"), (self.service.get_outbound(transfer["id"])["state"],
                                                 self.service.approval_view(transfer["id"])["state"]))
        self.assertEqual(409, self.decide(transfer["id"], "r1", True)[0])
        self.assertIn(("expired", "alice"), [(row["kind"], row["recipient"]) for row in self.notifications(transfer["id"])])

    def test_pending_list_and_evidence_show_a_reference_and_the_file_shape_never_its_content(self):
        """审批人看到的是编号、类型与结构（“形状”），文件内容既不进待办列表，也不进证据接口。"""
        self.use_workflow()
        _, transfer = self.submit(content=b"top secret schematic\nsecond line\n")
        reference = approval_workflow.reference_code(transfer["id"], transfer["created_at"])
        pending = self.pending("r1")
        self.assertEqual(reference, pending[0]["reference"])
        self.assertRegex(reference, r"^SFSS-\d{8}-[0-9A-F]{12}$")
        self.assertEqual(reference, approval_workflow.reference_code(transfer["id"], transfer["created_at"]))   # 可重复推导
        self.assertNotEqual(reference, approval_workflow.reference_code("3aa37aec-470d-4995-acba-63edd87b6ac7", transfer["created_at"]))
        self.assertNotIn("top secret", json.dumps(pending))                                 # 待办列表不带内容
        def evidence(who, transfer_id=transfer["id"]):
            status, _, payload = self.request("GET", f"/v1/approvals/pending/{transfer_id}/evidence",
                                              headers=bearer(who, "green"))
            return status, (json.loads(payload) if payload else None)
        status, payload = evidence("r1")
        self.assertEqual((200, "纯文本（text/plain，.txt）", reference), (status, payload["file_type"], payload["reference"]))
        self.assertIn("2 行文本，最长一行 20 个字符", "；".join(payload["facts"]))
        self.assertNotIn("top secret", json.dumps(payload, ensure_ascii=False))
        self.assertEqual(404, evidence("r3")[0])            # 下一级的审批人现在还看不到
        self.assertEqual(404, evidence("a")[0])             # 申请人不是审批人
        self.assertEqual(404, evidence("r1", "00000000-0000-0000-0000-000000000001")[0])
        self.assertEqual(401, self.request("GET", f"/v1/approvals/pending/{transfer['id']}/evidence")[0])

    def test_email_is_sent_through_the_configured_server_and_failures_stay_visible(self):
        with tempfile.TemporaryDirectory() as folder:
            secret = Path(folder) / "smtp-password"
            self.restart_with(replace(self.service.settings, smtp_password_file=str(secret)))
            self.service.store.execute("UPDATE users SET email='one@example.internal' WHERE username='approver1'")
            self.service.store.execute("UPDATE users SET email='alice@example.internal' WHERE username='alice'")
            self.use_workflow(email={"notify": True, "host": "127.0.0.1", "port": 2525, "security": "starttls",
                                     "username": "sfss", "sender": "sfss@example.internal",
                                     "portal_url": "https://red.example.internal:8444"})
            _, transfer = self.submit()                                   # approver2 没有邮箱地址
            def retry():
                self.service.store.execute("UPDATE approval_notifications SET next_attempt_at=0")
                return self.service.service_approvals(int(time.time()) + 120)
            def rows(): return {(row["kind"], row["recipient"]): row for row in self.notifications(transfer["id"])}
            # 口令文件缺失：不发送，原因可见，稍后重试；没有邮箱地址的那封与口令无关，到此为止
            self.assertFalse(self.admin("GET", "/v1/admin/approval-workflow")[1]["password_file_present"])
            self.assertEqual(1, retry()["approval_emails_failed"])
            self.assertIn("邮件口令文件不存在", rows()[("pending", "approver1")]["error"])
            self.assertEqual("该账号没有邮箱地址", rows()[("pending", "approver2")]["error"])
            self.assertEqual(2, len(approval_workflow.delivery_problems(self.service.store)))
            # 权限过宽的口令文件不被接受；口令只从文件读取，数据库里没有它
            secret.write_text("mail-secret\n"); secret.chmod(0o644)
            retry()
            self.assertIn("权限", rows()[("pending", "approver1")]["error"])
            self.assertNotIn("mail-secret", json.dumps([dict(row) for row in self.service.store.all("SELECT * FROM approval_workflows")]))
            # 服务器不可达：记录原因，按退避重试，不影响审批
            secret.chmod(0o600)
            stats = retry()
            first = rows()[("pending", "approver1")]
            self.assertEqual((3, 0, False, True), (first["attempts"], first["sent_at"], not first["error"],
                                                  first["next_attempt_at"] > int(time.time())))
            self.assertIn("ConnectionRefusedError", first["error"])
            self.assertEqual(("该账号没有邮箱地址", approval_workflow.NEVER),
                             (rows()[("pending", "approver2")]["error"], rows()[("pending", "approver2")]["next_attempt_at"]))
            self.assertEqual(("pending_approval", 1), (self.service.get_outbound(transfer["id"])["state"],
                                                       self.service.approval_view(transfer["id"])["current_level"]))
            # 服务器恢复后发出；内容只有申请信息与处理入口，不含文件内容
            sent = []
            original = notify_email.send
            notify_email.send = lambda settings, key, sender, recipient, subject, body: sent.append((sender, recipient, subject, body))
            try:
                stats = retry()
                sender, recipient, subject, body = sent[0]
            finally:
                notify_email.send = original
            self.assertEqual((1, "sfss@example.internal", "one@example.internal"),
                             (stats["approval_emails_sent"], sender, recipient))
            self.assertIn("design.txt", subject)
            self.assertIn("待你审批的外发申请", subject)
            for expected in ("申请人：alice", "当前级别：部门主管（第 1/2 级）", "https://red.example.internal:8444"):
                self.assertIn(expected, body)
            self.assertNotIn("outbound design notes", body)                               # 邮件不携带文件内容
            # 申请编号、文件类型与结构摘要随邮件发出；摘要只有“形状”，同样不含内容
            self.assertIn(f"申请编号：{approval_workflow.reference_code(transfer['id'], transfer['created_at'])}", body)
            self.assertIn("文件类型：纯文本（text/plain，.txt）", body)
            self.assertIn("文件结构：1 行文本，最长一行 21 个字符；仅 ASCII 字符", body)
            self.assertEqual([("pending", "approver2")], [(row["kind"], row["recipient"]) for row in approval_workflow.delivery_problems(self.service.store)])
            # 连续失败六次后不再重试，原因留在记录里
            self.service.store.execute("UPDATE approval_notifications SET sent_at=0, error='', attempts=5 WHERE recipient='approver1'")
            retry()                                                       # 第六次失败：之后不再重试，原因留在记录里
            exhausted = self.service.store.all("SELECT attempts, next_attempt_at, error FROM approval_notifications WHERE recipient='approver1' AND sent_at=0")
            self.assertTrue(exhausted)
            self.assertEqual([(approval_workflow.MAX_DELIVERY_ATTEMPTS, approval_workflow.NEVER)],
                             [(row["attempts"], row["next_attempt_at"]) for row in exhausted])
            self.assertTrue(all("ConnectionRefusedError" in row["error"] for row in exhausted))
            # 驳回通知申请人
            notify_email.send = lambda settings, key, sender, recipient, subject, body: sent.append((sender, recipient, subject, body))
            try:
                self.decide(transfer["id"], "r1", False, "驳回：缺少审批单号")
                self.service.store.execute("UPDATE approval_notifications SET next_attempt_at=0 WHERE recipient='alice'")
                self.service.service_approvals(int(time.time()) + 9999)
            finally:
                notify_email.send = original
            subject, body = sent[-1][2], sent[-1][3]
            self.assertEqual(("sfss@example.internal", "alice@example.internal"), sent[-1][:2])
            self.assertIn("你的外发申请被驳回", subject)
            self.assertIn("处理意见：驳回：缺少审批单号", body)
            self.assertIn("处理人：approver1", body)

    def test_email_is_optional_and_accounts_without_an_address_are_skipped(self):
        self.use_workflow(email={"notify": True, "host": "smtp.example.internal", "sender": "sfss@example.internal"})
        _, transfer = self.submit()
        self.service.service_approvals(int(time.time()))
        rows = self.notifications(transfer["id"])
        self.assertEqual(2, self.service.store.one("SELECT COUNT(*) AS n FROM approval_notifications WHERE request_id=? AND error='该账号没有邮箱地址'", (transfer["id"],))["n"])
        self.assertEqual(approval_workflow.NEVER, rows[0]["next_attempt_at"])             # 不重试

    def test_production_mode_allows_the_workflow_but_requires_it_to_be_configured(self):
        self.restart_with(replace(self.service.settings, allow_local_approval=False))
        with self.assertRaisesRegex(ServiceError, "disabled by the platform security policy"):
            self.service.set_outbound_policy({"enabled": True, "approval_provider": "local", "allowed_classifications": ["GENERAL"]}, "admin")
        with self.assertRaisesRegex(ServiceError, "approval workflow is not configured"):
            self.service.set_outbound_policy({"enabled": True, "approval_provider": "workflow", "allowed_classifications": ["GENERAL"]}, "admin")
        self.configure()
        policy = self.service.set_outbound_policy({"enabled": True, "approval_provider": "workflow",
                                                   "allowed_classifications": ["GENERAL"], "approval_timeout_hours": 48,
                                                   "download_ttl_hours": 24}, "admin")
        self.assertEqual(("workflow", 48), (policy["approval_provider"], policy["approval_timeout_hours"]))
        effective = self.service.effective_policy()
        self.assertEqual(("workflow", "审批流程（平台内逐级审批）", "48 小时"),
                         (effective["directions"]["outbound"]["approval"]["provider"],
                          effective["approval_providers"]["workflow"], effective["directions"]["outbound"]["approval"]["timeout_label"]))

    def test_zone_portals_may_carry_workflow_decisions_but_not_legacy_local_approvals(self):
        self.use_workflow()
        _, transfer = self.submit()
        # 审批人在开通为审批入口的门户（默认只有绿区）处理待办；红区要管理员打开，见下一个用例
        self.assertEqual(200, self.decide(transfer["id"], "r1", True, "ok", zone="green")[0])
        self.assertEqual(200, self.decide(transfer["id"], "r3", True, "ok", zone="green")[0])
        self.assertEqual("released_to_green", self.service.get_outbound(transfer["id"])["state"])
        # 本地审批仍只接受管理面
        self.service.set_outbound_policy({"enabled": True, "approval_provider": "local", "allowed_classifications": ["GENERAL"]}, "admin")
        _, legacy = self.submit(filename="legacy.txt")
        self.assertEqual("local", legacy["approval_provider"])
        self.assertIsNone(legacy.get("approval"))
        self.assertEqual(403, self.decide(legacy["id"], "p", True)[0])
        body = json.dumps({"approved": True, "comment": "ok"}).encode()
        status, _, _ = self.request("POST", f"/v1/outbound/{legacy['id']}/decision", body, {
            "Authorization": "Bearer p", "X-SFSS-Gateway-Role": "admin", **JSON, "Content-Length": str(len(body))})
        self.assertEqual(200, status)

    def test_approval_entrances_default_to_the_landing_side_and_follow_the_administrators_setting(self):
        """审批入口：默认只有外发文件落地的那一侧（绿区门户）能处理审批，提交外发的一侧（红区门户）不能——待办、证据、
        审批决定和 /v1/me 的审批人标志都按它判定，被拒的请求进审计。平台管理员在流程里改了立即生效：不停机、不计入
        配置指纹，对进行中的申请同样生效。提交里没有这一项（浏览器里缓存的旧页面）时保持现有设置。"""
        self.use_workflow()
        _, transfer = self.submit()
        denied = "approvals are handled only at a zone portal enabled as an approval entrance"
        status, payload = self.admin("GET", "/v1/admin/approval-workflow")
        self.assertEqual({"green": True, "red": False}, payload["workflow"]["portals"])         # 没设置过：按能力算的默认值
        self.assertEqual(403, self.request("GET", "/v1/approvals/pending", headers=bearer("r1", "red"))[0])
        self.assertEqual(403, self.request("GET", f"/v1/approvals/pending/{transfer['id']}/evidence", headers=bearer("r1", "red"))[0])
        status, payload = self.decide(transfer["id"], "r1", True, zone="red")
        self.assertEqual((403, denied), (status, payload["error"]))
        event = self.service.store.one("SELECT actor, source_zone, outcome, details FROM audit_events "
                                       "WHERE action='request.denied' ORDER BY id DESC LIMIT 1")
        self.assertEqual(("approver1", "red", "denied", {"method": "POST", "status": 403, "reason": denied}),
                         (event["actor"], event["source_zone"], event["outcome"], json.loads(event["details"])))
        self.assertEqual("pending_approval", self.service.get_outbound(transfer["id"])["state"])     # 被拒的决定不留痕
        def me(who, zone):
            return json.loads(self.request("GET", "/v1/me", headers=bearer(who, zone))[2])
        # 审批人标志按所在的门户算：它决定「待我审批」的页面与导航徽标出不出现
        self.assertEqual((False, True, False, False), (me("r1", "red")["approval_approver"], me("r1", "green")["approval_approver"],
                                                     me("a", "green")["approval_approver"], me("b", "green")["approval_approver"]))
        # 打开红区、关掉绿区：保存即生效，对进行中的申请同样生效，不计入配置指纹
        settings = self.service.settings
        sealed = settings.configuration_fingerprint(settings.sealed_configuration(self.service.store))
        saved = self.configure(portals={"green": False, "red": True})
        self.assertEqual({"green": False, "red": True}, saved["portals"])
        self.assertEqual(sealed, settings.configuration_fingerprint(settings.sealed_configuration(self.service.store)))
        self.assertEqual([transfer["id"]], [item["id"] for item in self.pending("r1", zone="red")])
        self.assertEqual(403, self.request("GET", "/v1/approvals/pending", headers=bearer("r1", "green"))[0])
        self.assertEqual((True, False), (me("r1", "red")["approval_approver"], me("r1", "green")["approval_approver"]))
        self.assertEqual(200, self.decide(transfer["id"], "r1", True, "在红区门户处理", zone="red")[0])
        self.assertEqual(200, self.decide(transfer["id"], "r3", True, zone="red")[0])
        self.assertEqual("released_to_green", self.service.get_outbound(transfer["id"])["state"])
        event = self.service.store.one("SELECT details FROM audit_events WHERE action='admin.approval_workflow.update' "
                                       "ORDER BY id DESC LIMIT 1")
        self.assertEqual({"green": False, "red": True}, json.loads(event["details"])["portals"])       # 改了入口进审计
        # 校验：每个区域门户恰好一个开关，不多不少；启用的流程至少留一个入口；停用的流程可以都没有
        for portals, enabled, error in (
                ({"green": True}, True, "审批入口必须为每个区域门户给出开关"),
                ({"green": True, "red": "yes"}, True, "审批入口必须为每个区域门户给出开关"),
                ({"green": True, "red": False, "lab": True}, True, "审批入口里有不是区域门户的项：lab"),
                ({"green": False, "red": False}, True, "至少要有一个审批入口：某个区域门户，或企业微信 / 飞书通知")):
            status, payload = self.admin("PUT", "/v1/admin/approval-workflow", self.workflow_body(portals=portals, enabled=enabled))
            self.assertEqual((400, error), (status, payload["error"]), portals)
        self.assertEqual({"green": False, "red": False},
                         self.configure(portals={"green": False, "red": False}, enabled=False)["portals"])
        self.configure(enabled=False)                                                           # 提交里没有这一项：保持现有设置
        self.assertEqual({"green": False, "red": False}, approval_workflow.definition(
            self.service.store, self.service.settings.zone_registry)["portals"])

    def test_approval_entrances_follow_the_zone_registry(self):
        """审批入口就是区域注册表里的数据区，不写死名单：默认值按能力算（有 outbound_download 的那一侧开，其余关）；
        注册表里后来加的数据区不在已保存的设置里，按默认值处理——提交侧的新区域默认是关的。管理面不是门户。"""
        registry = parse_zones("green:data:inbound_upload+outbound_download,red:data:inbound_download+outbound_upload,"
                               "partner:data:outbound_download,desk:data:outbound_upload,admin:management")
        store = self.service.store
        self.assertEqual(["green", "red", "partner", "desk"], approval_workflow.portal_ids(registry))
        self.assertEqual({"green": True, "red": False, "partner": True, "desk": False}, approval_workflow.default_portals(registry))
        store.set_config(approval_workflow.PORTALS_KEY, json.dumps({"green": False, "red": True}), "admin")   # 注册表里只有两个区域时存的
        self.assertEqual({"green": False, "red": True, "partner": True, "desk": False}, approval_workflow.portals(store, registry))
        self.assertEqual((False, True, True, True), tuple(approval_workflow.portal_allowed(store, zone, registry)
                                                         for zone in ("desk", "partner", "admin", "unknown")))
        self.assertEqual({"green": False, "red": True, "partner": False, "desk": True},
                         approval_workflow.validate_portals({"green": False, "red": True, "partner": False, "desk": True}, registry))
        with self.assertRaisesRegex(approval_workflow.WorkflowError, "审批入口必须为每个区域门户给出开关"):
            approval_workflow.validate_portals({"green": True, "red": False}, registry)        # 少了后来加的两个区域
        with self.assertRaisesRegex(approval_workflow.WorkflowError, "审批入口里有不是区域门户的项：admin"):
            approval_workflow.validate_portals({"green": True, "red": False, "partner": True, "desk": False, "admin": True}, registry)
        store.set_config(approval_workflow.PORTALS_KEY, "{not json", "admin")                   # 存的内容坏了：全部回到默认值
        self.assertEqual({"green": True, "red": False, "partner": True, "desk": False}, approval_workflow.portals(store, registry))

    def test_a_file_never_waits_for_approvers_that_do_not_exist(self):
        self.use_workflow()
        self.service.store.execute("UPDATE approval_workflows SET enabled=0")                 # 流程在申请期间被停用
        status, transfer = self.submit()
        self.assertEqual((202, "quarantined"), (status, transfer["state"]))
        self.assertIsNone(self.service.approval_view(transfer["id"]))
        self.assertEqual([], self.pending("r1"))

    def test_administrators_may_maintain_an_account_email_address(self):
        status, _ = self.admin("PUT", "/v1/admin/users/alice", {"email": "alice@example.internal"})
        self.assertEqual(200, status)
        self.assertEqual("alice@example.internal", self.service.store.one("SELECT email FROM users WHERE username='alice'")["email"])
        self.assertEqual(400, self.admin("PUT", "/v1/admin/users/alice", {"email": "not-an-address"})[0])
        self.assertEqual("alice@example.internal", self.service.store.one("SELECT email FROM users WHERE username='alice'")["email"])
        self.admin("PUT", "/v1/admin/users/alice", {"email": ""})
        self.assertEqual("", self.service.store.one("SELECT email FROM users WHERE username='alice'")["email"])
        status, _, payload = self.request("GET", "/v1/admin/overview", headers={"Authorization": f"Bearer {self.admin_token()}"})
        self.assertEqual(("alice", ""), next((user["username"], user["email"]) for user in json.loads(payload)["users"] if user["username"] == "alice"))


    def me(self, who):
        return json.loads(self.request("GET", "/v1/me", headers={"Authorization": f"Bearer {who}"})[2])

    def use_workflow_with_levels(self, levels):
        self.configure(levels=levels)
        self.service.set_outbound_policy({"enabled": True, "approval_provider": "workflow", "allowed_classifications": ["GENERAL"],
                                          "approval_timeout_hours": 24, "download_ttl_hours": 24}, "admin")

    def test_the_applicant_can_never_approve_their_own_request(self):
        # alice 自己提交外发，而她是第二级的审批人之一：职责分离，她这一票不算
        self.use_workflow_with_levels([{"name": "部门主管", "approvers": ["approver1"]},
                                       {"name": "安全负责人", "approvers": ["approver3", "alice"]}])
        _, transfer = self.submit()
        self.assertEqual("pending_approval", transfer["state"])
        self.assertEqual([["approver1"], ["approver3"]], [level["approvers"] for level in json.loads(self.service.store.one(
            "SELECT snapshot FROM approval_requests WHERE id=?", (transfer["id"],))["snapshot"])["levels"]])
        # alice 仍是别人申请的审批人：待办页对她可见，只是里面不会有她自己的申请
        self.assertEqual((True, True, True), (self.me("a")["approval_approver"], self.me("r1")["approval_approver"],
                                              self.me("r3")["approval_approver"]))
        self.assertEqual([], self.pending("a"))
        self.decide(transfer["id"], "r1", True, "同意")
        self.assertEqual([transfer["id"]], [item["id"] for item in self.pending("r3")])
        self.assertEqual(403, self.decide(transfer["id"], "a", True)[0])             # 第二级有她的名字，但申请人不能审批自己的申请
        self.assertEqual(("pending_approval", 1), (self.service.get_outbound(transfer["id"])["state"],
                                                  len(self.service.approval_view(transfer["id"])["history"])))   # 被拒绝的决定不留痕
        self.decide(transfer["id"], "r3", True, "放行")
        self.assertEqual("released_to_green", self.service.get_outbound(transfer["id"])["state"])

    def test_a_request_never_waits_at_a_level_where_only_the_applicant_could_decide(self):
        self.use_workflow_with_levels([{"name": "唯一一级", "approvers": ["approver1", "alice"]}])
        _, transfer = self.submit()                                   # 这一级除 alice 还有 approver1：照常进入审批，由 approver1 处理
        self.assertEqual(("pending_approval", ["approver1"]), (transfer["state"], transfer["approval"]["approvers"]))
        self.use_workflow_with_levels([{"name": "唯一一级", "approvers": ["alice"]}])
        status, transfer = self.submit(filename="mine.txt")           # 这一级只剩 alice：她的申请没人能批，直接隔离并写明原因
        self.assertEqual((202, "quarantined"), (status, transfer["state"]))
        self.assertIsNone(self.service.approval_view(transfer["id"]))
        reasons = [item["detail"] for item in json.loads(transfer["scan_detail"]) if item["scanner"] == "approval-workflow"]
        self.assertEqual(["审批流程里有一级除申请人外没有其他审批人，申请未进入审批"], reasons)
        self.assertEqual([], self.notifications(transfer["id"]))
        self.assertEqual("quarantined", self.service.get_outbound(transfer["id"])["state"])
        # 别人提交的申请不受影响，仍由 alice 审批
        status, other = self.submit(who="b", filename="theirs.txt")
        self.assertEqual(("pending_approval", ["alice"]), (other["state"], other["approval"]["approvers"]))
        self.assertEqual([other["id"]], [item["id"] for item in self.pending("a")])
        self.assertEqual(200, self.decide(other["id"], "a", True, "同意")[0])
        self.assertEqual("released_to_green", self.service.get_outbound(other["id"])["state"])

    def test_an_approver_keeps_in_flight_requests_reachable_after_the_definition_changes(self):
        self.use_workflow()
        _, transfer = self.submit()
        self.assertEqual((True, True, False), (self.me("r1")["approval_approver"], self.me("r3")["approval_approver"], self.me("a")["approval_approver"]))
        # 流程改了：approver1 不再是任何一级的审批人，但在途申请的这一级仍等他处理——待办页必须还进得去
        self.configure(levels=[{"name": "只此一级", "approvers": ["approver3"]}])
        self.assertEqual((True, [transfer["id"]]), (self.me("r1")["approval_approver"], [item["id"] for item in self.pending("r1")]))
        self.assertEqual(200, self.decide(transfer["id"], "r1", True, "在途申请按发起时的流程办完")[0])
        self.assertEqual((False, "pending_approval"), (self.me("r1")["approval_approver"], self.service.get_outbound(transfer["id"])["state"]))
        self.assertEqual([transfer["id"]], [item["id"] for item in self.pending("r3")])

    def test_service_accounts_cannot_be_approvers(self):
        bot = "agentbot"
        self.service.store.ensure_user(bot)
        self.service.store.execute("UPDATE users SET principal_type='service' WHERE username=?", (bot,))
        status, payload = self.admin("PUT", "/v1/admin/approval-workflow", self.workflow_body(
            levels=[{"approvers": ["approver1"]}, {"approvers": [bot]}]))
        self.assertEqual((400, "服务账号不能作为审批人：agentbot"), (status, payload["error"]))
        self.assertEqual(0, self.service.store.one("SELECT COUNT(*) AS n FROM approval_workflows")["n"])

    def test_the_to_do_carries_the_evidence_an_approver_needs(self):
        self.use_workflow()
        _, transfer = self.submit()
        item = self.pending("r1")[0]
        stored = self.service.get_outbound(transfer["id"])
        for field in ("filename", "uploader", "size", "sha256", "media_type", "type_conflict", "classification", "purpose", "scan_detail"):
            self.assertEqual(stored[field], item[field], field)
        self.assertIsInstance(json.loads(item["scan_detail"]), list)
        self.assertNotIn("storage_path", item)                         # 文件在存储里的位置不随待办下发

    def test_effective_policy_names_the_approval_actually_in_force(self):
        self.use_workflow()
        effective = self.service.effective_policy()
        approval = effective["directions"]["outbound"]["approval"]
        self.assertEqual(("workflow", "审批流程（平台内逐级审批）", 24), (approval["provider"], approval["provider_label"], approval["timeout_hours"]))
        self.assertEqual({"name": "外发审批", "enabled": True, "level_count": 2, "ready": True}, approval["workflow"])
        self.assertEqual(["local", "wecom", "workflow"], effective["approval_provider_order"])      # 名称与顺序都由后端下发
        self.assertEqual(effective["approval_provider_order"], list(effective["approval_providers"]))
        self.configure(enabled=False)                                            # 审批方式指向一个没启用的流程：策略表如实提示
        self.assertEqual({"name": "外发审批", "enabled": False, "level_count": 2, "ready": False},
                         self.service.effective_policy()["directions"]["outbound"]["approval"]["workflow"])
        self.service.set_outbound_policy({"enabled": True, "approval_provider": "local", "allowed_classifications": ["GENERAL"]}, "admin")
        approval = self.service.effective_policy()["directions"]["outbound"]["approval"]
        self.assertEqual(("local", "本地审批"), (approval["provider"], approval["provider_label"]))
        self.assertNotIn("workflow", approval)

    def test_undelivered_mail_is_listed_with_its_request_and_whether_a_retry_is_planned(self):
        self.service.store.execute("UPDATE users SET email='one@example.internal' WHERE username='approver1'")
        self.use_workflow(email={"notify": True, "host": "127.0.0.1", "port": 2525, "sender": "sfss@example.internal"})
        _, transfer = self.submit()
        self.service.service_approvals(int(time.time()))            # 口令文件不存在：有邮箱的那封等待重试；没邮箱的那封到此为止
        status, payload = self.admin("GET", "/v1/admin/approval-workflow")
        self.assertEqual((200, False), (status, payload["password_file_present"]))
        self.assertEqual([("design.txt", "pending", "approver1", "retrying", "邮件口令文件不存在或不可读"),
                          ("design.txt", "pending", "approver2", "stopped", "该账号没有邮箱地址")],
                         sorted((row["filename"], row["kind"], row["recipient"], row["delivery_state"], row["error"])
                                for row in payload["delivery_problems"]))
        self.assertEqual({"retrying", "stopped"}, set(labels.APPROVAL_DELIVERY))
        # 排队之后才补上邮箱：发送时以账号当前的邮箱为准，这封通知仍然发得出去
        self.service.store.execute("UPDATE users SET email='two@example.internal' WHERE username='approver2'")
        self.service.store.execute("UPDATE approval_notifications SET error='', sent_at=0, next_attempt_at=0 WHERE request_id=?", (transfer["id"],))
        sent = []
        original = notify_email.send
        notify_email.send = lambda settings, key, sender, recipient, subject, body: sent.append(recipient)
        try:
            with tempfile.TemporaryDirectory() as folder:
                secret = Path(folder) / "smtp-password"
                secret.write_text("mail-secret\n"); secret.chmod(0o600)
                self.restart_with(replace(self.service.settings, smtp_password_file=str(secret)))
                stats = self.service.service_approvals(int(time.time()) + 120)
        finally:
            notify_email.send = original
        self.assertEqual((2, ["one@example.internal", "two@example.internal"]), (stats["approval_emails_sent"], sent))
        self.assertEqual([], approval_workflow.delivery_problems(self.service.store))
        # 邮件未启用是管理员的配置：排队的通知静默作废，不重试，也不算“未送到”
        self.configure(email={"notify": False, "host": "", "sender": ""})
        self.service.store.execute("UPDATE approval_notifications SET error='old', sent_at=0, next_attempt_at=0 WHERE request_id=?", (transfer["id"],))
        self.service.service_approvals(int(time.time()))
        self.assertEqual([], approval_workflow.delivery_problems(self.service.store))
        self.assertTrue(all(row["next_attempt_at"] == approval_workflow.NEVER and not row["error"]
                            for row in self.notifications(transfer["id"])))

    def test_the_approval_pages_get_their_wording_from_the_api(self):
        vocabulary = self.me("a")["labels"]
        self.assertEqual(("批准", "拒绝"), tuple(vocabulary["approval_decisions"][key] for key in ("approved", "rejected")))
        self.assertEqual(("审批中", "已通过", "已驳回", "已过期"),
                         tuple(vocabulary["approval_states"][key] for key in ("pending", "approved", "rejected", "expired")))
        self.assertEqual({"pending", "reminder", "next_level", "approved", "rejected", "expired"}, set(vocabulary["approval_notices"]))
        self.assertEqual(("待我审批", "审批流程"), (vocabulary["pages"]["approvals"], vocabulary["pages"]["approval-flow"]))
        self.assertEqual({"starttls", "ssl"}, set(vocabulary["smtp_security"]))
        self.assertEqual(tuple(labels.APPROVAL_PROVIDERS), tuple(vocabulary["approval_providers"]))
        for action in ("approval.started", "approval.decision", "approval.pending.list", "admin.approval_workflow.read",
                       "admin.approval_workflow.update", "admin.approval_requests.read"):
            self.assertTrue(vocabulary["audit_actions"][action], action)


if __name__ == "__main__":
    unittest.main()
