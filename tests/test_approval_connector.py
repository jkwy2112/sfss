"""审批连接器协议（核心一侧）：审批人在企业微信、飞书的卡片或邮件里的处理页上批准或驳回。

连接器只出网、不监听公网端口；它与核心之间沿用中继协议的 mTLS + HMAC。这里守住的是边界：
- 发出去的通知只有“形状”——申请编号、文件名、类型、结构摘要、用途、级别——没有文件内容；
- 决定算不算数全部由核心判定：令牌对应一个审批人与一个级别，申请必须仍停在那一级，其余规则与门户里相同；
- 签名、时间窗、重放、格式不合规的回传一律拒绝；令牌不进审计日志；
- 企业微信账号靠一次性绑定码对上人，管理员不必事先知道每个人的账号标识；飞书按账号邮箱定位，不签发绑定码。
"""
import json
import secrets
import sys
import tempfile
import time
import unittest
from pathlib import Path
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from sfss import approval_notify, approval_workflow, notify_email
from sfss.approvals import relay_signature
from tests import test_approval_workflow as base, test_http

KIT = Path(__file__).resolve().parent.parent / "deploy" / "approval-connector"
if str(KIT) not in sys.path:
    sys.path.insert(0, str(KIT))
from sfss_approval_connector import protocol as kit_protocol                     # noqa: E402
from sfss_approval_connector.channels import base as kit_channel_base            # noqa: E402
from sfss_approval_connector.service import Connector as KitConnector             # noqa: E402
from sfss_approval_connector.store import Store as KitStore                       # noqa: E402

SUBMIT_KEY, CALLBACK_KEY = "s" * 32, "c" * 32
CONNECTOR = "/v1/integrations/approval-connector/callback"
CONTENT = b"classified layout notes\n"


class ApprovalConnectorTests(unittest.TestCase):
    request = test_http.HttpTest.request
    admin_token = test_http.HttpTest.admin_token
    restart_with = test_http.HttpTest.restart_with
    tearDown = test_http.HttpTest.tearDown
    setUp = base.ApprovalWorkflowTests.setUp
    admin = base.ApprovalWorkflowTests.admin
    workflow_body = base.ApprovalWorkflowTests.workflow_body
    configure = base.ApprovalWorkflowTests.configure
    use_workflow = base.ApprovalWorkflowTests.use_workflow
    submit = base.ApprovalWorkflowTests.submit
    decide = base.ApprovalWorkflowTests.decide
    notifications = base.ApprovalWorkflowTests.notifications

    def enable_connector(self, **settings):
        """把连接器链路配齐（地址、证书文件、两把不同的密钥）。"""
        folder = Path(self.temp.name) / "relay"; folder.mkdir(exist_ok=True)
        files = []
        for name in ("relay-ca.pem", "relay-client.pem", "relay-key.pem"):
            path = folder / name; path.write_text("fixture", encoding="utf-8"); files.append(str(path))
        Path(files[2]).chmod(0o600)
        self.restart_with(replace(self.service.settings,
                                  approval_relay_url="https://connector.internal/v1/notifications",
                                  approval_relay_ca_file=files[0], approval_relay_client_cert=files[1],
                                  approval_relay_client_key=files[2], approval_relay_submit_hmac_key=SUBMIT_KEY,
                                  approval_relay_callback_hmac_key=CALLBACK_KEY, **settings))

    def deliver(self, outcome=b'{"accepted": true}'):
        """跑一次投递，返回连接器收到的 (body, headers) 列表。outcome 是异常时模拟连接器不可达；
        是 (状态码, 响应体) 时模拟连接器带着原因拒绝。"""
        received = []
        def transport(_client, body, headers):
            received.append((body, headers))
            if isinstance(outcome, Exception):
                raise outcome
            return outcome if isinstance(outcome, tuple) else (200, outcome)
        with patch("sfss.approval_connector.ApprovalConnector._post", transport):
            self.service.service_approvals(int(time.time()))
        return received

    def retry(self, outcome=b'{"accepted": true}'):
        self.service.store.execute("UPDATE approval_notifications SET next_attempt_at=0 WHERE next_attempt_at<>?", (approval_workflow.NEVER,))
        return self.deliver(outcome)

    def callback(self, event, *, key=CALLBACK_KEY, skew=0, nonce=None):
        """连接器回传一个事件：按协议签名（HMAC + 时间戳 + 随机串）。"""
        body = json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
        timestamp = str(int(time.time()) + skew); nonce = nonce or secrets.token_urlsafe(18)
        return self.request("POST", CONNECTOR, body, {
            "Content-Type": "application/json", "Content-Length": str(len(body)),
            "X-SFSS-Approval-Timestamp": timestamp, "X-SFSS-Approval-Nonce": nonce,
            "X-SFSS-Approval-Signature": relay_signature(key, timestamp, nonce, body)})

    def rows(self, transfer_id):
        return {(row["kind"], row["recipient"]): row for row in self.notifications(transfer_id)}

    # ---- 通知：渠道、内容与签名 ---------------------------------------------------------------------
    def test_the_notice_carries_the_files_sha256(self):
        """卡片、邮件、处理页里带上文件的 SHA-256（2026-12-17 提出）：审批人据此核对批准的到底是哪一个文件，
        放行后下载方可以逐位比对。它排在大小之后、类型之前；没有或不像摘要的值不写。"""
        from sfss import approval_notice
        transfer = {"id": "t1", "filename": "notes.txt", "uploader": "alice", "size": 23, "created_at": 1700000000,
                    "sha256": "AB" * 32}
        lines = approval_notice.build("pending", transfer, {})["lines"]
        self.assertIn("SHA-256：" + "ab" * 32, lines)                                  # 统一成小写
        self.assertEqual("文件大小", [line.split("：")[0] for line in lines][lines.index("SHA-256：" + "ab" * 32) - 1])
        self.assertEqual("文件类型", [line.split("：")[0] for line in lines][lines.index("SHA-256：" + "ab" * 32) + 1])
        for value in ("", None, "not-a-hash", "ab" * 31):
            self.assertFalse(any(line.startswith("SHA-256：") for line in
                                 approval_notice.build("pending", {**transfer, "sha256": value}, {})["lines"]), value)

    def test_notifications_go_through_the_connector_with_the_shape_of_the_file_never_its_content(self):
        self.enable_connector()
        self.use_workflow(channels={"wecom": True})
        status, _ = self.admin("PUT", "/v1/admin/users/approver1", {"wecom_userid": "zhangsan"})
        self.assertEqual(200, status)
        _, transfer = self.submit(content=CONTENT)
        received = self.deliver()
        self.assertEqual(1, len(received))                        # approver2 没有绑定企业微信、也没开邮件：发不出，原因可见
        body, headers = received[0]
        notice = json.loads(body)
        self.assertEqual((2, "wecom", "zhangsan", "userid", "pending", True),
                         (notice["version"], notice["channel"], notice["address"], notice["address_type"],
                          notice["kind"], notice["decision"]))
        text = "\n".join(notice["lines"])
        self.assertIn("申请编号：" + approval_workflow.reference_code(transfer["id"], transfer["created_at"]), text)
        self.assertIn("待你审批的外发申请：design.txt", notice["title"])
        for expected in ("文件名称：design.txt", "申请人：alice", "SHA-256：" + transfer["sha256"],
                         "文件类型：纯文本（text/plain，.txt）",
                         "文件结构：1 行文本", "当前级别：部门主管（第 1/2 级）", "待处理的审批人：approver1、approver2",
                         "审批时限："):
            self.assertIn(expected, text)
        self.assertNotIn("classified layout", body.decode())      # 发出去的只有“形状”
        self.assertIn("敏感内容：密级或保密标识 1 处（第 1 行）", text)     # 敏感内容检查：只有类别、次数、行号
        self.assertLess(text.index("文件结构："), text.index("敏感内容："))
        self.assertEqual((transfer["approval_expires_at"], notice["decision"]), (notice["expires_at"], True))
        timestamp, nonce = headers["X-SFSS-Approval-Timestamp"], headers["X-SFSS-Approval-Nonce"]
        self.assertEqual(relay_signature(SUBMIT_KEY, timestamp, nonce, body), headers["X-SFSS-Approval-Signature"])
        sent, other = self.rows(transfer["id"])["pending", "approver1"], self.rows(transfer["id"])["pending", "approver2"]
        self.assertEqual(("wecom", 1, True), (sent["channel"], sent["level"], bool(sent["sent_at"])))
        self.assertEqual(sent["dedup_key"], notice["idempotency_key"])
        self.assertTrue(24 <= len(sent["token"]) <= 64)
        self.assertNotIn(sent["token"], json.dumps(self.service.store.all("SELECT details FROM audit_events")))   # 令牌不进审计
        self.assertEqual(("该账号没有绑定企业微信账号", "wecom", approval_workflow.NEVER),
                         (other["error"], other["channel"], other["next_attempt_at"]))

    def test_channel_follows_the_account_then_the_enabled_channels_that_have_an_address(self):
        store = self.service.store
        everything = {"wecom": True, "feishu": True, "email": True}
        store.execute("UPDATE users SET email='one@example.internal' WHERE username='approver1'")
        self.assertEqual(("feishu", "email", "one@example.internal"),
                         approval_notify.channel_for(store, "approver1", everything))        # 飞书没绑定时按邮箱定位；企业微信优先于它
        self.assertEqual(("feishu", "email", "one@example.internal"), approval_notify.channel_for(store, "approver1", everything))
        store.execute("UPDATE users SET wecom_userid='zs' WHERE username='approver1'")
        self.assertEqual(("wecom", "userid", "zs"), approval_notify.channel_for(store, "approver1", everything))
        store.execute("UPDATE users SET notify_channel='email' WHERE username='approver1'")
        self.assertEqual(("email", "email", "one@example.internal"), approval_notify.channel_for(store, "approver1", everything))
        store.execute("UPDATE users SET notify_channel='wecom' WHERE username='approver1'")
        with self.assertRaisesRegex(approval_notify.Undeliverable, "通知方式设为企业微信，但管理台没有启用这个渠道"):
            approval_notify.channel_for(store, "approver1", {**everything, "wecom": False})   # 指定了方式而渠道没启用：直说
        store.execute("UPDATE users SET notify_channel='feishu', feishu_userid='ou_abc' WHERE username='approver1'")
        self.assertEqual(("feishu", "open_id", "ou_abc"), approval_notify.channel_for(store, "approver1", everything))
        store.execute("UPDATE users SET notify_channel='email', email='' WHERE username='approver1'")
        with self.assertRaisesRegex(approval_notify.Undeliverable, "该账号没有邮箱地址"):      # 指定了方式却没有地址：直说
            approval_notify.channel_for(store, "approver1", everything)
        store.execute("UPDATE users SET wecom_userid='', feishu_userid='', notify_channel='' WHERE username='approver1'")
        with self.assertRaisesRegex(approval_notify.Undeliverable, "该账号没有可用的通知地址：该账号没有绑定企业微信账号；该账号没有邮箱地址，也没有绑定飞书账号"):
            approval_notify.channel_for(store, "approver1", everything)       # 三个渠道都启用但一个地址都没有：把缺的一次说清
        self.assertTrue(self.silent(store, "approver2", {"wecom": False, "feishu": False, "email": False}))   # 渠道全关：静默
        self.assertFalse(self.silent(store, "approver2", everything))          # 渠道开着而没地址：不是静默，要给管理员看

    def silent(self, store, username, enabled):
        """一个渠道都没启用：静默跳过（管理员的配置，不算问题）。返回是否静默。"""
        try:
            approval_notify.channel_for(store, username, enabled)
        except approval_notify.Undeliverable as exc:
            return exc.silent
        return False

    def test_connector_outages_retry_with_backoff_and_keep_the_token(self):
        self.enable_connector()
        self.use_workflow(channels={"wecom": True})
        self.service.store.execute("UPDATE users SET wecom_userid='zhangsan' WHERE username='approver1'")
        _, transfer = self.submit(content=CONTENT)
        self.deliver(OSError("Connection refused"))
        row = self.rows(transfer["id"])["pending", "approver1"]
        self.assertEqual((1, 0), (row["attempts"], row["sent_at"]))
        self.assertIn("ConnectorError: 审批连接器无法访问", row["error"])
        self.assertGreater(row["next_attempt_at"], int(time.time()))
        token = row["token"]
        refused = (422, '{"error": "连接器没有配置飞书渠道"}'.encode())
        self.assertEqual(1, len(self.retry(refused)))                 # 连接器带着原因拒绝：原因给管理员看，同样重试
        self.assertIn("ConnectorError: 审批连接器没有接受这条通知：连接器没有配置飞书渠道",
                      self.rows(transfer["id"])["pending", "approver1"]["error"])
        self.assertEqual(2, self.rows(transfer["id"])["pending", "approver1"]["attempts"])
        self.retry()
        row = self.rows(transfer["id"])["pending", "approver1"]
        self.assertEqual((3, token, True, ""), (row["attempts"], row["token"], bool(row["sent_at"]), row["error"]))
        # 连续失败到上限后不再重试，原因留在记录里；审批本身不受影响
        self.service.store.execute("UPDATE approval_notifications SET sent_at=0, error='', attempts=0, next_attempt_at=0 "
                                   "WHERE recipient='approver1'")
        for _ in range(approval_workflow.MAX_DELIVERY_ATTEMPTS):
            self.retry(OSError("Connection refused"))
        row = self.rows(transfer["id"])["pending", "approver1"]
        self.assertEqual((approval_workflow.MAX_DELIVERY_ATTEMPTS, approval_workflow.NEVER, False),
                         (row["attempts"], row["next_attempt_at"], bool(row["sent_at"])))
        self.assertEqual(0, len(self.deliver()))                                 # 到此为止，不再尝试
        self.assertEqual("pending_approval", self.service.get_outbound(transfer["id"])["state"])
        self.assertEqual({("pending", "approver1"), ("pending", "approver2")}, {(item["kind"], item["recipient"])
                         for item in approval_workflow.delivery_problems(self.service.store)})

    # ---- 决定：签名校验、令牌与级别、幂等 ----------------------------------------------------------
    def test_approvals_are_handled_only_through_im_when_every_portal_is_closed(self):
        """落地侧的门户全关、只开即时通讯：流程可以启用（至少有一个入口），门户里的待办与决定一律拒绝，
        卡片上的批准经连接器回传照常算数——回传不是区域门户，不受入口设置限制。"""
        self.enable_connector()
        self.use_workflow(channels={"wecom": True}, portals={"green": False})
        self.service.store.execute("UPDATE users SET wecom_userid='zhangsan' WHERE username='approver1'")
        _, transfer = self.submit(content=CONTENT)
        self.assertEqual(1, len(self.deliver()))
        for zone in ("green", "red"):
            self.assertEqual(403, self.request("GET", "/v1/approvals/pending", headers={"Authorization": "Bearer r1", "X-SFSS-Zone": zone, **base.JSON})[0])
            self.assertEqual(403, self.decide(transfer["id"], "r1", True, zone=zone)[0])
        mine = self.rows(transfer["id"])["pending", "approver1"]["token"]
        status, _, payload = self.callback({"version": 2, "type": "decision", "event_id": "evt-1", "token": mine,
                                            "decision": "approved", "comment": "同意", "channel": "wecom", "actor": "zhangsan"})
        self.assertEqual((200, 2), (status, json.loads(payload)["transfer"]["approval"]["current_level"]))

    def test_decisions_are_judged_by_the_core_from_a_signed_token_never_from_the_connectors_say_so(self):
        self.enable_connector()
        self.use_workflow(channels={"wecom": True, "feishu": True})
        self.service.store.execute("UPDATE users SET wecom_userid='zhangsan' WHERE username='approver1'")
        self.service.store.execute("UPDATE users SET wecom_userid='lisi' WHERE username='approver2'")
        self.service.store.execute("UPDATE users SET email='three@example.internal' WHERE username='approver3'")
        _, transfer = self.submit(content=CONTENT)
        self.assertEqual(2, len(self.deliver()))
        mine, theirs = (self.rows(transfer["id"])["pending", name]["token"] for name in ("approver1", "approver2"))
        approve = {"version": 2, "type": "decision", "event_id": "evt-1", "token": mine, "decision": "approved",
                   "comment": "同意外发", "channel": "wecom", "actor": "zhangsan"}
        # 签名不对、时间窗之外、格式不合规、令牌不认识：一律拒绝，申请原样不动
        self.assertEqual(401, self.callback(approve, key="x" * 32)[0])
        self.assertEqual(401, self.callback(approve, skew=-3600)[0])
        self.assertEqual(401, self.callback(approve, nonce="bad nonce!")[0])
        for bad, expected in (({**approve, "decision": "maybe"}, 400), ({**approve, "channel": "sms"}, 400),
                              ({**approve, "type": "unknown"}, 400), ({**approve, "token": "x" * 24}, 404),
                              ({**approve, "event_id": ""}, 400),
                              ({**approve, "comment": "长" * 1001}, 400),
                              ({"version": 2, "type": "decision", "event_id": "evt-x", "token": mine}, 400),
                              ({**approve, "version": 1}, 400)):          # 旧协议的形状：按旧协议校验，同样拒绝
            self.assertEqual(expected, self.callback(bad)[0], bad)
        status, _, payload = self.callback(approve)
        data = json.loads(payload)
        self.assertEqual((200, "processed", 2), (status, data["status"], data["transfer"]["approval"]["current_level"]))
        self.assertEqual([{"level_order": 1, "username": "approver1", "decision": "approved", "comment": "同意外发",
                           "created_at": data["transfer"]["approval"]["history"][0]["created_at"]}],
                         data["transfer"]["approval"]["history"])
        recorded = json.loads(self.service.store.one("SELECT details FROM audit_events WHERE action='approval.decision'")["details"])
        self.assertEqual(("wecom", "zhangsan", 1), (recorded["channel"], recorded["operator"], recorded["level"]))
        self.assertNotIn(mine, json.dumps(recorded))
        # 连接器重试同一事件（新的时间戳与随机串）：幂等；同一事件号换了内容：冲突
        self.assertEqual("duplicate", json.loads(self.callback(approve)[2])["status"])
        self.assertEqual(409, self.callback({**approve, "comment": "改口"})[0])
        # 第一级已经过去：同一个人的令牌、同级别另一个人的令牌，都不能再用来做决定
        self.assertEqual(409, self.callback({**approve, "event_id": "evt-2"})[0])
        self.assertEqual(409, self.callback({**approve, "event_id": "evt-3", "token": theirs, "actor": "lisi"})[0])
        self.assertEqual("pending_approval", self.service.get_outbound(transfer["id"])["state"])
        # 第二级：approver3 没有绑定飞书账号，按邮箱定位；驳回意见随决定记下，申请人收到驳回通知
        received = self.deliver()
        self.assertEqual(1, len(received))
        registered = json.loads(received[0][0])
        self.assertEqual(("feishu", "email", "three@example.internal"), (registered["channel"], registered["address_type"], registered["address"]))
        third = self.rows(transfer["id"])["pending", "approver3"]
        self.assertEqual(("feishu", 2), (third["channel"], third["level"]))
        reject = {"version": 2, "type": "decision", "event_id": "evt-9", "token": third["token"], "decision": "rejected",
                  "comment": "缺少审批单号", "channel": "feishu", "actor": "ou_abc"}
        status, _, payload = self.callback(reject)
        current = json.loads(payload)["transfer"]
        self.assertEqual((200, "approval_rejected", "缺少审批单号", "approver3"),
                         (status, current["state"], current["approval_comment"], current["approval_actor"]))
        self.assertEqual([("pending", "approver1"), ("pending", "approver2"), ("pending", "approver3"), ("next_level", "alice"),
                          ("rejected", "alice")], [(row["kind"], row["recipient"]) for row in self.notifications(transfer["id"])])
        self.assertEqual(409, self.callback({**approve, "event_id": "evt-4"})[0])

    def test_a_token_that_was_never_delivered_or_whose_request_expired_cannot_decide(self):
        self.enable_connector()
        self.use_workflow(channels={"wecom": True})
        self.service.store.execute("UPDATE users SET wecom_userid='zhangsan' WHERE username='approver1'")
        _, transfer = self.submit(content=CONTENT)
        self.deliver(OSError("Connection refused"))
        row = self.rows(transfer["id"])["pending", "approver1"]            # 令牌已生成，但通知没有送出去
        self.assertEqual(409, self.callback({"version": 2, "type": "decision", "event_id": "evt-1", "token": row["token"],
                                              "decision": "approved", "channel": "wecom", "actor": "zhangsan"})[0])
        self.retry()
        self.service.store.execute("UPDATE outbound_transfers SET approval_expires_at=? WHERE id=?", (int(time.time()) - 1, transfer["id"]))
        status, _, payload = self.callback({"version": 2, "type": "decision", "event_id": "evt-2", "token": row["token"],
                                            "decision": "approved", "channel": "wecom", "actor": "zhangsan"})
        self.assertEqual((409, "approval request expired"), (status, json.loads(payload)["error"]))
        self.assertEqual(("expired", "expired"), (self.service.get_outbound(transfer["id"])["state"],
                                                  self.service.approval_view(transfer["id"])["state"]))

    def test_email_carries_a_link_to_the_connector_page_when_one_is_configured(self):
        with tempfile.TemporaryDirectory() as folder:
            secret = Path(folder) / "smtp-password"
            self.enable_connector(smtp_password_file=str(secret))
            secret.write_text(notify_email.password_file("127.0.0.1", 2525, "mail-secret")); secret.chmod(0o600)
            self.service.store.execute("UPDATE users SET email='one@example.internal' WHERE username='approver1'")
            self.use_workflow(email={"notify": True, "host": "127.0.0.1", "port": 2525, "security": "starttls",
                                     "username": "sfss", "sender": "sfss@example.internal", "portal_url": "https://red.example.internal:8444"},
                              channels={"decision_url": "https://approve.example.com/"})
            _, transfer = self.submit(content=CONTENT)
            sent = []
            original = notify_email.send
            notify_email.send = lambda settings, key, sender, recipient, subject, body: sent.append((recipient, body))
            try:
                received = self.retry()
            finally:
                notify_email.send = original
            token = self.rows(transfer["id"])["pending", "approver1"]["token"]
            self.assertEqual(1, len(received))                            # 邮件渠道也向连接器登记：处理页打开时才有内容可显示
            registered = json.loads(received[0][0])
            self.assertEqual(("email", "", token, True), (registered["channel"], registered["address"], registered["token"], registered["decision"]))
            self.assertIn(f"批准或驳回请打开：https://approve.example.com/a/{token}", sent[0][1])
            self.assertIn("https://red.example.internal:8444", sent[0][1])
            self.assertNotIn("classified layout", sent[0][1])
            status, _, payload = self.callback({"version": 2, "type": "decision", "event_id": "evt-1", "token": token,
                                                "decision": "approved", "channel": "email", "actor": "one@example.internal"})
            self.assertEqual((200, 2), (status, json.loads(payload)["transfer"]["approval"]["current_level"]))

    # ---- IM 账号绑定码 ------------------------------------------------------------------------------
    def test_binding_codes_link_an_im_account_to_a_user_without_the_admin_knowing_its_identifier(self):
        self.enable_connector()
        body = json.dumps({"channel": "wecom"}).encode()
        self.assertEqual(403, self.request("POST", "/v1/admin/users/approver1/im-binding", body,
                                           {"Authorization": "Bearer a", "Content-Type": "application/json",
                                            "Content-Length": str(len(body))})[0])
        self.assertEqual(404, self.admin("POST", "/v1/admin/users/nobody/im-binding", {"channel": "wecom"})[0])
        self.assertEqual(400, self.admin("POST", "/v1/admin/users/approver1/im-binding", {"channel": "email"})[0])
        status, binding = self.admin("POST", "/v1/admin/users/approver1/im-binding", {"channel": "wecom"})
        self.assertEqual((201, approval_workflow.BINDING_TTL_SECONDS),
                         (status, binding["expires_at"] - int(time.time())))
        self.assertRegex(binding["code"], f"^[{approval_workflow.BINDING_ALPHABET}]{{8}}$")
        bind = {"version": 2, "type": "bind", "event_id": "bind-1", "code": binding["code"], "channel": "wecom", "address": "wm_encrypted"}
        for bad in ({**bind, "code": "NOT-A-CODE"}, {**bind, "channel": "feishu"}, {**bind, "address": "has space"},
                    {**bind, "code": binding["code"].lower() + "!"}):
            self.assertIn(self.callback(bad)[0], (400, 404), bad)
        status, _, payload = self.callback(bind)
        self.assertEqual((200, {"status": "bound", "username": "approver1", "channel": "wecom"}), (status, json.loads(payload)))
        self.assertEqual("wm_encrypted", approval_workflow.notify_profile(self.service.store, "approver1")["wecom_userid"])
        self.assertEqual(("approval-connector", "approval.im.bind"),
                         tuple(self.service.store.one("SELECT actor,action FROM audit_events WHERE action='approval.im.bind'").values()))
        self.assertEqual("bound", json.loads(self.callback(bind)[2])["status"])       # 回传丢失后的重试：结果不变
        self.assertEqual(404, self.callback({**bind, "event_id": "bind-2", "address": "someone_else"})[0])   # 码只能用一次
        # 飞书按账号邮箱定位，不签发绑定码：管理接口拒绝并说明原因，连接器的飞书绑定回传也到不了账号
        status, payload = self.admin("POST", "/v1/admin/users/approver1/im-binding", {"channel": "feishu"})
        self.assertEqual((400, "飞书账号按邮箱定位，不需要绑定码"), (status, payload["error"]))
        self.assertEqual(400, self.callback({**bind, "event_id": "bind-4", "channel": "feishu", "address": "ou_xxx"})[0])
        self.assertEqual({"wecom_userid": "wm_encrypted", "feishu_userid": "", "notify_channel": "", "email": ""},
                         approval_workflow.notify_profile(self.service.store, "approver1"))
        self.assertEqual(404, self.callback({**bind, "event_id": "bind-3"})[0])        # 用过的码换一个事件号也不行
        # 账号上直接指定的飞书账号（旧数据，或管理员手工填的）优先于邮箱定位；管理员也可以直接填写或清除，
        # 不合法的值与不认识的字段都被拒绝
        self.assertEqual(200, self.admin("PUT", "/v1/admin/users/approver1", {"wecom_userid": "", "feishu_userid": "ou_xxx"})[0])
        self.assertEqual(200, self.admin("PUT", "/v1/admin/users/approver1", {"notify_channel": "feishu"})[0])
        self.assertEqual({"wecom_userid": "", "feishu_userid": "ou_xxx", "notify_channel": "feishu", "email": ""},
                         approval_workflow.notify_profile(self.service.store, "approver1"))
        for bad in ({"notify_channel": "sms"}, {"wecom_userid": "has space"}, {"feishu_userid": "x" * 129}, {"email_cc": "x"}):
            status, payload = self.admin("PUT", "/v1/admin/users/approver1", bad)
            self.assertEqual((400, True), (status, "error" in payload), bad)
        self.assertEqual(404, self.admin("PUT", "/v1/admin/users/nobody", {"wecom_userid": "zs"})[0])

    def test_im_channels_cannot_be_enabled_until_the_connector_link_is_configured(self):
        status, payload = self.admin("GET", "/v1/admin/approval-workflow")
        self.assertEqual((False, True), (payload["connector"]["configured"], bool(payload["connector"]["errors"])))
        self.assertEqual({"wecom": False, "feishu": False, "decision_url": ""}, payload["workflow"]["channels"])
        for channels in ({"wecom": True}, {"feishu": True}, {"decision_url": "https://approve.example.com"}):
            status, payload = self.admin("PUT", "/v1/admin/approval-workflow", self.workflow_body(channels=channels))
            self.assertEqual((400, True), (status, "审批连接器没有配置好" in payload["error"]), channels)
        for bad in ({"decision_url": "http://approve.example.com"}, {"decision_url": "https://a.example.com/x y"}, {"wecom": "yes"}):
            status, _ = self.admin("PUT", "/v1/admin/approval-workflow", self.workflow_body(channels=bad))
            self.assertEqual(400, status, bad)
        self.enable_connector()
        self.assertEqual({"configured": True, "errors": []}, self.admin("GET", "/v1/admin/approval-workflow")[1]["connector"])
        status, payload = self.admin("PUT", "/v1/admin/approval-workflow",
                                     self.workflow_body(channels={"wecom": True, "feishu": False, "decision_url": "https://approve.example.com"}))
        self.assertEqual((200, {"wecom": True, "feishu": False, "decision_url": "https://approve.example.com"}),
                         (status, payload["workflow"]["channels"]))
        self.assertEqual(("外发审批", 2, {"notify": False, "host": "", "port": 587, "security": "starttls", "username": "",
                                      "sender": "", "portal_url": ""}),
                         (payload["workflow"]["name"], len(payload["workflow"]["levels"]), payload["workflow"]["email"]))
        # 链路后来配坏了：已启用的渠道不挡住其它修改（否则管理员改不了流程），只有“新启用”才被拒绝
        self.restart_with(replace(self.service.settings, approval_relay_submit_hmac_key="short"))
        self.assertEqual(200, self.admin("PUT", "/v1/admin/approval-workflow",
                                         self.workflow_body(channels={"wecom": True, "feishu": False, "decision_url": "https://approve.example.com"},
                                                            name="改名"))[0])
        self.assertEqual(400, self.admin("PUT", "/v1/admin/approval-workflow",
                                         self.workflow_body(channels={"wecom": True, "feishu": True, "decision_url": "https://approve.example.com"}))[0])


if __name__ == "__main__":
    unittest.main()


class EndToEndTests(unittest.TestCase):
    """核心与真正的连接器逻辑放在一起走一遍：登记、投递、点按钮、回传、绑定、处理页。中间只把网络换成函数调用。"""
    request = test_http.HttpTest.request
    admin_token = test_http.HttpTest.admin_token
    restart_with = test_http.HttpTest.restart_with
    tearDown = test_http.HttpTest.tearDown
    setUp = base.ApprovalWorkflowTests.setUp
    admin = base.ApprovalWorkflowTests.admin
    workflow_body = base.ApprovalWorkflowTests.workflow_body
    configure = base.ApprovalWorkflowTests.configure
    use_workflow = base.ApprovalWorkflowTests.use_workflow
    submit = base.ApprovalWorkflowTests.submit
    notifications = base.ApprovalWorkflowTests.notifications
    enable_connector = ApprovalConnectorTests.enable_connector
    rows = ApprovalConnectorTests.rows

    class Stub(kit_channel_base.Channel):
        def __init__(self, name):
            self.name, self.sent, self.texts = name, [], []

        def configured(self):
            return True

        def send(self, notice):
            self.sent.append(notice)
            return {"card_id": "card-" + notice["token"][:6], "message_id": "om_" + notice["token"][:6]}

        def send_text(self, address, address_type, text):
            self.texts.append(text)

    def setUpEndToEnd(self):
        self.enable_connector()
        self.kit = KitConnector(KitStore(":memory:"), self, submit_key=SUBMIT_KEY)
        for name in ("wecom", "feishu"):
            self.kit.channels[name] = self.Stub(name)
            self.kit.replies[name] = self.kit.channels[name].send_text

    # 连接器 → 核心：经核心真实的回传处理器（验签、防重放、判定）
    def post(self, event, **_options):
        body = kit_protocol.canonical(event)
        headers = kit_protocol.signed_headers(CALLBACK_KEY, body)
        status, _, payload = self.request("POST", CONNECTOR, body, {"Content-Type": "application/json",
                                                                   "Content-Length": str(len(body)), **headers})
        return status, (json.loads(payload) if payload else None)

    # 核心 → 连接器：经连接器真实的登记入口（验签、防重放、幂等）
    def transport(self, body, headers):
        try:
            return 200, json.dumps(self.kit.register(body, headers.get)).encode()
        except kit_protocol.ProtocolError as exc:
            return exc.status, json.dumps({"error": exc.message}).encode()

    def deliver(self):
        with patch("sfss.approval_connector.ApprovalConnector._post", lambda _client, body, headers: self.transport(body, headers)):
            self.service.service_approvals(int(time.time()))
        return self.kit.deliver_pending()

    def test_binding_card_clicks_reasons_and_the_page_all_end_in_core_decisions(self):
        self.setUpEndToEnd()
        self.use_workflow(channels={"wecom": True, "feishu": True, "decision_url": "https://approve.example.com"})
        self.service.store.execute("UPDATE users SET email='three@example.internal' WHERE username='approver3'")
        # 绑定：管理员生成绑定码，审批人把它发给机器人，连接器回传，核心把 IM 账号记到审批人身上
        status, binding = self.admin("POST", "/v1/admin/users/approver1/im-binding", {"channel": "wecom"})
        self.assertEqual(201, status)
        self.assertEqual("已绑定 SFSS 账号 approver1。之后待你审批的通知会发到这里。",
                         self.kit.handle_text("wecom", "wm_zhangsan", "绑定 " + binding["code"]))
        self.assertEqual("wm_zhangsan", approval_workflow.notify_profile(self.service.store, "approver1")["wecom_userid"])
        # 第一级：通知经连接器投递到企业微信；审批人点“批准”，决定回到核心，进入第二级
        _, transfer = self.submit(content=CONTENT)
        self.assertEqual(1, self.deliver())                                     # approver2 没有绑定企业微信：核心一侧就发不出
        wecom, feishu = self.kit.channels["wecom"], self.kit.channels["feishu"]
        self.assertEqual(1, len(wecom.sent))
        self.assertNotIn(CONTENT.decode().strip(), json.dumps(wecom.sent[0]["lines"], ensure_ascii=False))
        token = self.rows(transfer["id"])["pending", "approver1"]["token"]
        self.assertEqual((True, "已收到，正在处理…"), self.kit.card_decision("wecom", "wm_zhangsan", "card-" + token[:6], "approved"))
        self.kit.flush()
        self.assertEqual(("sent", 2), (self.kit.store.one("SELECT state FROM decisions")["state"],
                                       self.service.approval_view(transfer["id"])["current_level"]))    # 决定回到核心，进入第二级
        self.assertIn("已批准：", wecom.texts[0])
        self.assertEqual(1, self.deliver())                                          # 第二级：approver3 经飞书（按邮箱定位）
        third = self.rows(transfer["id"])["pending", "approver3"]
        registered = self.kit.store.one("SELECT channel, address_type, address FROM notices WHERE token=?", (third["token"],))
        self.assertEqual(("feishu", "feishu", "email", "three@example.internal"),
                         (third["channel"], registered["channel"], registered["address_type"], registered["address"]))
        token3 = self.rows(transfer["id"])["pending", "approver3"]["token"]
        card = "card-" + token3[:6]
        self.assertEqual((True, "请直接回复一条消息写明驳回原因（15 分钟内有效）；不回复就不会驳回。"),
                         self.kit.card_decision("feishu", "ou_three", card, "rejected", message_id="om_" + token3[:6]))
        self.assertEqual("已收到驳回原因，正在处理。", self.kit.handle_text("feishu", "ou_three", "缺少审批单号"))
        current = self.service.get_outbound(transfer["id"])
        self.assertEqual(("approval_rejected", "approver3", "缺少审批单号"), (current["state"], current["approval_actor"], current["approval_comment"]))
        steps = self.service.approval_view(transfer["id"])["history"]
        self.assertEqual([("approver1", "approved"), ("approver3", "rejected")], [(step["username"], step["decision"]) for step in steps])
        self.assertIn("已驳回：", feishu.texts[0])

    def test_an_email_link_decision_runs_through_the_connector_page(self):
        with tempfile.TemporaryDirectory() as folder:
            secret = Path(folder) / "smtp-password"
            self.enable_connector(smtp_password_file=str(secret))
            secret.write_text(notify_email.password_file("127.0.0.1", 2525, "mail-secret")); secret.chmod(0o600)
            self.setUpEndToEnd()
            self.service.store.execute("UPDATE users SET email='one@example.internal' WHERE username='approver1'")
            self.use_workflow(email={"notify": True, "host": "127.0.0.1", "port": 2525, "security": "starttls",
                                     "username": "sfss", "sender": "sfss@example.internal"},
                              channels={"decision_url": "https://approve.example.com"})
            _, transfer = self.submit(content=CONTENT)
            original = notify_email.send
            notify_email.send = lambda settings, key, sender, recipient, subject, body: None
            try:
                self.service.store.execute("UPDATE approval_notifications SET next_attempt_at=0")
                self.deliver()
            finally:
                notify_email.send = original
            token = self.rows(transfer["id"])["pending", "approver1"]["token"]
            self.assertEqual(("open", ""), self.kit.page_result(token))
            self.assertEqual(("refused", "驳回必须写明原因"), self.kit.page_decision(token, "rejected", ""))
            self.assertEqual(("done", "已批准"), self.kit.page_decision(token, "approved", "同意"))
            self.assertEqual(2, self.service.approval_view(transfer["id"])["current_level"])
            self.assertEqual(("done", "已批准，这条链接不能再使用。"), self.kit.page_result(token))
