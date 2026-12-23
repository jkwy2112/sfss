"""审批连接器（deploy/approval-connector）：只出网的小服务——把通知投递到 IM、接住审批人的操作、把决定签名回传。

这里不连任何真实平台：企业微信的长连接用一段“脚本化”的假连接，飞书用假的 SDK 对象（装了 lark-oapi 时另有
一条用真实 SDK 核对名字的用例，同样不连平台）。守住的是边界：
- 核心登记通知必须带正确签名、在时间窗内、随机串不重放；不合规的请求什么都进不来；
- 决定只能来自收到通知的那个人：卡片按钮按点的人核对，处理页按一次性令牌核对；
- 回传带签名、可重试、幂等；核心拒绝时把原因说清楚；连接器自己不做任何审批规则判定；
- 发出去的文字与核心登记的一致并转义，决定令牌不出现在任何 IM 消息或卡片上；
- 与核心的签名实现逐字节一致（两边放在一起对）。
"""
import hashlib
import importlib.util
import json
import logging
import queue
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
KIT = ROOT / "deploy" / "approval-connector"
if str(KIT) not in sys.path:
    sys.path.insert(0, str(KIT))

from sfss_approval_connector import config as kit_config                 # noqa: E402
from sfss_approval_connector import core_client, page, protocol, server  # noqa: E402
from sfss_approval_connector.channels import base as channel_base        # noqa: E402
from sfss_approval_connector.channels.feishu import FeishuChannel, RedactSessionCredentials, message_card  # noqa: E402
from sfss_approval_connector.channels.feishu import quiet_sdk_log, redact_session_credentials  # noqa: E402
from sfss_approval_connector.channels.wecom import WeComChannel, interaction_card  # noqa: E402
from sfss_approval_connector.service import Connector, receipt           # noqa: E402
from sfss_approval_connector.store import Store                          # noqa: E402

SUBMIT_KEY, CALLBACK_KEY = "s" * 32, "c" * 32
TOKEN = "T" * 32                      # 协议要求 16..128 个安全字符
TITLE = "待你审批的外发申请：layout.gds"
FILE = "layout.gds"
WAITING_FOR_REASON = "请直接回复一条消息写明驳回原因（15 分钟内有效）；不回复就不会驳回。"
# 只给测试用的一次性自签证书与私钥（P-256，2026-12 生成，不保护任何东西）：构造 TLS 上下文时要能解析的 PEM
TEST_CERT = """-----BEGIN CERTIFICATE-----
MIIBkjCCATegAwIBAgIUWlsIBLoJbqutYELvNd8TSiec+VgwCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSY29ubmVjdG9yLWtpdC10ZXN0MCAXDTI2MTIxNTAwMjMzN1oY
DzIxMjYxMTIxMDAyMzM3WjAdMRswGQYDVQQDDBJjb25uZWN0b3Ita2l0LXRlc3Qw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARg2uKQYkdYJceLvZbka6XVeTluWqjd
63w5b3o1tt/4ghlG6yWoeVRJFeY6UTnptIf4o7rYqdhFpWIyYVH/E/ojo1MwUTAd
BgNVHQ4EFgQUhQAHlWYlpbpBr/dFVV5sBhZ2Y9YwHwYDVR0jBBgwFoAUhQAHlWYl
pbpBr/dFVV5sBhZ2Y9YwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBG
AiEAiE8TNUqDpg+GLf9ZwAzcMYCX+TzBXnXgalNtGbHP8O0CIQC5fRAXDgwyKfSS
NSg9Cs83Ax/odP3EMg4rjY4S7AtvTg==
-----END CERTIFICATE-----"""
TEST_KEY = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIECBDFD+YTxWuSPVovkh5BdBle7fga/TZnWnIPuz3OwZoAoGCCqGSM49
AwEHoUQDQgAEYNrikGJHWCXHi72W5Gul1Xk5blqo3et8OW96Nbbf+IIZRuslqHlU
SRXmOlE56bSH+KO62KnYRaViMmFR/xP6Iw==
-----END EC PRIVATE KEY-----"""


def notice_payload(**changes):
    payload = {"version": 2, "token": TOKEN, "channel": "wecom", "address": "zhangsan", "address_type": "userid",
               "kind": "pending", "decision": True, "reference": "SFSS-20261215-A1B2C3D4E5F6", "title": TITLE,
               "lines": ["申请编号：SFSS-20261215-A1B2C3D4E5F6", "文件名称：layout.gds", "申请人：alice",
                         "文件类型：GDSII 版图（application/octet-stream，.gds）", "文件结构：库名 LIBTEST；单元数 3"],
               "expires_at": int(time.time()) + 3600, "idempotency_key": "pending:t1:1:0:approver1"}
    payload.update(changes)
    return payload


def email_notice(token="E" * 40, key="mail-1", **changes):
    return notice_payload(token=token, idempotency_key=key, channel="email", address="", address_type="", **changes)


class FakeCore:
    """假装是核心：记下回传的事件，按脚本回答。"""

    def __init__(self, answers=None, failure=None):
        self.answers, self.failure, self.events = list(answers or []), failure, []

    def post(self, event, **_options):
        self.events.append(event)
        if self.failure:
            raise self.failure
        return self.answers.pop(0) if self.answers else (200, {"status": "processed"})


class ChannelStub(channel_base.Channel):
    """假装是一个 IM 渠道：记下投递的通知与回执，不连任何平台。"""

    def __init__(self, name="wecom"):
        self.name, self.sent, self.texts, self.error = name, [], [], None

    def configured(self):
        return True

    def send(self, notice):
        if self.error:
            raise self.error
        self.sent.append(notice)
        return {"card_id": "card-" + notice["token"][:6], "message_id": "om_" + notice["token"][:6]}

    def send_text(self, address, address_type, text):
        self.texts.append((address, address_type, text))


def make_connector(answers=None, channels=("wecom",), failure=None):
    store = Store(":memory:")
    core = FakeCore(answers, failure)
    connector = Connector(store, core, submit_key=SUBMIT_KEY)
    for name in channels:
        stub = ChannelStub(name)
        connector.channels[name] = stub
        connector.replies[name] = stub.send_text
    return connector, core


def wait_until(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return bool(predicate())


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def signed_with(key, body, **headers):
    return {**protocol.signed_headers(key, body), **headers}


class ProtocolTests(unittest.TestCase):
    def test_signatures_match_the_core_byte_for_byte_in_both_directions(self):
        from sfss import approval_connector as core_side
        from sfss.approvals import relay_signature
        body = protocol.canonical(notice_payload())
        headers = protocol.signed_headers(SUBMIT_KEY, body, now=1700000000, nonce="nonce-1")
        self.assertEqual(relay_signature(SUBMIT_KEY, "1700000000", "nonce-1", body), headers["X-SFSS-Approval-Signature"])
        self.assertEqual(("1700000000", "nonce-1"), protocol.verify_signature(SUBMIT_KEY, headers.get, body, skew=300, now=1700000000))
        # 核心一侧的登记请求，连接器能验
        settings = SimpleNamespace(approval_relay_errors=lambda: [], approval_relay_submit_hmac_key=SUBMIT_KEY)
        captured = {}

        def transport(sent_body, sent_headers):
            captured.update(body=sent_body, headers=sent_headers)
            return 200, b'{"accepted": true}'
        core_side.ApprovalConnector(settings, transport=transport).register(
            {"token": TOKEN, "channel": "email", "kind": "pending", "decision": True, "title": "t", "lines": ["a：b"],
             "idempotency_key": "k"})
        timestamp, nonce = protocol.verify_signature(SUBMIT_KEY, captured["headers"].get, captured["body"])
        self.assertEqual((2, "k"), (json.loads(captured["body"])["version"], json.loads(captured["body"])["idempotency_key"]))
        # 连接器的回传请求，核心的算法能验
        with tempfile.TemporaryDirectory() as folder:
            files = []
            for name, content in (("ca.pem", TEST_CERT), ("client.pem", TEST_CERT), ("client.key", TEST_KEY)):
                file = Path(folder) / name
                file.write_text(content)
                files.append(str(file))
            posted = {}

            def transport(sent_body, sent_headers):
                posted.update(body=sent_body, headers=sent_headers)
                return 200, b"{}"
            core = core_client.CoreClient("https://admin.example.internal/x", *files, CALLBACK_KEY, transport=transport)
            core.post({"version": 2, "type": "bind", "event_id": "bind-1"})
        self.assertEqual(relay_signature(CALLBACK_KEY, posted["headers"]["X-SFSS-Approval-Timestamp"],
                                         posted["headers"]["X-SFSS-Approval-Nonce"], posted["body"]),
                         posted["headers"]["X-SFSS-Approval-Signature"])
        self.assertEqual({"type": "bind", "event_id": "bind-1", "version": 2}, json.loads(posted["body"]))

    def test_verification_rejects_bad_signatures_stale_timestamps_and_malformed_headers(self):
        body = protocol.canonical(notice_payload())
        headers = protocol.signed_headers(SUBMIT_KEY, body, now=1700000000, nonce="nonce-1")

        def check(**changes):
            merged = {**headers, **changes}
            return protocol.verify_signature(SUBMIT_KEY, merged.get, body, skew=300, now=1700000000)
        wrong_key = protocol.signature(CALLBACK_KEY, headers["X-SFSS-Approval-Timestamp"], "nonce-1", body)
        for changes, message in (({"X-SFSS-Approval-Signature": "0" * 64}, "invalid signature"),
                                 ({"X-SFSS-Approval-Signature": "zz"}, "invalid signature"),
                                 ({"X-SFSS-Approval-Signature": wrong_key}, "invalid signature"),
                                 ({"X-SFSS-Approval-Timestamp": "1699990000"}, "outside the allowed window"),
                                 ({"X-SFSS-Approval-Timestamp": "soon"}, "invalid timestamp"),
                                 ({"X-SFSS-Approval-Nonce": "has space"}, "invalid nonce"),
                                 ({"X-SFSS-Approval-Nonce": ""}, "invalid nonce")):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(protocol.ProtocolError, message) as caught:
                    check(**changes)
                self.assertEqual(401, caught.exception.status)

    def test_notice_validation_refuses_anything_the_core_would_never_send(self):
        good = protocol.parse_notice(notice_payload())
        self.assertEqual(("wecom", "zhangsan", TOKEN), (good["channel"], good["address"], good["token"]))
        self.assertEqual("email", protocol.parse_notice(email_notice())["channel"])
        for changes, message in (({"version": 1}, "unsupported"), ({"channel": "sms"}, "unknown channel"),
                                 ({"decision": "yes"}, "boolean"), ({"decision": True, "token": "short"}, "token"),
                                 ({"token": "has space has space"}, "token"), ({"address": ""}, "address"),
                                 ({"address_type": "phone"}, "address"), ({"title": ""}, "title"),
                                 ({"lines": "text"}, "lines"), ({"lines": []}, "lines"), ({"lines": ["x"] * 41}, "lines"),
                                 ({"lines": ["a\x00b"]}, "lines"), ({"lines": ["长" * 501]}, "lines"),
                                 ({"expires_at": -1}, "expiry"), ({"expires_at": True}, "expiry"),
                                 ({"idempotency_key": ""}, "idempotency"), ({"kind": "bad kind"}, "kind")):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(protocol.ProtocolError, message) as caught:
                    protocol.parse_notice(notice_payload(**changes))
                self.assertEqual(400, caught.exception.status)
        self.assertEqual("SFSS-20261215-A1B2C3D4E5F6", protocol.reference_of("请处理 SFSS-20261215-A1B2C3D4E5F6，谢谢"))
        self.assertIsNone(protocol.reference_of("没有编号"))


class ServiceTests(unittest.TestCase):
    def test_the_receipt_names_the_file_not_the_requests_title(self):
        """IM 里回给审批人的结果只说文件名。2026-12-17 首次真实联调时，它把“已批准：”直接拼在通知的标题前面，
        读作“已批准：待你审批的外发申请：飞书审批测试.txt”。提醒、下一级审批的标题更长，文件名在最后一段。"""
        reference = "SFSS-20261217-0D74DC320707"
        for title in ("待你审批的外发申请：飞书审批测试.txt", "提醒：外发申请仍在等你审批：飞书审批测试.txt",
                      "外发申请进入下一级审批：飞书审批测试.txt"):
            with self.subTest(title=title):
                self.assertEqual("已批准：飞书审批测试.txt\n申请编号 " + reference + "。",
                                 receipt(title, reference, "approved", True))
                self.assertEqual("已驳回：飞书审批测试.txt\n申请编号 " + reference + "。",
                                 receipt(title, reference, "rejected", True))
        self.assertEqual("没有批准成功（这条申请已经处理过或已失效）：飞书审批测试.txt",
                         receipt("待你审批的外发申请：飞书审批测试.txt", reference, "approved", False, "409 gone"))
        self.assertEqual("已批准：layout.gds\n申请编号 —。", receipt("layout.gds", "", "approved", True))   # 没有编号、标题里没有冒号

    def test_registration_is_idempotent_and_refuses_channels_the_connector_cannot_deliver(self):
        connector, _ = make_connector()
        self.assertEqual({"accepted": True, "duplicate": False}, connector.register_notice(notice_payload()))
        self.assertEqual({"accepted": True, "duplicate": True}, connector.register_notice(notice_payload()))     # 核心重试
        with self.assertRaises(protocol.ProtocolError) as caught:
            connector.register_notice(notice_payload(token="T" + "U" * 31))                  # 同一个幂等键换了令牌
        self.assertEqual(409, caught.exception.status)
        with self.assertRaisesRegex(protocol.ProtocolError, "连接器没有配置飞书渠道") as caught:
            connector.register_notice(notice_payload(channel="feishu", address="one@example.internal", address_type="email",
                                                     token="F" * 32, idempotency_key="k2"))
        self.assertEqual(422, caught.exception.status)
        self.assertEqual({"accepted": True, "duplicate": False}, connector.register_notice(email_notice()))   # 邮件渠道只需要登记
        with_channels, _ = make_connector(channels=("wecom", "feishu"))
        self.assertEqual({"accepted": True, "duplicate": False}, with_channels.register_notice(
            notice_payload(channel="feishu", address="ou_x", address_type="open_id", token="F" * 32, idempotency_key="k2")))
        self.assertEqual(2, connector.store.one("SELECT COUNT(*) AS n FROM notices")["n"])

    def test_register_verifies_the_signature_before_looking_at_the_body(self):
        connector, _ = make_connector()
        body = protocol.canonical(notice_payload())
        headers = protocol.signed_headers(SUBMIT_KEY, body, nonce="n-1")
        self.assertEqual({"accepted": True, "duplicate": False}, connector.register(body, headers.get))
        self.assertEqual({"accepted": True, "duplicate": True}, connector.register(body, headers.get))   # 同一个随机串、同样的内容
        wrong_key = protocol.signed_headers(CALLBACK_KEY, body)
        wrong_key["X-SFSS-Approval-Nonce"] = "n-2"
        with self.assertRaises(protocol.ProtocolError) as caught:
            connector.register(body, wrong_key.get)
        self.assertEqual(401, caught.exception.status)
        other = protocol.canonical(notice_payload(token="T" + "V" * 31, idempotency_key="k9"))
        with self.assertRaisesRegex(protocol.ProtocolError, "nonce was reused") as caught:
            connector.register(other, protocol.signed_headers(SUBMIT_KEY, other, nonce="n-1").get)
        self.assertEqual(409, caught.exception.status)
        with self.assertRaisesRegex(protocol.ProtocolError, "invalid JSON"):
            connector.register(b"not json", protocol.signed_headers(SUBMIT_KEY, b"not json").get)
        self.assertEqual(1, connector.store.one("SELECT COUNT(*) AS n FROM notices")["n"])

    def test_a_card_decision_is_forwarded_once_and_the_approver_is_told_the_outcome(self):
        connector, core = make_connector()
        connector.register_notice(notice_payload())
        self.assertEqual(1, connector.deliver_pending())
        card_id = connector.notice(TOKEN)["card_id"]
        self.assertEqual("delivered", connector.notice(TOKEN)["state"])
        self.assertNotIn(TOKEN, json.dumps([line for line in connector.channels["wecom"].sent[0]["lines"]]))
        # 点按钮的人不是收到通知的人、或卡片不认识：拒绝，核心什么都收不到
        self.assertEqual((False, "只有收到这条通知的审批人可以处理"), connector.card_decision("wecom", "lisi", card_id, "approved"))
        self.assertEqual((False, "这张卡片已经失效"), connector.card_decision("wecom", "zhangsan", "nope", "approved"))
        self.assertEqual([], core.events)
        # 批准：受理；连点两下只算一次；回传一次；通知置为已决定；回执发给审批人
        self.assertEqual((True, "已收到，正在处理…"), connector.card_decision("wecom", "zhangsan", card_id, "approved"))
        self.assertEqual((True, "已收到，正在处理…"), connector.card_decision("wecom", "zhangsan", card_id, "approved"))
        connector.flush()
        self.assertEqual(1, len(core.events))
        event = core.events[0]
        self.assertEqual(("decision", TOKEN, "approved", "wecom", "zhangsan", 2),
                         (event["type"], event["token"], event["decision"], event["channel"], event["actor"], event["version"]))
        self.assertRegex(event["event_id"], r"^dec-[0-9a-f]{32}$")
        self.assertEqual("decided", connector.notice(TOKEN)["state"])
        self.assertEqual([("zhangsan", "userid", "已批准：" + FILE + "\n申请编号 SFSS-20261215-A1B2C3D4E5F6。")], connector.channels["wecom"].texts)
        self.assertEqual((False, "这条申请已经处理过了"), connector.card_decision("wecom", "zhangsan", card_id, "rejected"))

    def test_rejecting_from_a_card_waits_for_a_reason_and_a_cancelled_rejection_never_reaches_the_core(self):
        connector, core = make_connector()
        connector.register_notice(notice_payload())
        connector.deliver_pending()
        card_id = connector.notice(TOKEN)["card_id"]
        self.assertEqual((True, WAITING_FOR_REASON), connector.card_decision("wecom", "zhangsan", card_id, "rejected"))
        connector.flush()
        self.assertEqual([], core.events)                                                  # 没有原因就没有驳回
        self.assertTrue(connector.handle_text("wecom", "lisi", "随便").startswith("这里是 SFSS 外发审批通知机器人"))   # 别人的回复不算原因
        self.assertEqual("已取消，这次不会驳回。", connector.handle_text("wecom", "zhangsan", "取消"))
        connector.card_decision("wecom", "zhangsan", card_id, "rejected")
        self.assertEqual("已收到驳回原因，正在处理。", connector.handle_text("wecom", "zhangsan", "  含内部项目代号，请脱敏后重提 "))
        self.assertEqual([("rejected", "含内部项目代号，请脱敏后重提")], [(event["decision"], event["comment"]) for event in core.events])
        self.assertEqual("已驳回：" + FILE + "\n申请编号 SFSS-20261215-A1B2C3D4E5F6。", connector.channels["wecom"].texts[0][2])
        self.assertEqual(0, connector.store.one("SELECT COUNT(*) AS n FROM pending_rejections")["n"])

    def test_clicks_on_a_card_sent_by_email_address_are_tied_to_that_exact_message(self):
        connector, core = make_connector(channels=("feishu",))
        connector.register_notice(notice_payload(channel="feishu", address="one@example.internal", address_type="email",
                                                 token="F" * 32, idempotency_key="k2"))
        connector.deliver_pending()
        card_id, message_id = connector.notice("F" * 32)["card_id"], connector.notice("F" * 32)["message_id"]
        refuse = (False, "只有收到这条通知的审批人可以处理")
        self.assertEqual(refuse, connector.card_decision("feishu", "ou_a", card_id, "approved"))                       # 没带消息标识
        self.assertEqual(refuse, connector.card_decision("feishu", "ou_a", card_id, "approved", message_id="om_other"))
        self.assertEqual((True, "已收到，正在处理…"), connector.card_decision("feishu", "ou_a", card_id, "approved", message_id=message_id))
        connector.flush()
        self.assertEqual(("feishu", "ou_a"), (core.events[0]["channel"], core.events[0]["actor"]))
        self.assertEqual(("one@example.internal", "email"), connector.channels["feishu"].texts[0][:2])

    def test_the_core_refusing_a_decision_is_explained_to_the_approver_and_not_retried(self):
        connector, core = make_connector(answers=[(409, {"error": "this decision link is no longer valid"})])
        connector.register_notice(notice_payload())
        connector.deliver_pending()
        connector.card_decision("wecom", "zhangsan", connector.notice(TOKEN)["card_id"], "approved")
        connector.flush()
        row = connector.store.one("SELECT * FROM decisions")
        self.assertEqual(("failed", "409 this decision link is no longer valid"), (row["state"], row["last_error"]))
        self.assertEqual("closed", connector.notice(TOKEN)["state"])
        self.assertIn("没有批准成功（这条申请已经处理过或已失效）：" + FILE, connector.channels["wecom"].texts[0][2])
        connector.flush()
        self.assertEqual(1, len(core.events))                                              # 明确拒绝的不再重试
        connector, _ = make_connector(answers=[(200, {"status": "duplicate"})])
        connector.register_notice(notice_payload())
        connector.deliver_pending()
        connector.card_decision("wecom", "zhangsan", connector.notice(TOKEN)["card_id"], "approved")
        connector.flush()
        self.assertEqual("decided", connector.notice(TOKEN)["state"])
        self.assertEqual("已批准", connector.channels["wecom"].texts[0][2][:3])

    def test_network_failures_are_retried_with_backoff_until_the_core_answers(self):
        connector, core = make_connector(failure=ConnectionError("core unreachable"))
        connector.register_notice(notice_payload())
        connector.deliver_pending()
        connector.card_decision("wecom", "zhangsan", connector.notice(TOKEN)["card_id"], "approved")
        connector.flush()
        row = connector.store.one("SELECT * FROM decisions")
        self.assertEqual(("pending", 1, "delivered"), (row["state"], row["attempts"], connector.notice(TOKEN)["state"]))
        self.assertGreater(row["next_attempt_at"], int(time.time()))
        self.assertIn("ConnectionError", row["last_error"])
        self.assertEqual([], connector.channels["wecom"].texts)                            # 还没有结果，不回执
        connector.flush()
        self.assertEqual((1, 1), (connector.store.one("SELECT attempts FROM decisions")["attempts"], len(core.events)))   # 没到时间不重发
        core.failure = None
        connector.store.execute("UPDATE decisions SET next_attempt_at=0")
        connector.flush()
        self.assertEqual(("sent", 2), (connector.store.one("SELECT state FROM decisions")["state"], len(core.events)))
        self.assertEqual(1, len(connector.channels["wecom"].texts))

    def test_delivery_failures_are_retried_a_few_times_then_recorded(self):
        connector, _ = make_connector()
        channel = connector.channels["wecom"]
        channel.error = channel_base.ChannelError("企业微信长连接没有建立")
        connector.register_notice(notice_payload())
        for attempt in range(1, 6):
            self.assertEqual(0, connector.deliver_pending())
            self.assertEqual(("registered", attempt), (connector.notice(TOKEN)["state"], connector.notice(TOKEN)["delivery_attempts"]))
        connector.deliver_pending()
        self.assertEqual(("failed", "ChannelError: 企业微信长连接没有建立"),
                         (connector.notice(TOKEN)["state"], connector.notice(TOKEN)["delivery_error"]))
        channel.error = None
        self.assertEqual(0, connector.deliver_pending())                                   # 放弃之后不再尝试
        self.assertEqual([], channel.sent)
        self.assertEqual((False, "这张卡片已经失效"), connector.card_decision("wecom", "zhangsan", "card", "approved"))
        self.assertEqual((False, "这条通知已经失效"), connector.decide(TOKEN, "approved", "", "wecom", "zhangsan", source="card", card_id="c"))

    def test_expired_and_non_decision_notices_cannot_be_decided(self):
        connector, core = make_connector()
        connector.register_notice(notice_payload(expires_at=int(time.time()) - 1))
        connector.deliver_pending()
        self.assertEqual((False, "这条申请已超过审批时限"),
                         connector.card_decision("wecom", "zhangsan", connector.notice(TOKEN)["card_id"], "approved"))
        connector.register_notice(notice_payload(token="N" * 32, decision=False, kind="approved", idempotency_key="k2", expires_at=0))
        self.assertEqual((False, "这条通知不需要处理"), connector.decide("N" * 32, "approved", "", "email", "", source="page"))
        connector.register_notice(notice_payload(token="X" * 32, idempotency_key="k3"))
        connector.store.execute("UPDATE notices SET state='closed' WHERE token=?", ("X" * 32,))
        self.assertEqual((False, "这条通知已经失效"), connector.decide("X" * 32, "approved", "", "email", "", source="page"))
        self.assertEqual((False, "这条通知已经失效"), connector.decide("Z" * 32, "approved", "", "email", "", source="page"))
        self.assertEqual((False, "无效的操作"), connector.decide(TOKEN, "maybe", "", "email", "", source="page"))
        self.assertEqual([], core.events)

    def test_an_expired_notice_is_not_shown_on_the_page_and_cleanup_closes_it(self):
        """过了审批时限的通知：处理页不再显示它——此前只有提交决定时才看时限，页面一直能看到这份申请的文件名、
        摘要和审批人；清理时把它作废、正文清空（2026-12 的安全审计）。"""
        connector, _ = make_connector()
        token = "X" * 40
        connector.register_notice(notice_payload(token=token, idempotency_key="expired-1", expires_at=int(time.time()) - 1))
        connector.deliver_pending()
        self.assertEqual(("invalid", "链接无效或已失效。"), connector.page_result(token))
        self.assertNotEqual("closed", connector.notice(token)["state"])        # 清理之前状态还没变
        connector.store.cleanup(older_than=0)
        closed = connector.notice(token)
        self.assertEqual(("closed", []), (closed["state"], closed["lines"]))
        connector.register_notice(notice_payload(token="Y" * 40, idempotency_key="live-1"))
        connector.store.cleanup(older_than=0)
        self.assertEqual(("open", ""), connector.page_result("Y" * 40))         # 没过期的照常可读

    def test_binding_codes_are_forwarded_and_the_answer_depends_on_the_core(self):
        connector, core = make_connector(answers=[(200, {"status": "bound", "username": "approver1"})])
        self.assertEqual("已绑定 SFSS 账号 approver1。之后待你审批的通知会发到这里。", connector.handle_text("wecom", "wm_1", "绑定 ABCD2345"))
        self.assertEqual(("bind", "ABCD2345", "wecom", "wm_1", 2),
                         (core.events[0]["type"], core.events[0]["code"], core.events[0]["channel"], core.events[0]["address"],
                          core.events[0]["version"]))
        self.assertRegex(core.events[0]["event_id"], r"^bind-[0-9a-f]{32}$")
        # 飞书按账号邮箱定位，核心不签发飞书的绑定码：机器人直接说清楚，不去回传一个注定失败的绑定；帮助文字里也不再提绑定
        self.assertTrue(connector.handle_text("feishu", "ou_2", "bind abcd9999").startswith("飞书不需要绑定"))
        self.assertIn("不需要绑定", connector.handle_text("feishu", "ou_2", "你好"))
        self.assertTrue(connector.handle_text("wecom", "wm_3", "绑定 不是码").startswith("这里是 SFSS 外发审批通知机器人"))
        self.assertEqual(1, len(core.events))

    def test_pages_show_the_notice_escaped_and_refuse_a_rejection_without_a_reason(self):
        connector, core = make_connector()
        connector.register_notice(email_notice(title='待你审批：<script>alert(1)</script>.gds', lines=["文件名称：<b>boom</b>&.gds"]))
        html = page.decision_page(connector.notice("E" * 40)).decode()
        self.assertIn('action="/a/' + "E" * 40 + '"', html)
        for raw in ("<script>", "<b>boom</b>"):
            self.assertNotIn(raw, html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertIn("<dt>文件名称</dt><dd>&lt;b&gt;boom&lt;/b&gt;&amp;.gds</dd>", html)
        self.assertIn("批准".encode().decode(), html)
        token = "E" * 40
        self.assertEqual(("refused", "驳回必须写明原因"), connector.page_decision(token, "rejected", "   "))
        self.assertEqual(("done", "已驳回"), connector.page_decision(token, "rejected", "含内部项目代号"))
        self.assertEqual("decided", connector.notice(token)["state"])
        self.assertEqual(("done", "已驳回，这条链接不能再使用。"), connector.page_result(token))
        self.assertEqual(("refused", "这条申请已经处理过了"), connector.page_decision(token, "approved", ""))
        self.assertEqual([("rejected", "含内部项目代号")], [(event["decision"], event["comment"]) for event in core.events])
        self.assertEqual(("invalid", "链接无效或已失效。"), connector.page_result("Z" * 32))
        connector.register_notice(email_notice(token="P" * 40, key="mail-2"))
        core.answers = [(503, {"error": "approval callback secrets are not in the accepted state"})]
        self.assertEqual(("pending", "已收到，正在处理；稍后刷新本页可以看到结果。"),
                         connector.page_decision("P" * 40, "approved", ""))                # 核心暂时不可用：留着稍后重试
        retry = connector.store.one("SELECT state, attempts, next_attempt_at FROM decisions WHERE token=?", ("P" * 40,))
        self.assertEqual(("pending", 1, True), (retry["state"], retry["attempts"], retry["next_attempt_at"] > int(time.time())))
        core.answers = []
        connector.store.execute("UPDATE decisions SET next_attempt_at=0")
        connector.flush()
        self.assertEqual(("done", "已批准，这条链接不能再使用。"), connector.page_result("P" * 40))


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.connector, self.core = make_connector()
        self.internal = server.listen("127.0.0.1", free_port(), server.InternalHandler, connector=self.connector,
                                      logger=lambda message: self.fail(message), health=lambda: {"channels": {"wecom": "connected"}})
        server.serve(self.internal, lambda message: None, "internal")
        self.limiter = server.RateLimit(limit=3)
        self.public = server.listen("127.0.0.1", free_port(), server.PublicHandler, connector=self.connector,
                                    allow=self.limiter.allow, extra_headers=server.PUBLIC_HEADERS)
        server.serve(self.public, lambda message: None, "public")

    def tearDown(self):
        for httpd in (self.internal, self.public):
            httpd.shutdown()
            httpd.server_close()

    def call(self, httpd, method, path, body=None, headers=None):
        request = urllib.request.Request(f"http://127.0.0.1:{httpd.server_address[1]}{path}", data=body, method=method,
                                         headers=headers or {})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, dict(response.headers), response.read()
        except urllib.error.HTTPError as error:
            return error.code, dict(error.headers), error.read()

    def register(self, payload=None, **header_changes):
        body = protocol.canonical(payload or notice_payload())
        return self.call(self.internal, "POST", "/v1/notifications", body, signed_with(SUBMIT_KEY, body, **header_changes))

    def form(self, token, decision, comment=""):
        return self.call(self.public, "POST", "/a/" + token, urllib.parse.urlencode({"decision": decision, "comment": comment}).encode(),
                         {"Content-Type": "application/x-www-form-urlencoded"})

    def test_core_registrations_need_a_valid_signature_and_replays_do_not_duplicate(self):
        status, _, body = self.register()
        self.assertEqual((200, {"accepted": True, "duplicate": False}), (status, json.loads(body)))
        self.assertEqual({"accepted": True, "duplicate": True}, json.loads(self.register()[2]))
        self.assertEqual(401, self.register(**{"X-SFSS-Approval-Signature": "0" * 64})[0])
        self.assertEqual(413, self.call(self.internal, "POST", "/v1/notifications", b"x" * (protocol.MAX_BODY + 1),
                                        protocol.signed_headers(SUBMIT_KEY, b"x" * (protocol.MAX_BODY + 1)))[0])
        self.assertEqual(400, self.register(notice_payload(version=1))[0])
        self.assertEqual(404, self.call(self.internal, "POST", "/v1/notifications/other", b"{}")[0])
        self.assertEqual(404, self.call(self.internal, "GET", "/v1/notifications")[0])
        self.assertEqual((200, {"status": "ok", "channels": {"wecom": "connected"}}),
                         (self.call(self.internal, "GET", "/healthz")[0], json.loads(self.call(self.internal, "GET", "/healthz")[2])))
        self.assertEqual(404, self.call(self.public, "GET", "/v1/notifications")[0])            # 公开监听上没有内部接口
        self.assertEqual(1, self.connector.store.one("SELECT COUNT(*) AS n FROM notices")["n"])

    def test_the_public_page_serves_the_notice_and_takes_one_decision(self):
        self.limiter.limit = 10
        self.register()
        status, headers, body = self.call(self.public, "GET", "/a/" + TOKEN)
        self.assertEqual(200, status)
        self.assertIn("default-src 'none'; style-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(("no-store", "DENY", "nosniff", "no-referrer"),
                         (headers["Cache-Control"], headers["X-Frame-Options"], headers["X-Content-Type-Options"], headers["Referrer-Policy"]))
        self.assertIn("批准", body.decode())
        self.assertIn("<dt>文件结构</dt><dd>库名 LIBTEST；单元数 3</dd>", body.decode())
        self.assertEqual(1, body.decode().count(TOKEN))                                     # 令牌只出现在表单地址里
        status, _, body = self.form(TOKEN, "rejected", "")
        self.assertEqual((200, "驳回必须写明原因"), (status, re_search(r'"result refused">(.*?)</div>', body.decode())))
        status, _, body = self.form(TOKEN, "approved", "同意")
        self.assertEqual((200, "已批准"), (status, re_search(r'"result done">(.*?)</div>', body.decode())))
        self.assertEqual([("approved", "同意", "email")], [(event["decision"], event["comment"], event["channel"]) for event in self.core.events])
        self.assertIn("已批准，这条链接不能再使用。", self.call(self.public, "GET", "/a/" + TOKEN)[2].decode())
        self.assertIn("链接无效或已失效", self.call(self.public, "GET", "/a/" + "Z" * 32)[2].decode())
        self.assertEqual(404, self.call(self.public, "GET", "/a/short")[0])
        self.assertEqual(404, self.call(self.public, "GET", "/")[0])
        status, _, body = self.call(self.public, "POST", "/a/" + "Z" * 32, b"decision=approved",
                                   {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual((200, "这条通知已经失效"), (status, re_search(r'"result refused">(.*?)</div>', body.decode())))
        self.assertEqual(200, self.call(self.public, "GET", "/static/approval.css")[0])
        self.assertEqual(400, self.call(self.public, "POST", "/a/" + TOKEN, b"decision=approved", {"Content-Type": "text/plain"})[0])

    def test_the_public_page_is_rate_limited_per_source(self):
        self.register(email_notice())
        for _ in range(3):
            status, _, _ = self.form("E" * 40, "maybe")
            self.assertEqual(200, status)
        status, _, body = self.form("E" * 40, "maybe")
        self.assertEqual((429, True), (status, "操作太频繁" in body.decode()))


def re_search(pattern, text):
    import re
    found = re.search(pattern, text)
    return found.group(1) if found else None


class WeComChannelTests(unittest.TestCase):
    Timeout = type("WebSocketTimeoutException", (Exception,), {})

    class Wire:
        """假的企业微信长连接：自动应答订阅、心跳与主动推送；测试往 incoming 里放平台推来的帧。"""

        def __init__(self, subscribe_error=0):
            self.subscribe_error = subscribe_error
            self.sent, self.incoming, self.closed = [], queue.Queue(), False

        def send(self, text):
            frame = json.loads(text)
            self.sent.append(frame)
            if frame.get("cmd") in ("aibot_subscribe", "ping", "aibot_send_msg"):
                self.incoming.put({"headers": {"req_id": frame["headers"]["req_id"]},
                                   "errcode": self.subscribe_error if frame["cmd"] == "aibot_subscribe" else 0})

        def recv(self):
            try:
                item = self.incoming.get(timeout=0.05)
            except queue.Empty:
                raise WeComChannelTests.Timeout()
            if isinstance(item, Exception):
                raise item
            return json.dumps(item)                                    # 线上是 JSON 文本

        def close(self):
            self.closed = True

        def frames(self, cmd):
            return [frame for frame in self.sent if frame.get("cmd") == cmd]

    class Sink:
        def __init__(self):
            self.store = Store(":memory:")
            self.cards, self.texts = [], []

        def card_decision(self, *args, **kwargs):
            self.cards.append((args, kwargs))
            if args[2] == "nope":
                return False, "这张卡片已经失效"
            if kwargs.get("message_id", "om_1") not in ("om_1", ""):
                return False, "只有收到这条通知的审批人可以处理"
            return True, "已收到，正在处理…"

        def handle_text(self, *args):
            self.texts.append(args)
            return "回复：收到"

    def start_channel(self, wires):
        made, logs = [], []

        def factory():
            wire = wires.pop(0) if wires else self.Wire()
            made.append(wire)
            return wire
        channel = WeComChannel("bot-1", "secret-1", transport_factory=factory, logger=logs.append)
        self.sink = self.Sink()
        thread = threading.Thread(target=channel.start, args=(self.sink,), daemon=True)
        thread.start()
        return channel, made, logs, thread

    def card_event(self, req_id, msgid, card_id, key="approve", clicker="zhangsan"):
        return {"cmd": "aibot_event_callback", "headers": {"req_id": req_id}, "body": {
            "msgid": msgid, "aibotid": "bot-1", "chattype": "single", "from": {"userid": clicker}, "msgtype": "event",
            "event": {"eventtype": "template_card_event",
                      "template_card_event": {"card_type": "button_interaction", "event_key": key, "task_id": card_id}}}}

    def test_the_long_connection_subscribes_sends_and_answers_card_clicks_within_the_window(self):
        channel, made, logs, thread = self.start_channel([])
        self.assertTrue(wait_until(lambda: channel._connected.is_set()))
        wire = made[0]
        subscribe = wire.frames("aibot_subscribe")
        self.assertEqual(("bot-1", "secret-1"), (subscribe[0]["body"]["bot_id"], subscribe[0]["body"]["secret"]))
        self.assertEqual("connected", channel.status())
        card_id = channel.send(dict(protocol.parse_notice(notice_payload())))["card_id"]
        sent = wire.frames("aibot_send_msg")
        self.assertEqual(["markdown", "template_card"], [frame["body"]["msgtype"] for frame in sent])
        self.assertEqual((1, "zhangsan"), (sent[0]["body"]["chat_type"], sent[0]["body"]["chatid"]))
        self.assertIn("文件结构：库名 LIBTEST；单元数 3", sent[0]["body"]["markdown"]["content"])
        self.assertNotIn(TOKEN, json.dumps(sent))                                            # 决定令牌不上卡片
        card = sent[1]["body"]["template_card"]
        self.assertEqual((card_id, "button_interaction", ["批准", "驳回"], ["申请人", "文件类型", "申请编号"]),
                         (card["task_id"], card["card_type"], [button["text"] for button in card["button_list"]],
                          ["申请人", "文件类型", "申请编号"]))
        # 点“批准”：用事件带回来的 req_id 回复更新卡片，task_id 一致
        wire.incoming.put(self.card_event("req-card-1", "m1", card_id))
        self.assertTrue(wait_until(lambda: wire.frames("aibot_respond_update_msg")))
        update = wire.frames("aibot_respond_update_msg")[0]
        self.assertEqual(("req-card-1", "update_template_card", card_id, "已收到"),
                         (update["headers"]["req_id"], update["body"]["response_type"],
                          update["body"]["template_card"]["task_id"], update["body"]["template_card"]["main_title"]["title"]))
        self.assertEqual(("wecom", "zhangsan", card_id, "approved"), self.sink.cards[0][0])
        wire.incoming.put(self.card_event("req-card-1", "m1", card_id))                      # 平台重复推送同一次点击
        time.sleep(0.2)
        self.assertEqual(1, len(self.sink.cards))
        # 官方 SDK 示例里的平铺写法也认；不认识的卡片不会变成决定，卡片上写明“不能处理”
        flat = self.card_event("r2", "m2", "nope")
        flat["body"]["event"] = {"eventtype": "template_card_event", "event_key": "reject", "task_id": "nope"}
        wire.incoming.put(flat)
        self.assertTrue(wait_until(lambda: len(wire.frames("aibot_respond_update_msg")) == 2))
        refused = wire.frames("aibot_respond_update_msg")[1]
        self.assertEqual(("r2", "不能处理", "这张卡片已经失效"),
                         (refused["headers"]["req_id"], refused["body"]["template_card"]["main_title"]["title"],
                          refused["body"]["template_card"]["main_title"]["desc"]))
        self.assertEqual(2, len(self.sink.cards))
        # 文字消息：另起线程回答，回答用主动推送发给来人
        wire.incoming.put({"cmd": "aibot_msg_callback", "headers": {"req_id": "r3"}, "body": {
            "msgid": "m3", "chattype": "single", "from": {"userid": "zhangsan"}, "msgtype": "text", "text": {"content": " 绑定 ABCD2345 "}}})
        self.assertTrue(wait_until(lambda: self.sink.texts == [("wecom", "zhangsan", "绑定 ABCD2345")]))
        self.assertTrue(wait_until(lambda: len(wire.frames("aibot_send_msg")) == 3))
        answer = wire.frames("aibot_send_msg")[2]["body"]
        self.assertEqual(("markdown", "zhangsan", "回复：收到"), (answer["msgtype"], answer["chatid"], answer["markdown"]["content"]))
        wire.incoming.put({"cmd": "aibot_msg_callback", "headers": {"req_id": "r4"}, "body": {
            "msgid": "m4", "chattype": "group", "from": {"userid": "zhangsan"}, "msgtype": "text", "text": {"content": "群里的不算"}}})
        time.sleep(0.2)
        self.assertEqual(1, len(self.sink.texts))
        self.assertTrue(all("secret" not in line for line in logs), logs)
        channel.stop()
        thread.join(5)
        self.assertTrue(wire.closed)
        self.assertEqual("stopped", channel.status())

    def test_being_replaced_ends_the_connection_and_transport_errors_trigger_a_reconnect(self):
        channel, made, _logs, thread = self.start_channel([self.Wire()])
        self.assertTrue(wait_until(lambda: channel._connected.is_set()))
        made[0].incoming.put({"cmd": "aibot_event_callback", "headers": {"req_id": "r"}, "body": {"event": {"eventtype": "disconnected_event"}}})
        thread.join(5)
        self.assertEqual(("stopped: replaced by another connection", 1), (channel.status(), len(made)))
        wires = [self.Wire(), self.Wire()]
        channel, made, logs, thread = self.start_channel(wires)
        self.assertTrue(wait_until(lambda: channel._connected.is_set()))
        made[0].incoming.put(ValueError("connection reset"))                                 # 收发出错：关掉重连
        self.assertTrue(wait_until(lambda: len(made) == 2 and channel._connected.is_set(), timeout=15))
        self.assertTrue(any("ValueError" in line for line in logs), logs)
        channel.stop()
        thread.join(5)
        self.assertEqual("stopped", channel.status())
        channel, made, logs, thread = self.start_channel([self.Wire(subscribe_error=853000)])
        thread.join(10)                                                                       # 订阅被拒：报错、退避重试，不忙等
        self.assertTrue(any("853000" in line for line in logs), logs)
        channel.stop()
        offline = WeComChannel("bot-1", "secret-1")
        with self.assertRaises(channel_base.ChannelError):                                    # 没连上时发不出去
            offline.send(dict(protocol.parse_notice(notice_payload())))
        self.assertEqual((False, True), (WeComChannel("", "secret").configured(), offline.configured()))

    def test_cards_neutralise_formatting_and_mentions_from_user_text(self):
        card = interaction_card(dict(protocol.parse_notice(notice_payload(title="**加粗** @所有人", lines=["申请人：a*b"]))), "c1")
        self.assertEqual("＊＊加粗＊＊ ＠所有人", card["main_title"]["title"])
        self.assertEqual("a＊b", card["horizontal_content_list"][0]["value"])


class Builder:
    """假的 SDK 链式构造器：记下设过的属性，build() 交出去。"""

    def __init__(self, build):
        self._build, self.values = build, {}

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)

        def setter(*args):
            self.values[name] = args[0] if len(args) == 1 else args
            return self
        return setter

    def build(self):
        return self._build(self.values)


class HandlerBuilder:
    def __init__(self):
        self.registrations = {}

    def register_p2_card_action_trigger(self, handler):
        self.registrations["card"] = handler
        return self

    def register_p2_im_message_receive_v1(self, handler):
        self.registrations["message"] = handler
        return self

    def build(self):
        return self


class FeishuChannelTests(unittest.TestCase):
    def setUp(self):
        self.created, self.started, self.logs = [], [], []
        self.client = SimpleNamespace(im=SimpleNamespace(v1=SimpleNamespace(message=SimpleNamespace(create=self.create))))
        api = SimpleNamespace(
            CreateMessageRequest=SimpleNamespace(builder=lambda: Builder(
                lambda values: SimpleNamespace(receive_id_type=values["receive_id_type"], request_body=values["request_body"]))),
            CreateMessageRequestBody=SimpleNamespace(builder=lambda: Builder(lambda values: SimpleNamespace(**values))))
        sdk = SimpleNamespace(
            LogLevel=SimpleNamespace(INFO=10), EventDispatcherHandler=SimpleNamespace(builder=lambda *_: self.handler),
            Client=SimpleNamespace(builder=lambda: Builder(lambda values: self.client)),
            ws=SimpleNamespace(Client=lambda *args, **kwargs: SimpleNamespace(start=lambda: self.started.append((args, kwargs)))))
        self.handler = HandlerBuilder()
        self.channel = FeishuChannel("cli_1", "secret", sdk=sdk, im=api, response_class=lambda toast: ("response", toast),
                                     logger=self.logs.append)
        self.sink = WeComChannelTests.Sink()

    def create(self, request):
        self.created.append(request)
        return SimpleNamespace(success=lambda: True, data=SimpleNamespace(message_id="om_%d" % len(self.created)))

    def start(self):
        threading.Thread(target=self.channel.start, args=(self.sink,), daemon=True).start()
        self.assertTrue(wait_until(lambda: self.started))

    # 飞书线上的两种事件，按 SDK 模型的字段组出来（schema 2.0）；真实 SDK 的用例把它交给 SDK 自己的分发器
    CARD_EVENT = {"schema": "2.0", "header": {"event_id": "e1", "event_type": "card.action.trigger", "create_time": "1700000000000",
                                              "token": "", "app_id": "cli_1", "tenant_key": "tenant"},
                  "event": {"operator": {"tenant_key": "tenant", "user_id": "u1", "open_id": "ou_abc"},
                            "token": "", "action": {"value": {"card": "fcard", "decision": "approved"}, "tag": "button",
                                                    "location": "center"},
                            "host": "im_message", "context": {"open_message_id": "om_1", "open_chat_id": "oc_1"}}}
    MESSAGE_EVENT = {"schema": "2.0", "header": {"event_id": "m1", "event_type": "im.message.receive_v1",
                                                 "create_time": "1700000000000", "token": "", "app_id": "cli_1",
                                                 "tenant_key": "tenant"},
                     "event": {"sender": {"sender_id": {"union_id": "on_1", "user_id": "u1", "open_id": "ou_abc"},
                                          "sender_type": "user", "tenant_key": "tenant"},
                               "message": {"message_id": "om_2", "root_id": "", "parent_id": "", "create_time": "1700000000000",
                                           "chat_id": "oc_1", "chat_type": "p2p", "message_type": "text",
                                           "content": "{\"text\": \"绑定 ABCD2345\"}"}}}

    def test_the_registered_handlers_take_the_single_argument_the_sdk_passes(self):
        """SDK 调用处理器时只传一个参数。2026-12-17 首次真实联调时注册成了两个参数：审批人一点按钮，处理器就抛
        TypeError，飞书显示 200671。以前的用例直接调用 _card / _message，从不经过注册函数，所以没拦住。"""
        self.start()
        card, message = self.handler.registrations["card"], self.handler.registrations["message"]
        response = card({"header": {"event_id": "e1"}, "event": {
            "operator": {"open_id": "ou_abc"}, "context": {"open_message_id": "om_1"},
            "action": {"value": {"card": "fcard", "decision": "rejected"}}}})
        self.assertEqual(("response", {"toast": {"type": "info", "content": "已收到，正在处理…"}}), response)
        self.assertEqual(("feishu", "ou_abc", "fcard", "rejected"), self.sink.cards[0][0])
        message({"header": {"event_id": "m1"}, "event": {
            "message": {"message_type": "text", "chat_type": "p2p", "content": "{\"text\": \"绑定 ABCD2345\"}"},
            "sender": {"sender_id": {"open_id": "ou_abc"}}}})
        self.assertTrue(wait_until(lambda: self.created))
        self.assertEqual([("feishu", "ou_abc", "绑定 ABCD2345")], self.sink.texts)

    @unittest.skipUnless(importlib.util.find_spec("lark_oapi"), "lark-oapi is not installed")
    def test_the_real_sdk_dispatches_a_card_click_and_a_message_to_the_channel(self):
        """装了真实 SDK（连接器镜像锁定 lark-oapi 1.9.0）时：按飞书线上报文的形状组两条事件，交给 SDK 自己的分发器。
        处理器的参数个数、报文字段的取法、应答对象的类型，走的都是真实的那一套——替身 SDK 证明不了这些。"""
        import lark_oapi as lark
        module = importlib.import_module("lark_oapi.event.callback.model.p2_card_action_trigger")
        response_class = module.P2CardActionTriggerResponse
        channel = FeishuChannel("cli_1", "secret", im=self.channel._im, response_class=response_class, logger=self.logs.append)
        channel._client = self.client                      # 发消息仍走替身：这里只验收到达的事件
        dispatcher = channel._dispatcher(self.sink)
        self.assertTrue(any(isinstance(item, RedactSessionCredentials) for item in logging.getLogger("Lark").filters))
        response = dispatcher._do_without_validation(json.dumps(self.CARD_EVENT).encode())
        self.assertIs(response_class, type(response))
        self.assertEqual((("feishu", "ou_abc", "fcard", "approved"), {"message_id": "om_1"}), self.sink.cards[0])
        dispatcher._do_without_validation(json.dumps(self.MESSAGE_EVENT).encode())
        self.assertTrue(wait_until(lambda: self.created))
        self.assertEqual(("open_id", "ou_abc", "text"), (self.created[0].receive_id_type, self.created[0].request_body.receive_id,
                                                       self.created[0].request_body.msg_type))
        self.assertEqual([("feishu", "ou_abc", "绑定 ABCD2345")], self.sink.texts)
        self.assertEqual([], self.logs)

    def test_the_session_credentials_of_the_long_connection_never_reach_the_log(self):
        """SDK 建立长连接时用 INFO 打印完整的连接地址，里面有这次连接的会话凭据（access_key、ticket）。
        连接器的日志会被集中收集，这两项只能以抹掉的样子出现。"""
        line = "connected to wss://msg-frontier.feishu.cn/ws/v2?fpid=1&access_key=0123abcd&service_id=2&ticket=9f8e-7d6c&x=1"
        self.assertEqual("connected to wss://msg-frontier.feishu.cn/ws/v2?fpid=1&access_key=…&service_id=2&ticket=…&x=1",
                         redact_session_credentials(line))
        record = logging.LogRecord("Lark", logging.INFO, __file__, 1, line, None, None)
        self.assertTrue(RedactSessionCredentials().filter(record))
        self.assertNotIn("0123abcd", record.getMessage())
        self.assertNotIn("9f8e-7d6c", record.getMessage())
        quiet_sdk_log()
        quiet_sdk_log()                                                      # 只装一次
        sdk = logging.getLogger("Lark")
        self.assertEqual(1, len([item for item in sdk.filters if isinstance(item, RedactSessionCredentials)]))
        emitted = []
        handler = logging.Handler()
        handler.emit = emitted.append
        level = sdk.level
        sdk.setLevel(logging.INFO)
        try:
            sdk.addHandler(handler)
            sdk.info(line)
            sdk.info("connect failed, err: 1000040346: app_id is invalid")
        finally:
            sdk.removeHandler(handler)
            sdk.setLevel(level)
        self.assertEqual(["connected to wss://msg-frontier.feishu.cn/ws/v2?fpid=1&access_key=…&service_id=2&ticket=…&x=1",
                          "connect failed, err: 1000040346: app_id is invalid"], [item.getMessage() for item in emitted])

    def test_a_refused_long_connection_is_retried_and_the_status_names_the_reason(self):
        """平台拒绝连接（凭据无效、应用没有开长连接等）时 SDK 立即抛出且不重试：渠道不能就此退出。
        状态要写明平台给的原因，退避后再试——本机测试时把 App Secret 抄错一位，要能一眼看出来。"""
        attempts, held = [], threading.Event()

        def start():
            attempts.append(time.monotonic())
            if len(attempts) == 1:
                raise RuntimeError("1000040346: app_id is invalid")
            held.wait(10)                                  # 第二次起像真的长连接一样阻塞

        self.channel._sdk.ws = SimpleNamespace(Client=lambda *args, **kwargs: SimpleNamespace(start=start))
        threading.Thread(target=self.channel.start, args=(self.sink,), daemon=True).start()
        self.assertTrue(wait_until(lambda: self.channel.status().startswith("error: RuntimeError: 1000040346")))
        self.assertTrue(wait_until(lambda: len(attempts) == 2, timeout=8))                 # 退避两秒后重试
        self.assertEqual(["feishu: long connection failed (error: RuntimeError: 1000040346: app_id is invalid); "
                          "reconnecting with backoff"], self.logs)                        # 只在第一次失败时记一行
        self.channel.stop()
        held.set()
        self.assertTrue(wait_until(lambda: self.channel.status() == "stopped"))

    @unittest.skipUnless(importlib.util.find_spec("lark_oapi"), "lark-oapi is not installed")
    def test_the_real_sdk_provides_everything_the_channel_uses_before_connecting(self):
        """装了真实 SDK（连接器镜像锁定 lark-oapi 1.9.0）时，把渠道在建立连接之前用到的名字逐个走一遍，不连飞书。
        这里也必须用 import_module：SDK 包上的 event 属性是另一个同名模块（lark_oapi.api.event），按属性取会取错。"""
        import lark_oapi as lark
        handler = (lark.EventDispatcherHandler.builder("", "")
                   .register_p2_card_action_trigger(lambda data, _options: None)
                   .register_p2_im_message_receive_v1(lambda data, _options: None).build())
        module = importlib.import_module("lark_oapi.event.callback.model.p2_card_action_trigger")
        response = module.P2CardActionTriggerResponse({"toast": {"type": "info", "content": "ok"}})
        self.assertIs(module.P2CardActionTriggerResponse, type(response))
        connection = lark.ws.Client("cli_x", "secret", event_handler=handler, domain="https://open.feishu.cn",
                                    log_level=lark.LogLevel.INFO)
        rest = lark.Client.builder().app_id("cli_x").app_secret("secret").domain("https://open.feishu.cn").build()
        request = importlib.import_module("lark_oapi.api.im.v1").CreateMessageRequest.builder().receive_id_type("open_id").build()
        self.assertTrue(callable(connection.start))
        self.assertTrue(callable(rest.im.v1.message.create) and request.receive_id_type == "open_id")

    def test_the_long_connection_registers_both_callbacks_and_sends_cards_tied_to_a_message_id(self):
        self.start()
        self.assertEqual(("card", "message"), tuple(self.handler.registrations))
        self.assertEqual((("cli_1", "secret"), 10), (self.started[0][0], self.started[0][1]["log_level"]))
        self.assertIs(self.handler, self.started[0][1]["event_handler"])
        digest = hashlib.sha256(TOKEN.encode()).hexdigest()
        notice = dict(protocol.parse_notice(notice_payload(channel="feishu", address="ou_abc", address_type="open_id")))
        result = self.channel.send(notice)
        request = self.created[0]
        self.assertEqual(("open_id", "ou_abc", "interactive"), (request.receive_id_type, request.request_body.receive_id,
                                                               request.request_body.msg_type))
        self.assertEqual(("f" + digest[:22], "om_1"), (result["card_id"], result["message_id"]))
        self.assertNotIn(TOKEN, request.request_body.content)
        card = json.loads(request.request_body.content)
        self.assertEqual({"card": result["card_id"], "decision": "approved"}, card["elements"][1]["actions"][0]["value"])
        self.assertEqual("n" + digest[:32], request.request_body.uuid)                        # 重试时平台按它去重
        # 点按钮：消息标识对得上才受理
        click = {"header": {"event_id": "e1"}, "event": {
            "operator": {"open_id": "ou_abc"}, "context": {"open_message_id": "om_1"},
            "action": {"value": {"card": result["card_id"], "decision": "approved"}}}}
        self.assertEqual(("response", {"toast": {"type": "info", "content": "已收到，正在处理…"}}), self.channel._card(self.sink, click))
        self.assertEqual(("feishu", "ou_abc", result["card_id"], "approved"), self.sink.cards[0][0])
        self.assertEqual({"message_id": "om_1"}, self.sink.cards[0][1])
        self.channel._card(self.sink, click)                                                     # 同一个事件重放：不再处理
        self.assertEqual(1, len(self.sink.cards))
        stranger = {"header": {"event_id": "e2"}, "event": {
            "operator": {"open_id": "ou_other"}, "context": {"open_message_id": "om_9"},
            "action": {"value": {"card": result["card_id"], "decision": "approved"}}}}
        response = self.channel._card(self.sink, stranger)
        self.assertEqual(("error", "只有收到这条通知的审批人可以处理"), (response[1]["toast"]["type"], response[1]["toast"]["content"]))
        invalid = self.channel._card(self.sink, {"header": {"event_id": "e3"}, "event": {"action": {"value": {"decision": "maybe"}}}})
        self.assertEqual("error", invalid[1]["toast"]["type"])
        # 文字消息：只处理单聊文本；回答经 open_id 发回
        self.channel._message(self.sink, {"header": {"event_id": "m1"}, "event": {
            "message": {"message_type": "text", "chat_type": "p2p", "content": "{\"text\": \"绑定 ABCD2345\"}"},
            "sender": {"sender_id": {"open_id": "ou_abc"}}}})
        self.assertTrue(wait_until(lambda: len(self.created) == 2))
        self.assertEqual(("open_id", "ou_abc", "text"), (self.created[1].receive_id_type, self.created[1].request_body.receive_id,
                                                       self.created[1].request_body.msg_type))
        self.channel._message(self.sink, {"header": {}, "event": {"message": {"message_type": "image", "chat_type": "p2p"}}})
        self.assertTrue(wait_until(lambda: self.sink.texts == [("feishu", "ou_abc", "绑定 ABCD2345")]))
        self.assertEqual(2, len(self.created))
        with self.assertRaises(channel_base.ChannelError):                                    # 长连接没建立时发不出去
            FeishuChannel("cli_1", "secret").send_text("ou_abc", "open_id", "x")

    def test_cards_are_trimmed_to_the_platform_limit_and_formatting_is_neutralised(self):
        long_lines = ["说明：" + "长" * 400 for _ in range(40)]
        card = message_card({"title": TITLE, "lines": long_lines}, "c1")
        self.assertLessEqual(len(json.dumps(card, ensure_ascii=False).encode("utf-8")), 30 * 1024)
        self.assertTrue(card["elements"][0]["text"]["content"].endswith("余下部分省略）"))
        self.assertEqual("＊＊a＊＊", message_card(dict(protocol.parse_notice(notice_payload(title="**a**"))), "c1")["header"]["title"]["content"])
        self.assertEqual(False, FeishuChannel("", "secret").configured())


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        self.files = {}
        for name in ("relay-ca.pem", "core-ca.pem", "client.pem", "client.key", "server.crt", "server.key", "public.crt", "public.key"):
            path = self.root / name
            path.write_text({"client.pem": TEST_CERT, "client.key": TEST_KEY, "core-ca.pem": TEST_CERT}.get(name, "fixture"))
            self.files[name] = str(path)
        for name, secret in (("submit", SUBMIT_KEY), ("callback", CALLBACK_KEY), ("wecom", "bot-secret-0123456789"),
                             ("feishu", "app-secret-01234567890")):
            path = self.root / name
            path.write_text(secret + "\n")
            path.chmod(0o600)
            self.files[name] = str(path)
        self.data = {
            "state_path": str(self.root / "state" / "state.db"),
            "internal": {"host": "10.0.0.5", "port": 8443, "cert": self.files["server.crt"], "key": self.files["server.key"],
                         "client_ca": self.files["relay-ca.pem"]},
            "public": {"host": "203.0.113.5", "port": 8444, "cert": self.files["public.crt"], "key": self.files["public.key"],
                       "url": "https://approve.example.com/"},
            "core": {"callback_url": "https://admin.sfss.example.internal:8445/v1/integrations/approval-connector/callback",
                     "ca": self.files["core-ca.pem"], "client_cert": self.files["client.pem"], "client_key": self.files["client.key"],
                     "submit_hmac_key_file": self.files["submit"], "callback_hmac_key_file": self.files["callback"]},
            "wecom": {"bot_id": "bot-1", "secret_file": self.files["wecom"]},
            "feishu": {"app_id": "cli_1", "app_secret_file": self.files["feishu"]},
        }

    def tearDown(self):
        self.folder.cleanup()

    def test_configuration_is_validated_and_described_without_secrets(self):
        config, problems = kit_config.parse(self.data)
        self.assertEqual([], problems)
        summary = config.describe()
        self.assertEqual(("https://approve.example.com", {"wecom": "bot-1", "feishu": "cli_1"}, True, False),
                         (summary["public"]["url"], summary["channels"], summary["internal"]["client_certificate_required"],
                          summary["allow_insecure"]))
        for secret in (SUBMIT_KEY, CALLBACK_KEY, "bot-secret-0123456789", "app-secret-01234567890"):
            self.assertNotIn(secret, json.dumps(summary) + repr(config))
        twin = self.root / "twin"                                     # 与提交密钥内容相同的另一把“回传密钥”
        twin.write_text(SUBMIT_KEY + "\n")
        twin.chmod(0o600)
        broken = json.loads(json.dumps(self.data))
        broken["internal"].pop("client_ca")
        broken["core"]["callback_hmac_key_file"] = str(twin)
        broken["public"]["url"] = "http://approve.example.com"
        broken["core"]["ca"] = "/nonexistent"
        broken["feishu"] = {"app_id": "cli_1"}
        broken["max_clock_skew_seconds"] = 5
        broken["state_path"] = "relative.db"
        Path(self.files["wecom"]).chmod(0o644)
        _config, problems = kit_config.parse(broken)
        joined = "\n".join(problems)
        for expected in ("client_ca", "两把不同的密钥", "https://", "core.ca 文件不存在", "app_secret_file", "30 到 900", "绝对路径", "权限"):
            self.assertIn(expected, joined)
        with self.assertRaises(kit_config.ConfigError):
            kit_config.load(str(self.root / "missing.json"))
        # 明文只在本机开发（显式 allow_insecure）且只对回环地址的核心开放
        dev = json.loads(json.dumps(self.data))
        dev.update(allow_insecure=True, state_path="/tmp/sfss-connector-dev/state.db")
        dev["internal"] = {"host": "127.0.0.1", "port": 8443}
        dev.pop("public")
        dev.pop("wecom")
        dev["core"]["callback_url"] = "http://127.0.0.1:8080/v1/integrations/approval-connector/callback"
        dev["core"].pop("client_cert")                                  # 管理面网关不要求客户端证书时可以不配
        dev["core"].pop("client_key")
        config, problems = kit_config.parse(dev)
        self.assertEqual([], problems)
        self.assertTrue(config.internal.insecure)
        client = core_client.CoreClient(config.core_callback_url, config.core_ca, config.core_client_cert, config.core_client_key,
                                        config.callback_key, allow_insecure=True,
                                        transport=lambda body, headers: (200, b'{"status": "processed"}'))
        self.assertEqual((200, {"status": "processed"}), client.post({"version": 2}))
        dev["core"]["client_cert"] = self.files["client.pem"]            # 只配证书不配私钥：不行
        _config, problems = kit_config.parse(dev)
        self.assertIn("core.client_cert 与 core.client_key 要么都配置", "\n".join(problems))
        files = (config.core_ca, config.core_client_cert, config.core_client_key)
        for url, insecure in (("http://127.0.0.1:8080/x", False), ("http://example.com/x", True), ("ftp://example.com", True)):
            with self.assertRaises(ValueError):
                core_client.CoreClient(url, *files, config.callback_key, allow_insecure=insecure)

    @unittest.skipUnless(shutil.which("openssl"), "openssl is needed to mint test certificates")
    def test_the_internal_listener_requires_a_client_certificate_from_the_relay_ca(self):
        directory = self.root / "tls"
        directory.mkdir()

        def openssl(*args):
            subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=directory)
        # OpenSSL 3.5 起校验更严：CA 必须带 keyUsage，叶子证书要写明用途
        (directory / "server.ext").write_text("subjectAltName=IP:127.0.0.1\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                                              "extendedKeyUsage=serverAuth\n")
        (directory / "client.ext").write_text("keyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "2",
                "-subj", "/CN=relay-ca", "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        for name, subject in (("server", "/CN=127.0.0.1"), ("client", "/CN=core")):
            openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", subject)
            openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
                    "-out", f"{name}.crt", "-days", "2", "-extfile", f"{name}.ext")
        connector, _ = make_connector()
        httpd = server.listen("127.0.0.1", free_port(), server.InternalHandler, cert=str(directory / "server.crt"),
                              key=str(directory / "server.key"), client_ca=str(directory / "ca.crt"), connector=connector,
                              logger=lambda message: None, health=lambda: {})
        server.serve(httpd, lambda message: None, "internal")

        def post(with_client_certificate):
            context = ssl.create_default_context(cafile=str(directory / "ca.crt"))
            if with_client_certificate:                       # 没有 CA 签发的客户端证书，连接在握手阶段就被拒绝
                context.load_cert_chain(str(directory / "client.crt"), str(directory / "client.key"))
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
            body = protocol.canonical(notice_payload())
            request = urllib.request.Request(f"https://127.0.0.1:{httpd.server_address[1]}/v1/notifications", data=body,
                                             headers=protocol.signed_headers(SUBMIT_KEY, body), method="POST")
            try:
                with opener.open(request, timeout=5) as response:
                    return response.status
            except urllib.error.HTTPError as error:
                return error.code
            except (urllib.error.URLError, ssl.SSLError, ConnectionError, OSError) as error:
                return "rejected: " + type(error).__name__
        try:
            self.assertTrue(str(post(False)).startswith("rejected"), post(False))
            self.assertEqual(200, post(True))
            self.assertEqual("registered", connector.notice(TOKEN)["state"])
        finally:
            httpd.shutdown()
            httpd.server_close()


def mint_relay_certificates(directory):
    """给监听测试签一套两天的证书：中继 CA、服务端证书（IP:127.0.0.1）、核心的客户端证书。"""
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=directory)
    # OpenSSL 3.5 起校验更严：CA 必须带 keyUsage，叶子证书要写明用途
    (directory / "server.ext").write_text("subjectAltName=IP:127.0.0.1\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                                          "extendedKeyUsage=serverAuth\n")
    (directory / "client.ext").write_text("keyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "2",
            "-subj", "/CN=relay-ca", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for name, subject in (("server", "/CN=127.0.0.1"), ("client", "/CN=core")):
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", subject)
        openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
                "-out", f"{name}.crt", "-days", "2", "-extfile", f"{name}.ext")


@unittest.skipUnless(shutil.which("openssl"), "openssl is needed to mint test certificates")
class ListenerTests(unittest.TestCase):
    """两个监听都不再被一个连接卡住：握手在各自的连接线程里带时限进行，请求头和请求体有时限，同时处理的连接数有上限。
    此前握手在 accept 循环里同步进行、没有时限——一个只建立连接、不发 ClientHello 的客户端就能让连接器停止应答
    （2026-12 的安全审计，高）。"""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        mint_relay_certificates(self.root)
        self.logs = []

    def listen(self):
        connector, _ = make_connector()
        httpd = server.listen("127.0.0.1", free_port(), server.InternalHandler, cert=str(self.root / "server.crt"),
                              key=str(self.root / "server.key"), client_ca=str(self.root / "ca.crt"), connector=connector,
                              logger=self.logs.append, health=lambda: {})
        server.serve(httpd, lambda message: None, "internal")
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return httpd

    def get(self, httpd, path="/healthz"):
        context = ssl.create_default_context(cafile=str(self.root / "ca.crt"))
        context.load_cert_chain(str(self.root / "client.crt"), str(self.root / "client.key"))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
        started = time.monotonic()
        with opener.open(urllib.request.Request(f"https://127.0.0.1:{httpd.server_address[1]}{path}"), timeout=5) as response:
            return response.status, time.monotonic() - started

    def raw(self, httpd):
        return socket.create_connection(("127.0.0.1", httpd.server_address[1]), timeout=5)

    def test_a_client_that_never_starts_the_handshake_does_not_stop_the_listener(self):
        httpd = self.listen()
        stalled = [self.raw(httpd) for _ in range(5)]                # 只建立 TCP 连接，一个字节都不发
        self.addCleanup(lambda: [connection.close() for connection in stalled])
        status, seconds = self.get(httpd)
        self.assertEqual((200, True), (status, seconds < 3))

    def test_a_connection_that_completes_the_handshake_but_sends_nothing_is_closed(self):
        httpd = self.listen()
        with mock.patch.object(server._Handler, "timeout", 0.5):
            context = ssl.create_default_context(cafile=str(self.root / "ca.crt"))
            context.load_cert_chain(str(self.root / "client.crt"), str(self.root / "client.key"))
            with self.raw(httpd) as plain, context.wrap_socket(plain, server_hostname="127.0.0.1") as tls:
                tls.settimeout(5)
                self.assertEqual(b"", tls.recv(1))                    # 握手完成、没有请求行：到时限就关

    def test_connections_are_capped_and_idle_ones_give_their_place_back(self):
        with mock.patch.object(server._Server, "max_connections", 3), mock.patch.object(server._Handler, "timeout", 0.5):
            httpd = self.listen()
            idle = [self.raw(httpd) for _ in range(3)]
            self.addCleanup(lambda: [connection.close() for connection in idle])
            with self.raw(httpd) as fourth:                           # 名额满了：第四条连接立即被关闭
                fourth.settimeout(5)
                self.assertEqual(b"", fourth.recv(1))
            for connection in idle:                                   # 空闲连接到时限就被关掉，名额放回来
                connection.settimeout(5)
                self.assertEqual(b"", connection.recv(1))
            status, _ = self.get(httpd)
            self.assertEqual(200, status)
            self.assertEqual(3, len([line for line in self.logs if "handshake" in line and "TimeoutError" in line]))


class AnswerGateTests(unittest.TestCase):
    def test_text_answers_are_capped_and_limited_per_sender(self):
        """IM 文本消息的回答同时只有几个线程在做，每个来源每分钟也只有几次：此前每条消息起一个线程、没有任何限制，
        一个 IM 用户连发几十条就能用光容器的进程名额（2026-12 的安全审计）。超出的不做，只记一行日志。"""
        started, logs = [], []
        release = threading.Event()

        class Noisy(channel_base.Channel):
            name = "fake"

            def _answer(self, sink, address, text):
                started.append(address)
                release.wait(5)

        channel = Noisy()
        with mock.patch.object(channel_base, "ANSWER_WORKERS", 2), mock.patch.object(channel_base, "ANSWER_PER_MINUTE", 100):
            self.assertEqual([True, True, False, False, False],
                             [channel.answer_in_background(None, "user-a", "hello", logs.append) for _ in range(5)])
            self.assertTrue(wait_until(lambda: len(started) == 2))
            self.assertEqual(3, len([line for line in logs if "already in progress" in line]))
            release.set()
            self.assertTrue(wait_until(lambda: channel._answer_gate()[0].acquire(blocking=False)))
            channel._answer_gate()[0].release()
            self.assertTrue(channel.answer_in_background(None, "user-a", "again", logs.append))     # 名额放回来了
        release.set()
        quiet, logs = Noisy(), []
        with mock.patch.object(channel_base, "ANSWER_PER_MINUTE", 1):
            self.assertTrue(quiet.answer_in_background(None, "user-a", "one", logs.append))
            self.assertFalse(quiet.answer_in_background(None, "user-a", "two", logs.append))          # 同一个人：太频繁
            self.assertTrue(quiet.answer_in_background(None, "user-b", "one", logs.append))
            self.assertEqual(1, len([line for line in logs if "too many from one sender" in line]))


if __name__ == "__main__":
    unittest.main()
