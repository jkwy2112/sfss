"""飞书自建应用渠道：长连接接收事件与卡片回调（只主动外连），经开放平台接口发消息。

要点（来自飞书开放文档，未在真实租户上验证，见 README）：
- 应用需开启“机器人”能力并发布版本，在“事件与回调”里选择“使用长连接接收回调”，订阅 card.action.trigger 与
  im.message.receive_v1；长连接是集群模式——同一个回调只会发给其中一个连接，所以连接器只能部署一个实例；
- 发消息用 im/v1/messages，receive_id_type 为 email（按账号邮箱定位，2026-12-17 起是唯一的方式，不签发绑定码）
  或 open_id（账号上直接填了 open_id 时）；
- 卡片按钮的回调里带 context.open_message_id：必须等于我们发出那条消息的 message_id，才能确定点按钮的人
  就是收到这条消息的人（单聊里只有机器人与他本人）；
- 回调处理必须在 3 秒内返回：先回一个提示，核心的往返放在后面做，结果另发一条消息；
- 官方 Python SDK（lark-oapi ≥ 1.4.0）的长连接客户端是阻塞的、跑在自己的事件循环线程里；卡片按钮的回调值
  必须是对象。SDK 只对网络波动自己重连；平台拒绝连接时（凭据无效、应用没有开长连接等）立即抛出，由这里退避重试。
用 lark-oapi 1.9.0 核对过：连接之前用到的名字都在，网络可达时平台对无效 app_id 的答复是 1000040346。
2026-12-17 首次在真实租户上联调（应用 cli_aba80ecc3679dbd0）确认的事：
- 长连接能收到 card.action.trigger：审批人点按钮，回调会送到 SDK 注册的处理器（有文章说长连接不支持卡片回调，不对）；
- 没有 im:message 这类消息权限时，平台既不推送 im.message.receive_v1，也拒绝发消息（99991672），而长连接照样显示已连接；
- 按邮箱发消息（receive_id_type=email）可用，卡片能准确送到审批人；
- SDK 调用处理器只传一个参数；写成两个参数时点按钮报 200671；
- 卡片回调里的 context.open_message_id 就是发出卡片时返回的 message_id（按邮箱投递时靠它核对点按钮的人）；
- 审批人在卡片上点“批准”后，决定回传核心、申请放行到绿区，整条链路走通；
- im.message.receive_v1 同样经长连接送达，但前提是应用开通了 im:message.p2p_msg:readonly（读取用户发给机器人的
  单聊消息）。“接收消息”事件的权限规则是“任一即可”，只开群聊 @ 的权限时事件能添加、单聊却永远不推送；
- 卡片上点“驳回”、用单聊文字回复原因之后，申请被驳回，意见原样带回核心；两级流程里飞书批准后能转到下一级。
飞书不需要绑定：审批人发来“绑定 <码>”时连接器直接回复不需要绑定（service.handle_text）。
仍未验证：卡片本身在决定后不更新，只弹提示并另发结果消息。
"""
from __future__ import annotations

import hashlib
import importlib
import json
import logging
import re
import threading
from typing import Callable, Dict, Optional

from .base import Channel, ChannelError, neutralize

DEFAULT_DOMAIN = "https://open.feishu.cn"
MAX_CARD_BYTES = 24 * 1024            # 平台限制一张卡片 30 KB，留出余量
SDK_LOGGER = "Lark"                   # lark-oapi 的日志器（lark_oapi.core.log）
# 长连接地址里带着这次连接的会话凭据：SDK 建立连接时用 INFO 把完整地址打出来（2026-12-17 真实联调时在日志里看到）。
# 连接器的日志只写标准输出、会被集中收集，这两项不能留在里面。
SESSION_CREDENTIALS = re.compile(r"(access_key|ticket)=[^&\s\"']+")


def redact_session_credentials(text: str) -> str:
    return SESSION_CREDENTIALS.sub(r"\1=…", text)


class RedactSessionCredentials(logging.Filter):
    def filter(self, record):
        if isinstance(record.msg, str) and ("access_key=" in record.msg or "ticket=" in record.msg):
            record.msg = redact_session_credentials(record.msg)
        return True


def quiet_sdk_log() -> None:
    """给 SDK 的日志器装上脱敏过滤器，只装一次。"""
    target = logging.getLogger(SDK_LOGGER)
    if not any(isinstance(item, RedactSessionCredentials) for item in target.filters):
        target.addFilter(RedactSessionCredentials())


def message_card(notice: dict, card_id: str) -> dict:
    """带两个按钮的卡片（JSON 1.0）。按钮的 value 是对象，里面只有连接器生成的卡片标识，没有决定令牌。"""
    lines = [neutralize(line) for line in notice["lines"]]
    while lines and len(json.dumps(lines, ensure_ascii=False).encode("utf-8")) > MAX_CARD_BYTES - 1500:
        lines.pop()
        if lines and not lines[-1].endswith("）"):
            lines[-1] += "…（内容过长，余下部分省略）"
    return {
        "config": {"enable_forward": False, "update_multi": True},
        "header": {"template": "red" if "驳回" in notice["title"] else "blue",
                   "title": {"tag": "plain_text", "content": neutralize(notice["title"])}},
        "elements": [
            {"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(lines)}},
            {"tag": "action", "layout": "bisected", "actions": [
                {"tag": "button", "type": "primary", "text": {"tag": "plain_text", "content": "批准"},
                 "value": {"card": card_id, "decision": "approved"}},
                {"tag": "button", "type": "danger", "text": {"tag": "plain_text", "content": "驳回"},
                 "value": {"card": card_id, "decision": "rejected"}}]},
            {"tag": "note", "elements": [{"tag": "plain_text", "content": "只有收到这条通知的审批人可以处理。"}]},
        ],
    }


def _get(obj, name, default=None):
    """SDK 的模型对象与普通字典都按属性取值。"""
    value = obj.get(name, default) if isinstance(obj, dict) else getattr(obj, name, default)
    return default if value is None else value


class FeishuChannel(Channel):
    name = "feishu"

    def __init__(self, app_id: str, app_secret: str, domain: str = DEFAULT_DOMAIN, *, sdk=None, im=None, response_class=None,
                 logger: Optional[Callable[[str], None]] = None):
        self.app_id, self.app_secret, self.domain = app_id, app_secret, domain
        self._sdk, self._im, self._response_class = sdk, im, response_class
        self._logger = logger or (lambda message: None)
        self._client = None
        self._status = "stopped"
        self._stop = threading.Event()

    def configured(self) -> bool:
        return bool(self.app_id and self.app_secret)

    def status(self) -> str:
        return self._status

    def _lark(self):
        if self._sdk is None:
            import lark_oapi as lark       # 可选依赖：只有启用飞书渠道才需要
            self._sdk = lark
            quiet_sdk_log()
        return self._sdk

    def _messages(self):
        if self._im is None:
            self._im = importlib.import_module("lark_oapi.api.im.v1")
        return self._im

    def _dispatcher(self, sink):
        """SDK 的事件分发器：把卡片按钮回调与消息事件交给本渠道。start() 与用真实 SDK 的测试都用它。

        SDK 调用处理器时只传一个参数（lark-oapi 1.9.0 的两个处理器都是 ``self.f(data)``）。这里曾写成两个参数，
        单元测试又是直接调用 _card / _message、不经过注册函数，所以一直没发现：2026-12-17 首次在真实租户上联调，
        审批人一点按钮处理器就抛 TypeError，飞书显示 200671（卡片回调服务返回了非 200 状态码）。
        """
        lark = self._lark()

        def on_card(data, *_ignored):            # *args：万一 SDK 的某个版本连 options 一起传，也不至于再抛
            return self._card(sink, data)

        def on_message(data, *_ignored):
            return self._message(sink, data)

        return (lark.EventDispatcherHandler.builder("", "")
                .register_p2_card_action_trigger(on_card)
                .register_p2_im_message_receive_v1(on_message)
                .build())

    def start(self, sink) -> None:
        lark = self._lark()
        handler = self._dispatcher(sink)
        self._client = lark.Client.builder().app_id(self.app_id).app_secret(self.app_secret).domain(self.domain).build()
        if self._response_class is None:
            # 必须用 import_module：SDK 包上的 event 属性是另一个同名模块（lark_oapi.api.event），按属性取会取错
            module = importlib.import_module("lark_oapi.event.callback.model.p2_card_action_trigger")
            self._response_class = getattr(module, "P2CardActionTriggerResponse", None)
        failures = 0
        while not self._stop.is_set():
            try:
                self._status = "connected"
                # 阻塞：连上之后的网络波动由 SDK 自己重连。平台拒绝连接时（app_id 或 app_secret 无效、应用没有开
                # 长连接等）SDK 立即抛出且不重试：这里把平台给的原因写进状态，退避后再试，与企业微信渠道一致。
                lark.ws.Client(self.app_id, self.app_secret, event_handler=handler, domain=self.domain,
                               log_level=lark.LogLevel.INFO).start()
            except Exception as exc:
                failures += 1
                self._status = f"error: {type(exc).__name__}: {exc}"[:200]
                if failures == 1:
                    self._logger(f"feishu: long connection failed ({self._status}); reconnecting with backoff")
            else:
                if self._stop.is_set():
                    break
                failures += 1                              # 长连接结束了：等一小会儿再建
            self._stop.wait(min(60, 2 ** min(failures, 6)))
        self._status = "stopped"

    def stop(self) -> None:
        self._stop.set()

    # ---- 收到审批人的操作 -------------------------------------------------------------------------
    def _card(self, sink, data):
        event = _get(data, "event", {})
        header = _get(data, "header", {})
        event_id = str(_get(header, "event_id", ""))
        if event_id and not sink.store.seen_event("feishu:" + event_id):
            return self._reply(True, "已经处理过这次点击")
        value = _get(_get(event, "action", {}), "value", {})
        accepted, message = False, "无效的按钮"
        if value.get("decision") in ("approved", "rejected") and value.get("card"):
            accepted, message = sink.card_decision(
                "feishu", str(_get(_get(event, "operator", {}), "open_id", "")), str(value["card"]), value["decision"],
                message_id=str(_get(_get(event, "context", {}), "open_message_id", "")))
        return self._reply(accepted, message)

    def _reply(self, accepted: bool, message: str):
        if self._response_class is None:
            return None
        return self._response_class({"toast": {"type": "info" if accepted else "error", "content": message[:60]}})

    def _message(self, sink, data):
        event = _get(data, "event", {})
        message = _get(event, "message", {})
        event_id = str(_get(_get(data, "header", {}), "event_id", ""))
        if _get(message, "message_type", "") != "text" or _get(message, "chat_type", "") != "p2p":
            return None
        if event_id and not sink.store.seen_event("feishu:" + event_id):
            return None
        address = str(_get(_get(_get(event, "sender", {}), "sender_id", {}), "open_id", ""))
        try:
            text = str(json.loads(_get(message, "content", "{}")).get("text") or "").strip()
        except ValueError:
            text = ""
        if not address or not text or len(text) > 4000:
            return None
        threading.Thread(target=self._answer, args=(sink, address, text), name="feishu-answer", daemon=True).start()
        return None

    def _answer(self, sink, address: str, text: str) -> None:
        try:
            reply = sink.handle_text("feishu", address, text)
            self.send_text(address, "open_id", reply)
        except Exception as exc:
            self._logger(f"feishu: could not answer a message ({type(exc).__name__}: {exc})")

    # ---- 发送 -------------------------------------------------------------------------------------
    def _create(self, receive_id_type: str, receive_id: str, msg_type: str, content: dict, uuid: str) -> str:
        if self._client is None:
            raise ChannelError("飞书长连接没有建立")
        api = self._messages()
        body = api.CreateMessageRequestBody.builder().receive_id(receive_id).msg_type(msg_type).content(
            json.dumps(content, ensure_ascii=False))
        if uuid:
            body = body.uuid(uuid)        # 同一个 uuid 一小时内最多发出一条：连接器重试时不会发重
        request = api.CreateMessageRequest.builder().receive_id_type(receive_id_type).request_body(body.build()).build()
        response = self._client.im.v1.message.create(request)
        if not response.success():
            raise ChannelError(f"飞书拒绝了这条消息（code {response.code}）")
        return response.data.message_id

    def send(self, notice: dict) -> dict:
        digest = hashlib.sha256(notice["token"].encode()).hexdigest()
        card_id = "f" + digest[:22]
        message_id = self._create(notice["address_type"], notice["address"], "interactive", message_card(notice, card_id),
                                  uuid="n" + digest[:32])
        return {"card_id": card_id, "message_id": str(message_id)}

    def send_text(self, address: str, address_type: str, text: str) -> None:
        self._create(address_type or "open_id", address, "text", {"text": neutralize(text)[:4000]}, uuid="")
