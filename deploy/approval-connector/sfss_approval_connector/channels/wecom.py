"""企业微信智能机器人渠道：WebSocket 长连接（只主动外连，不需要公网地址，也不监听端口）。

协议来自企业微信开放文档“智能机器人长连接”（document/path/101463）与“模板卡片”（101032）。要点：
- 建连后先 aibot_subscribe（BotID + Secret），之后每 30 秒 ping 一次；超过 75 秒没有任何应答就重连；
- 每个机器人同一时间只能有一个长连接：被新连接顶掉时会收到 disconnected_event，这时退出而不是抢回来；
- 主动推送 aibot_send_msg：单聊的 chatid 就是用户的 userid。用户必须先给机器人发过消息，机器人才能主动
  推送给他——绑定账号时发的那句“绑定 <码>”正好满足这一点；
- 回调里的 userid 可能是加密的（机器人创建者不是超级管理员时）。所以不要求管理员知道 userid：审批人
  自己发绑定码，连接器把他回调里出现的 userid 原样记下来，之后按它推送、按它核对点按钮的人；
- 卡片按钮点击是 aibot_event_callback（eventtype=template_card_event），必须在 5 秒内用
  aibot_respond_update_msg 回复一次更新卡片。核心的往返放在后面做，结果另发一条消息告知。

这些细节来自文档，没有在真实租户上验证过（见 README“上线前必须在真实租户上验证”）。
"""
from __future__ import annotations

import json
import secrets
import threading
import time
import uuid
from typing import Callable, Dict, Optional

from .base import Channel, ChannelError, neutralize

DEFAULT_WS_URL = "wss://openws.work.weixin.qq.com"
HEARTBEAT_SECONDS = 30
ACK_TIMEOUT_SECONDS = 75
SUBSCRIBE_TIMEOUT_SECONDS = 20
RECV_TIMEOUT_SECONDS = 1.0
DECISION_KEYS = {"approve": "approved", "reject": "rejected"}


class Replaced(Exception):
    """另一个连接顶掉了这个连接。"""


def _connect(url: str) -> Callable[[], object]:
    def factory():
        import websocket                       # websocket-client：可选依赖，只有启用企业微信渠道才需要
        connection = websocket.create_connection(url, timeout=10)
        connection.settimeout(RECV_TIMEOUT_SECONDS)
        return connection
    return factory


def facts_of(lines) -> Dict[str, str]:
    """从通知行里取出“键：值”，给卡片上的要点栏用。"""
    facts = {}
    for line in lines:
        label, separator, value = line.partition("：")
        if separator and label and label not in facts:
            facts[label] = value
    return facts


def details_markdown(notice: dict) -> str:
    """先发的一条完整说明：通知的全部内容，纯文字（用户文字里的版式符号已换成全角）。"""
    return f"**{neutralize(notice['title'])}**\n" + "\n".join(neutralize(line) for line in notice["lines"])


def interaction_card(notice: dict, card_id: str) -> dict:
    """带“批准 / 驳回”两个按钮的卡片。task_id 是连接器生成的随机标识，回调时原样带回——决定令牌不出现在卡片上。"""
    facts = facts_of(notice["lines"])
    highlights = [(label, facts[label]) for label in ("申请人", "文件大小", "文件类型", "当前级别", "审批时限", "申请编号")
                  if label in facts][:6]
    return {
        "card_type": "button_interaction",
        "main_title": {"title": neutralize(notice["title"])[:26],
                       "desc": (f"申请编号 {notice.get('reference') or '—'}")[:30]},
        "sub_title_text": "详情见上一条消息。只有收到这条通知的审批人可以处理。"[:112],
        "horizontal_content_list": [{"type": 0, "keyname": label, "value": neutralize(value)[:30]} for label, value in highlights],
        "button_list": [{"text": "批准", "style": 1, "key": "approve"}, {"text": "驳回", "style": 2, "key": "reject"}],
        "task_id": card_id,
    }


class WeComChannel(Channel):
    name = "wecom"

    def __init__(self, bot_id: str, secret: str, ws_url: str = DEFAULT_WS_URL, *, transport_factory=None,
                 logger: Optional[Callable[[str], None]] = None, clock=time.monotonic):
        self.bot_id, self.secret, self.ws_url = bot_id, secret, ws_url
        self._factory = transport_factory or _connect(ws_url)
        self._logger = logger or (lambda message: None)
        self._clock = clock
        self._stop = threading.Event()
        self._connected = threading.Event()
        self._ws = None
        self._send_lock = threading.Lock()
        self._pending: Dict[str, Dict] = {}
        self._status = "stopped"

    def configured(self) -> bool:
        return bool(self.bot_id and self.secret)

    def status(self) -> str:
        return self._status

    # ---- 连接与收发 --------------------------------------------------------------------------------
    @staticmethod
    def _frame(cmd: str, body=None, req_id: Optional[str] = None):
        rid = req_id or uuid.uuid4().hex
        return rid, json.dumps({"cmd": cmd, "headers": {"req_id": rid}, **({"body": body} if body is not None else {})},
                               ensure_ascii=False)

    def _send(self, ws, cmd: str, body=None, req_id: Optional[str] = None) -> str:
        rid, text = self._frame(cmd, body, req_id)
        with self._send_lock:
            ws.send(text)
        return rid

    def _request(self, cmd: str, body: dict, timeout: float = 10.0) -> dict:
        """发一个需要应答的帧，等平台确认。连不上、超时或平台拒绝都抛 ChannelError。"""
        ws = self._ws
        if ws is None or not self._connected.is_set():
            raise ChannelError("企业微信长连接没有建立")
        rid = self._send(ws, cmd, body)
        waiter = {"event": threading.Event(), "frame": None}
        self._pending[rid] = waiter
        try:
            if not waiter["event"].wait(timeout):
                raise ChannelError("企业微信没有在规定时间内应答")
        finally:
            self._pending.pop(rid, None)
        frame = waiter["frame"] or {}
        if frame.get("errcode", 0) != 0:
            raise ChannelError(f"企业微信拒绝了这条消息（errcode {frame.get('errcode')}）")
        return frame

    def start(self, sink) -> None:
        failures = 0
        while not self._stop.is_set():
            self._ws = None
            try:
                self._ws = self._factory()
                self._serve(self._ws, sink)
            except Replaced:
                self._status = "stopped: replaced by another connection"
                self._logger("wecom: this connection was replaced by another one; not reconnecting")
                return
            except Exception as exc:
                failures += 1
                self._status = f"error: {type(exc).__name__}: {exc}"[:200]
                if failures == 1:
                    self._logger(f"wecom: long connection failed ({self._status}); reconnecting with backoff")
            finally:
                self._connected.clear()
                self._fail_pending()
                ws, self._ws = self._ws, None
                if ws is not None:
                    try:
                        ws.close()
                    except Exception:
                        pass
            self._stop.wait(min(60, 2 ** min(failures, 6)))
        self._status = "stopped"

    def _fail_pending(self):
        for waiter in self._pending.values():
            waiter["frame"] = {"errcode": -1, "errmsg": "connection lost"}
            waiter["event"].set()

    def stop(self) -> None:
        self._stop.set()
        ws = self._ws
        if ws is not None:
            try:
                ws.close()
            except Exception:
                pass

    def _serve(self, ws, sink) -> None:
        auth = self._send(ws, "aibot_subscribe", {"bot_id": self.bot_id, "secret": self.secret})
        subscribed = False
        started = heartbeat = seen = self._clock()
        while not self._stop.is_set():
            try:
                raw = ws.recv()
            except Exception as exc:
                if type(exc).__name__ != "WebSocketTimeoutException":
                    raise
                raw = None
            now = self._clock()
            if raw is None:
                if not subscribed and now - started > SUBSCRIBE_TIMEOUT_SECONDS:
                    raise ConnectionError("企业微信没有应答订阅请求")
                if subscribed and now - seen > ACK_TIMEOUT_SECONDS:
                    raise ConnectionError("长时间没有收到企业微信的应答")
                if subscribed and now - heartbeat >= HEARTBEAT_SECONDS:
                    self._send(ws, "ping")
                    heartbeat = now
                continue
            seen = now
            frame = json.loads(raw)
            rid = str((frame.get("headers") or {}).get("req_id") or "")
            waiter = self._pending.pop(rid, None) if rid else None
            if waiter is not None:
                waiter["frame"] = frame
                waiter["event"].set()
            if rid == auth:
                if frame.get("errcode", 0) != 0:
                    raise ConnectionError(f"订阅被拒绝（errcode {frame.get('errcode')}）")
                subscribed = True
                self._connected.set()
                self._status = "connected"
                self._logger("wecom: long connection established")
            body = frame.get("body") or {}
            event = body.get("event") or {}
            if frame.get("cmd") == "aibot_event_callback":
                if event.get("eventtype") == "disconnected_event":
                    raise Replaced()
                if event.get("eventtype") == "template_card_event":
                    self._card(ws, rid, body, event, sink)
            elif frame.get("cmd") == "aibot_msg_callback":
                self._text(body, sink)

    # ---- 收到审批人的操作 -------------------------------------------------------------------------
    def _card(self, ws, req_id: str, body: dict, event: dict, sink) -> None:
        msgid = str(body.get("msgid") or "")
        if msgid and not sink.store.seen_event("wecom:" + msgid):       # 平台会重复推送同一次点击
            return
        card = event.get("template_card_event") or {}
        decision = DECISION_KEYS.get(card.get("event_key") or event.get("event_key"))   # 文档是嵌套的，官方 SDK 的示例是平铺的：两种都认
        card_id = str(card.get("task_id") or event.get("task_id") or "")
        clicker = str((body.get("from") or {}).get("userid") or "")
        accepted, message = False, "无效的按钮"
        if decision and card_id and body.get("aibotid") in (None, self.bot_id):
            accepted, message = sink.card_decision("wecom", clicker, card_id, decision)
        self._send(ws, "aibot_respond_update_msg", {                 # 必须在 5 秒内回复：先把卡片改成“已收到 / 不能处理”
            "response_type": "update_template_card",
            "template_card": {"card_type": "text_notice", "main_title": {"title": "已收到" if accepted else "不能处理", "desc": message[:100]},
                              "task_id": card_id}}, req_id=req_id)

    def _text(self, body: dict, sink) -> None:
        if body.get("msgtype") != "text" or body.get("chattype") != "single":
            return
        msgid = str(body.get("msgid") or "")
        if msgid and not sink.store.seen_event("wecom:" + msgid):
            return
        address = str((body.get("from") or {}).get("userid") or "")
        text = str(((body.get("text") or {}).get("content") or "").strip())
        if not address or not text or len(text) > 4000:
            return
        threading.Thread(target=self._answer, args=(sink, address, text), name="wecom-answer", daemon=True).start()

    def _answer(self, sink, address: str, text: str) -> None:
        try:
            reply = sink.handle_text("wecom", address, text)
            self.send_text(address, "userid", reply)
        except Exception as exc:
            self._logger(f"wecom: could not answer a message ({type(exc).__name__}: {exc})")

    # ---- 发送 -------------------------------------------------------------------------------------
    def send(self, notice: dict) -> dict:
        card_id = "c" + secrets.token_hex(11)
        target = {"chatid": notice["address"], "chat_type": 1}
        # 先发完整说明，再发带按钮的卡片：卡片放不下全部内容，而说明发重了只是多一条消息，卡片发重了会多出一组按钮
        self._request("aibot_send_msg", {**target, "msgtype": "markdown", "markdown": {"content": details_markdown(notice)}})
        self._request("aibot_send_msg", {**target, "msgtype": "template_card",
                                         "template_card": interaction_card(notice, card_id)})
        return {"card_id": card_id, "message_id": ""}

    def send_text(self, address: str, address_type: str, text: str) -> None:
        self._request("aibot_send_msg", {"chatid": address, "chat_type": 1, "msgtype": "markdown",
                                         "markdown": {"content": neutralize(text)[:4000]}})
