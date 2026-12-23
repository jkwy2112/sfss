"""连接器要做的事：收下核心登记的通知、投递到 IM、接住审批人的操作、把决定与绑定码回传给核心。

连接器自己不做任何审批规则判定。它只保证三件事：
- 发到 IM 或处理页上的文字，与核心登记的通知一字不差，并且永远只有“形状”；
- 一个决定只可能来自收到那条通知的会话：卡片按钮按“点的人就是通知发给他的人”核对，处理页按一次性令牌核对；
- 回传带签名、可重试、幂等；核心说不行（已处理、已过期、越级）时，把原因告诉审批人。
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import uuid
from typing import Callable, Dict, Optional, Tuple

from . import protocol
from .protocol import ProtocolError
from .store import Store

CHANNEL_LABELS = {"wecom": "企业微信", "feishu": "飞书", "email": "邮件"}
REJECTION_WAIT_SECONDS = 15 * 60          # 在卡片上点了“驳回”后，等人回复原因的时间
MAX_DELIVERY_ATTEMPTS = 6
MAX_FORWARDED_ATTEMPTS = 48               # 回传最多重试这么多次（约一天）
BINDING_CODE = re.compile(r"[A-Z0-9]{4,32}")
HELP = ("这里是 SFSS 外发审批通知机器人。收到待审批的卡片后，点卡片上的“批准”或“驳回”即可；"
        "首次使用请发送“绑定 <绑定码>”把你的账号和 SFSS 关联起来（绑定码由管理员提供）。")     # 企业微信：靠绑定码对上人
HELP_FEISHU = ("这里是 SFSS 外发审批通知机器人。收到待审批的卡片后，点卡片上的“批准”或“驳回”即可；"
               "通知按你在 SFSS 账号里的邮箱发送，不需要绑定。")                                   # 飞书：按邮箱定位


def backoff(attempts: int) -> int:
    return min(1800, 5 * 2 ** max(0, attempts - 1))



def receipt(title: str, reference: str, decision: str, ok: bool, error: str = "") -> str:
    """IM 里回给审批人的处理结果。

    通知的标题是“事项：文件名”（提醒、下一级审批的更长），回执里只说文件名：2026-12-17 首次真实联调时，
    回执把“已批准：”直接拼在标题前面，读作“已批准：待你审批的外发申请：飞书审批测试.txt”。
    """
    subject, _separator, name = title.rpartition("：")
    what = name or title
    word = "驳回" if decision == "rejected" else "批准"
    if ok:
        return f"已{word}：{what}\n申请编号 {reference or '—'}。"
    return f"没有{word}成功（{failure_text(error)}）：{what}"

class Connector:
    def __init__(self, store: Store, core, *, submit_key: str, clock=time.time, skew: int = 300):
        if len(submit_key) < 32:
            raise ValueError("the submission HMAC key must contain at least 32 characters")
        self.store, self.core, self.clock, self.skew = store, core, clock, skew
        self.submit_key = submit_key
        self._flush_lock = threading.Lock()
        self.channels: Dict[str, object] = {}                      # 名称 → Channel（投递 IM 消息用）
        self.replies: Dict[str, Callable[[str, str, str], None]] = {}   # 名称 → 回文字消息的函数

    # ---- 来自核心 ----
    def register(self, body: bytes, header) -> Dict:
        """核心登记一条通知：先验签与防重放，再按幂等键入库。返回给核心的 JSON。"""
        _timestamp, nonce = protocol.verify_signature(self.submit_key, header, body, skew=self.skew, now=self.clock())
        if not self.store.remember_nonce(nonce, hashlib.sha256(body).hexdigest(), 2 * self.skew):
            raise ProtocolError(409, "nonce was reused with a different body")
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise ProtocolError(400, "invalid JSON") from exc
        return self.register_notice(payload)

    def register_notice(self, payload) -> Dict:
        notice = protocol.parse_notice(payload)
        existing = self.store.one("SELECT token, channel FROM notices WHERE idempotency_key=?", (notice["idempotency_key"],))
        if existing:
            if (existing["token"], existing["channel"]) != (notice["token"], notice["channel"]):
                raise ProtocolError(409, "idempotency key was reused for another notice")
            return {"accepted": True, "duplicate": True}             # 核心重试同一条通知：不再投递第二遍
        if notice["channel"] != "email":
            channel = self.channels.get(notice["channel"])
            if channel is None or not channel.configured():
                raise ProtocolError(422, f"连接器没有配置{CHANNEL_LABELS[notice['channel']]}渠道")
        now = int(self.clock())
        self.store.execute(
            "INSERT INTO notices(token,idempotency_key,channel,address,address_type,kind,decision,title,lines,reference,"
            "expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (notice["token"], notice["idempotency_key"], notice["channel"], notice["address"], notice["address_type"],
             notice["kind"], int(notice["decision"]), notice["title"], json.dumps(notice["lines"], ensure_ascii=False),
             notice["reference"], notice["expires_at"], now))
        return {"accepted": True, "duplicate": False}

    # ---- 来自审批人 ----
    def notice(self, token: str) -> Optional[Dict]:
        row = self.store.one("SELECT * FROM notices WHERE token=?", (token,))
        if row:
            row["lines"] = json.loads(row["lines"])
        return row

    def decide(self, token: str, decision: str, comment: str, channel: str, actor: str, *, source: str,
               card_id: str = "") -> Tuple[bool, str]:
        """审批人做出一个决定。返回 (是否受理, 给审批人看的一句话)。source 是 page（处理页）或 card（IM 卡片）。"""
        if decision not in protocol.DECISIONS:
            return False, "无效的操作"
        notice = self.notice(token)
        now = int(self.clock())
        if not notice or notice["state"] in ("closed", "failed"):
            return False, "这条通知已经失效"
        if notice["state"] == "decided":
            return False, "这条申请已经处理过了"
        if not notice["decision"]:
            return False, "这条通知不需要处理"
        if source == "card" and channel != notice["channel"]:
            return False, "只有收到这条通知的审批人可以处理"
        if notice["expires_at"] and notice["expires_at"] < now:
            return False, "这条申请已超过审批时限"
        comment = str(comment or "").strip()
        if decision == "rejected" and not comment:
            if source == "card":
                # 卡片上拿不到文字：请审批人回一条消息写明原因，收到后再回传
                self.store.execute(
                    "INSERT OR REPLACE INTO pending_rejections(channel,address,token,card_id,created_at,expires_at) "
                    "VALUES(?,?,?,?,?,?)", (channel, actor, token, card_id, now, now + REJECTION_WAIT_SECONDS))
                return True, "请直接回复一条消息写明驳回原因（15 分钟内有效）；不回复就不会驳回。"
            return False, "驳回必须写明原因"
        if len(comment) > 1000:
            return False, "意见太长（最多 1000 个字符）"
        self._enqueue_decision(notice, decision, comment, channel, actor)
        return True, "已收到，正在处理…"

    def _enqueue_decision(self, notice: Dict, decision: str, comment: str, channel: str, actor: str) -> int:
        same = self.store.one("SELECT id FROM decisions WHERE token=? AND decision=? AND comment=? AND state IN "
                              "('pending','sent') ORDER BY id DESC LIMIT 1", (notice["token"], decision, comment))
        if same:                                                     # 连点两下：只算一次
            return same["id"]
        event_id = "dec-" + uuid.uuid4().hex
        self.store.execute(
            "INSERT INTO decisions(event_id,token,decision,comment,channel,actor,created_at) VALUES(?,?,?,?,?,?,?)",
            (event_id, notice["token"], decision, comment, channel, actor[:128], int(self.clock())))
        return self.store.one("SELECT id FROM decisions WHERE event_id=?", (event_id,))["id"]

    def card_decision(self, channel: str, clicker: str, card_id: str, decision: str, *, message_id: str = "") -> Tuple[bool, str]:
        """IM 卡片上的按钮被点了：点的人必须是这条通知发给他的人。

        按账号标识（企业微信 userid、飞书 open_id）投递时，直接比对点按钮的人；按邮箱投递时比对不了，
        就要求点的是发到那个单聊里的那一张卡片（平台回调带的消息标识必须与发出时记下的一致）。
        """
        notice = self.store.one("SELECT token, address, address_type, message_id FROM notices WHERE card_id=?", (card_id,))
        if not notice:
            return False, "这张卡片已经失效"
        if notice["address_type"] in ("userid", "open_id"):
            if clicker != notice["address"]:
                return False, "只有收到这条通知的审批人可以处理"
        elif not message_id or message_id != notice["message_id"]:
            return False, "只有收到这条通知的审批人可以处理"
        return self.decide(notice["token"], decision, "", channel, clicker or notice["address"], source="card", card_id=card_id)

    def page_decision(self, token: str, decision: str, comment: str) -> Tuple[str, str]:
        """处理页上的操作：受理后立刻试着回传一次，把结果直接显示在页面上。返回 (状态, 文案)。"""
        if decision not in protocol.DECISIONS:
            return "error", "无效的操作"
        accepted, message = self.decide(token, decision, comment, "email", "", source="page")
        if not accepted:
            return "refused", message
        row = self.store.one("SELECT d.* FROM decisions d WHERE token=? AND state IN ('pending','sent','failed') "
                             "ORDER BY id DESC LIMIT 1", (token,))
        if row and row["state"] == "pending":
            self.flush()
            row = self.store.one("SELECT * FROM decisions WHERE id=?", (row["id"],))
        state = row["state"] if row else "pending"
        if state == "sent":
            return "done", "已驳回" if decision == "rejected" else "已批准"
        if state == "failed":
            return "failed", failure_text(row["last_error"])
        return "pending", "已收到，正在处理；稍后刷新本页可以看到结果。"

    def page_result(self, token: str) -> Tuple[str, str]:
        notice = self.notice(token)
        # 过了审批时限的通知在处理页上也不再显示：此前只有提交决定时才看时限，过期的页面一直能看到
        # 这份申请的文件名、摘要和审批人（2026-12 的安全审计）。
        expired = bool(notice and notice["expires_at"] and notice["expires_at"] < int(self.clock()))
        if not notice or notice["state"] in ("closed", "failed") or expired:
            return "invalid", "链接无效或已失效。"
        if notice["state"] == "decided":
            row = self.store.one("SELECT decision, comment FROM decisions WHERE token=? AND state='sent' "
                                 "ORDER BY id DESC LIMIT 1", (token,))
            return "done", ("已驳回" if row and row["decision"] == "rejected" else "已批准") + "，这条链接不能再使用。"
        return "open", ""

    def handle_text(self, channel: str, address: str, text: str) -> str:
        """审批人给机器人发来一条文字：绑定码、驳回原因，或者别的（回答用法）。返回回复的文字。"""
        text = (text or "").strip()
        parts = text.split(None, 1)
        if len(parts) == 2 and parts[0] in ("绑定", "bind") and BINDING_CODE.fullmatch(parts[1].upper()):
            if channel == "feishu":
                # 飞书按账号邮箱定位，核心不签发飞书的绑定码：直接说清楚，不去回传一个注定失败的绑定
                return "飞书不需要绑定：待你审批的通知按你在 SFSS 账号里的邮箱发送。收不到时请管理员核对邮箱。"
            return self._bind(channel, address, parts[1].upper())
        pending = self.store.one("SELECT * FROM pending_rejections WHERE channel=? AND address=? AND expires_at>=?",
                                 (channel, address, int(self.clock())))
        if pending is not None:
            self.store.execute("DELETE FROM pending_rejections WHERE channel=? AND address=?", (channel, address))
            if text in ("取消", "cancel", "算了"):
                return "已取消，这次不会驳回。"
            if not text or len(text) > 1000:
                return "驳回原因不能为空，也不能超过 1000 个字符。这次没有驳回；要驳回请重新点卡片上的“驳回”。"
            self._enqueue_decision({"token": pending["token"]}, "rejected", text, channel, address)
            self.flush()
            row = self.store.one("SELECT * FROM decisions WHERE token=? ORDER BY id DESC LIMIT 1", (pending["token"],))
            if row and row["state"] == "failed":
                return "没有驳回成功：" + failure_text(row["last_error"])
            return "已收到驳回原因，正在处理。"
        return HELP if channel == "wecom" else HELP_FEISHU

    def _bind(self, channel: str, address: str, code: str) -> str:
        event_id = "bind-" + uuid.uuid4().hex
        self.store.execute("INSERT INTO bindings(event_id,code,channel,address,created_at) VALUES(?,?,?,?,?)",
                           (event_id, code, channel, address, int(self.clock())))
        self.flush()
        row = self.store.one("SELECT * FROM bindings WHERE event_id=?", (event_id,))
        if row["state"] == "sent":
            payload = json.loads(row["response"] or "{}")
            return f"已绑定 SFSS 账号 {payload.get('username', '')}。之后待你审批的通知会发到这里。"
        if row["state"] == "failed":
            if row["last_error"].startswith("404"):
                return "绑定码无效、已使用或已过期，请向管理员重新索取。"
            return "没有绑定成功：" + failure_text(row["last_error"])
        return "绑定请求正在处理，稍后会再通知你。"

    # ---- 后台：投递与回传 ----------------------------------------------------------------------------
    def deliver_pending(self) -> int:
        """把还没投递的 IM 通知发出去。失败按次数放弃，原因留在记录里。"""
        sent = 0
        for notice in self.store.all("SELECT * FROM notices WHERE state='registered' AND channel<>'email' ORDER BY created_at"):
            channel = self.channels.get(notice["channel"])
            if channel is None or not channel.configured():
                continue
            try:
                result = channel.send(dict(notice, lines=json.loads(notice["lines"])))
            except Exception as exc:
                attempts = notice["delivery_attempts"] + 1
                self.store.execute(
                    "UPDATE notices SET delivery_attempts=?, delivery_error=?, state=? WHERE token=?",
                    (attempts, f"{type(exc).__name__}: {exc}"[:300], "failed" if attempts >= MAX_DELIVERY_ATTEMPTS
                     else "registered", notice["token"]))
                continue
            self.store.execute("UPDATE notices SET state='delivered', card_id=?, message_id=?, delivered_at=?, delivery_error='' "
                               "WHERE token=?", (str(result.get("card_id") or ""), str(result.get("message_id") or ""),
                                                 int(self.clock()), notice["token"]))
            sent += 1
        return sent

    def flush(self) -> None:
        """把到期的决定与绑定码回传给核心。网络问题按退避重试；核心明确拒绝的到此为止并通知审批人。"""
        with self._flush_lock:
            self._flush(int(self.clock()))

    def _flush(self, now: int) -> None:
        for row in self.store.all("SELECT * FROM decisions WHERE state='pending' AND next_attempt_at<=? ORDER BY id", (now,)):
            self._forward(row, "decisions", {
                "version": protocol.PROTOCOL_VERSION, "type": "decision", "event_id": row["event_id"], "token": row["token"],
                "decision": row["decision"], "comment": row["comment"], "channel": row["channel"], "actor": row["actor"]})
        for row in self.store.all("SELECT * FROM bindings WHERE state='pending' AND next_attempt_at<=? ORDER BY id", (now,)):
            self._forward(row, "bindings", {
                "version": protocol.PROTOCOL_VERSION, "type": "bind", "event_id": row["event_id"], "code": row["code"],
                "channel": row["channel"], "address": row["address"]})

    def _forward(self, row: Dict, table: str, event: Dict) -> None:
        attempts = row["attempts"] + 1
        try:
            status, payload = self.core.post(event)
        except Exception as exc:                                      # 连不上、超时、证书不对：下次再试
            self.store.execute(f"UPDATE {table} SET attempts=?, next_attempt_at=?, last_error=? WHERE id=?",
                               (attempts, int(self.clock()) + backoff(attempts), f"{type(exc).__name__}: {exc}"[:300], row["id"]))
            if attempts >= MAX_FORWARDED_ATTEMPTS:
                self.store.execute(f"UPDATE {table} SET state='failed', last_error=? WHERE id=?",
                                   (f"gave up after {attempts} attempts", row["id"]))
            return
        error = str((payload or {}).get("error") or "")
        if status == 200:
            self.store.execute(f"UPDATE {table} SET state='sent', attempts=?, response=?, last_error='' WHERE id=?",
                               (attempts, json.dumps(payload, ensure_ascii=False)[:2000], row["id"]))
            if table == "decisions":
                self._after_decision(row, True, "")
            return
        terminal = status in (400, 403, 404, 409, 410)
        self.store.execute(f"UPDATE {table} SET attempts=?, next_attempt_at=?, last_error=? WHERE id=?",
                           (attempts, int(self.clock()) + backoff(attempts), f"{status} {error}"[:300] if error else str(status),
                            row["id"]))
        if terminal or attempts >= MAX_FORWARDED_ATTEMPTS:
            self.store.execute(f"UPDATE {table} SET state='failed' WHERE id=?", (row["id"],))
            if table == "decisions":
                self._after_decision(row, False, f"{status} {error}" if error else str(status))

    def _after_decision(self, row: Dict, ok: bool, error: str) -> None:
        if not ok and error.startswith(("400", "401")):
            return                                                    # 连接器自己发错了：不去打扰审批人
        notice = self.store.one("SELECT channel, address, address_type, title, reference FROM notices WHERE token=?",
                                (row["token"],))
        if notice is None:
            return
        self.store.execute("UPDATE notices SET state=? WHERE token=? AND state<>'decided'",
                           ("decided" if ok else "closed", row["token"]))
        self.store.execute("DELETE FROM pending_rejections WHERE token=?", (row["token"],))
        if notice["channel"] == "email" or not notice["address"]:
            return                                                   # 处理页的结果显示在页面上
        text = receipt(notice["title"], notice["reference"], row["decision"], ok, error)
        reply = self.replies.get(notice["channel"])
        if reply:
            try:
                reply(notice["address"], notice["address_type"], text)
            except Exception:
                pass                                                  # 回执发不出去不影响已经生效的决定


def failure_text(error: str) -> str:
    """把核心的拒绝原因翻译成给审批人看的一句话。"""
    error = error or ""
    if error.startswith("409"):
        if "expired" in error:
            return "这条申请已超过审批时限"
        return "这条申请已经处理过或已失效"
    if error.startswith("404"):
        return "核心不认识这条通知（链接可能已失效）"
    if error.startswith("403"):
        return "核心拒绝了这次操作"
    if error.startswith("503"):
        return "核心暂时不接受处理（配置校验未通过），请稍后再试或联系管理员"
    return "核心没有接受这次操作，请联系管理员"
