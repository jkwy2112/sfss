"""审批连接器与核心之间的协议（第 2 版）：签名、规范化 JSON、字段校验。

信任模型与企业微信中继协议相同（docs/APPROVAL_RELAY_PROTOCOL.md）：
- 两个方向都是 mTLS + HMAC-SHA256；提交与回传用两把不同的密钥，密钥只从私有文件读取。
- 签名覆盖的是原始请求体：timestamp + "\\n" + nonce + "\\n" + body，先验签再解析 JSON。
- 时间戳超出时间窗、随机串重放、格式不合规一律拒绝。

这里的 signature() 必须与核心的 sfss.approvals.relay_signature 逐字节一致——tests/test_approval_connector_kit.py
把两边放在一起对过。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from typing import Dict, Optional, Tuple

PROTOCOL_VERSION = 2
MAX_BODY = 64 * 1024
MAX_LINES = 40
SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
CHANNELS = {"wecom", "feishu", "email"}
ADDRESS_TYPES = {"userid", "open_id", "email"}
DECISIONS = {"approved", "rejected"}
REFERENCE = re.compile(r"SFSS-\d{8}-[0-9A-F]{12}")


class ProtocolError(Exception):
    """带 HTTP 状态码的协议错误：status 决定连接器怎么回答，message 可以给对端和管理员看（不含秘密）。"""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def signature(key: str, timestamp: str, nonce: str, body: bytes) -> str:
    return hmac.new(key.encode("utf-8"), timestamp.encode("utf-8") + b"\n" + nonce.encode("utf-8") + b"\n" + body,
                    hashlib.sha256).hexdigest()


def canonical(payload) -> bytes:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def signed_headers(key: str, body: bytes, *, now: Optional[int] = None, nonce: Optional[str] = None) -> Dict[str, str]:
    import secrets
    timestamp = str(int(time.time()) if now is None else int(now)); nonce = nonce or secrets.token_urlsafe(18)
    return {"Content-Type": "application/json", "Content-Length": str(len(body)),
            "X-SFSS-Approval-Timestamp": timestamp, "X-SFSS-Approval-Nonce": nonce,
            "X-SFSS-Approval-Signature": signature(key, timestamp, nonce, body)}


def _safe(value, low: int, high: int) -> bool:
    return isinstance(value, str) and low <= len(value) <= high and all(character in SAFE for character in value)


def verify_signature(key: str, header, body: bytes, *, skew: int = 300, now: Optional[int] = None) -> Tuple[str, str]:
    """校验一个带签名的请求。header(name) 取请求头。通过时返回 (timestamp, nonce)；否则抛 ProtocolError。"""
    now = int(time.time()) if now is None else int(now)
    timestamp = str(header("X-SFSS-Approval-Timestamp") or "").strip()
    nonce = str(header("X-SFSS-Approval-Nonce") or "").strip()
    given = str(header("X-SFSS-Approval-Signature") or "").strip().lower()
    try:
        stamp = int(timestamp)
    except ValueError as exc:
        raise ProtocolError(401, "invalid timestamp") from exc
    if abs(now - stamp) > skew:
        raise ProtocolError(401, "timestamp is outside the allowed window")
    if not _safe(nonce, 1, 128):
        raise ProtocolError(401, "invalid nonce")
    if not re.fullmatch(r"[0-9a-f]{64}", given):
        raise ProtocolError(401, "invalid signature")
    if not hmac.compare_digest(given, signature(key, timestamp, nonce, body)):
        raise ProtocolError(401, "invalid signature")
    return timestamp, nonce


def parse_notice(payload) -> Dict:
    """校验核心登记的一条通知；不合规抛 ProtocolError(400)。返回规范化后的通知。"""
    if not isinstance(payload, dict):
        raise ProtocolError(400, "notice must be a JSON object")
    if payload.get("version") != PROTOCOL_VERSION:
        raise ProtocolError(400, "unsupported protocol version")
    channel = payload.get("channel")
    kind = payload.get("kind")
    decision = payload.get("decision")
    token = payload.get("token") or ""
    address = payload.get("address") or ""
    address_type = payload.get("address_type") or ""
    lines = payload.get("lines")
    title = payload.get("title")
    if channel not in CHANNELS:
        raise ProtocolError(400, "unknown channel")
    if not _safe(kind, 1, 32):
        raise ProtocolError(400, "invalid notice kind")
    if not isinstance(decision, bool):
        raise ProtocolError(400, "decision must be a boolean")
    if decision and not _safe(token, 16, 128):
        raise ProtocolError(400, "a decision notice needs a token")
    if channel != "email" and not (isinstance(address, str) and 1 <= len(address) <= 128 and address_type in ADDRESS_TYPES):
        raise ProtocolError(400, "this channel needs an address and its type")
    if not isinstance(title, str) or not 1 <= len(title) <= 200:
        raise ProtocolError(400, "invalid title")
    if (not isinstance(lines, list) or not 1 <= len(lines) <= MAX_LINES or
            any(not isinstance(line, str) or len(line) > 500 or any(ord(character) < 32 and character != "\n"
                                                                     for character in line) for line in lines)):
        raise ProtocolError(400, "invalid lines")
    if sum(len(line) for line in lines) > 12_000:
        raise ProtocolError(400, "notice is too long")
    expires_at = payload.get("expires_at", 0)
    if not isinstance(expires_at, int) or isinstance(expires_at, bool) or expires_at < 0:
        raise ProtocolError(400, "invalid expiry")
    key = payload.get("idempotency_key") or ""
    if not isinstance(key, str) or not 1 <= len(key) <= 200:
        raise ProtocolError(400, "invalid idempotency key")
    return {"token": token, "channel": channel, "address": address, "address_type": address_type, "kind": kind,
            "decision": decision, "title": title, "lines": list(lines), "reference": str(payload.get("reference") or "")[:64],
            "expires_at": expires_at, "idempotency_key": key}


def parse_decision_event(payload) -> Dict:
    """校验要回传给核心的决定事件（连接器自己生成的，出站前再查一遍，免得把畸形事件发出去）。"""
    event = payload if isinstance(payload, dict) else {}
    if (event.get("type") != "decision" or not _safe(event.get("event_id"), 1, 128) or
            not _safe(event.get("token"), 16, 128) or event.get("decision") not in DECISIONS or
            event.get("channel") not in CHANNELS or not isinstance(event.get("comment"), str) or len(event["comment"]) > 1000):
        raise ProtocolError(400, "invalid decision event")
    return event


def reference_of(text: str) -> Optional[str]:
    """从一段文字里认出申请编号（SFSS-日期-12 位十六进制），认不出返回 None。"""
    found = REFERENCE.search(text or "")
    return found.group(0) if found else None
