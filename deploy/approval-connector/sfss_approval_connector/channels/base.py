"""即时通讯渠道的公共接口。连接器只认这个接口，具体平台各自实现。"""
from __future__ import annotations

import collections
import threading
import time
from typing import Dict

ANSWER_WORKERS = 4                 # 每个渠道同时处理 IM 文本消息（回答、绑定）的线程数；此前每条消息起一个线程，没有上限
ANSWER_PER_MINUTE = 6              # 每个来源地址每分钟最多处理这么多条文本消息


class ChannelError(RuntimeError):
    """消息发不出去（没连上、平台拒绝、账号不可达）。消息会给管理员看，不写秘密。"""


class _PerSource:
    """每个来源在一段时间内最多几次。表太大时整体清掉重来：宁可放过，不可被撑爆。"""

    def __init__(self, limit: int, per_seconds: int, clock=time.monotonic):
        self.limit, self.per_seconds, self.clock = limit, per_seconds, clock
        self._hits: Dict[str, collections.deque] = {}
        self._lock = threading.Lock()

    def allow(self, address: str) -> bool:
        with self._lock:
            now = self.clock()
            hits = self._hits.setdefault(address, collections.deque())
            while hits and hits[0] <= now - self.per_seconds:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            if len(self._hits) > 10000:
                self._hits.clear()
            return True


class Channel:
    name = ""

    def _answer_gate(self):
        gate = getattr(self, "_gate", None)
        if gate is None:
            gate = self._gate = (threading.BoundedSemaphore(ANSWER_WORKERS), _PerSource(ANSWER_PER_MINUTE, 60))
        return gate

    def answer_in_background(self, sink, address: str, text: str, logger) -> bool:
        """在后台回答一条 IM 文本消息（绑定码、“帮助”之类的问答）。

        同时处理的条数有上限，每个来源每分钟的条数也有限制；超出的不做，只记一行日志。此前每条消息起一个线程、
        没有任何限制：一个 IM 用户连发几十条消息就能把容器的进程名额用光，连接器的处理页和登记一起停住
        （2026-12 的安全审计）。返回是否受理。
        """
        slots, rate = self._answer_gate()
        if not rate.allow(address):
            logger(f"{self.name}: a text message was dropped: too many from one sender")
            return False
        if not slots.acquire(blocking=False):
            logger(f"{self.name}: a text message was dropped: {ANSWER_WORKERS} answers already in progress")
            return False

        def run():
            try:
                self._answer(sink, address, text)
            finally:
                slots.release()
        threading.Thread(target=run, name=self.name + "-answer", daemon=True).start()
        return True

    def configured(self) -> bool:
        raise NotImplementedError

    def status(self) -> str:
        """给健康检查看的一句话。"""
        return "stopped"

    def start(self, sink) -> None:
        """建立并维持与平台的连接（只主动外连），一直运行到 stop()。阻塞。"""
        raise NotImplementedError

    def stop(self) -> None:
        pass

    def send(self, notice: dict) -> dict:
        """把一条待审批通知发给审批人，返回 {"card_id": 卡片标识, "message_id": 平台消息标识}。"""
        raise NotImplementedError

    def send_text(self, address: str, address_type: str, text: str) -> None:
        """给同一个审批人回一条纯文字（处理结果、绑定结果）。"""
        raise NotImplementedError


def neutralize(text: str) -> str:
    """把用户提供的文字里的 Markdown / 提及符号换成全角：通知正文里不允许出现能改变版式或 @ 到别人的字符。"""
    table = str.maketrans({"*": "＊", "_": "＿", "`": "´", "#": "＃", ">": "＞", "[": "［", "]": "］", "!": "！",
                           "@": "＠", "<": "＜", "&": "＆"})
    return str(text or "").translate(table)
