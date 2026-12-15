"""即时通讯渠道的公共接口。连接器只认这个接口，具体平台各自实现。"""
from __future__ import annotations


class ChannelError(RuntimeError):
    """消息发不出去（没连上、平台拒绝、账号不可达）。消息会给管理员看，不写秘密。"""


class Channel:
    name = ""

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
