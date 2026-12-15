"""核心 ↔ 审批连接器：把审批通知交给部署在出网区的连接器去投递。

连接器（deploy/approval-connector/）是一个独立的小服务：只主动外连企业微信 / 飞书，不监听公网端口；收到
审批人在 IM 里点的按钮或在处理页上的操作后，只把“批准 / 驳回 + 意见”签名回传给核心（见
docs/APPROVAL_CONNECTOR.md）。核心与连接器之间沿用 WeCom 中继协议的信任模型——mTLS + HMAC-SHA256，
同一组 SFSS_APPROVAL_RELAY_* 设置，所以不新增任何环境变量。

这里只有“向连接器登记一条通知”：连接器据此投递 IM 消息，或在审批人打开邮件里的处理链接时渲染页面。
"""
import json
import secrets
import time
from typing import Dict, List, Tuple
from urllib.error import HTTPError
from urllib.request import Request

from .approvals import relay_opener, relay_signature

PROTOCOL_VERSION = 2
MAX_NOTICE_BYTES = 48 * 1024


class ConnectorError(RuntimeError):
    """连接器没有配置好、连不上，或者没有接受这条通知。消息会原样显示给管理员，所以不写秘密。"""


class ApprovalConnector:
    def __init__(self, settings, transport=None):
        self.settings = settings
        self.transport = transport or self._post

    def errors(self) -> List[str]:
        """连接器链路还缺什么（地址、证书、密钥）；空列表表示可用。"""
        return list(self.settings.approval_relay_errors())

    def register(self, notice: Dict) -> None:
        """向连接器登记一条通知。notice 是 approval_notify 组好的协议字段；失败抛 ConnectorError。"""
        problems = self.errors()
        if problems:
            raise ConnectorError("审批连接器没有配置好：" + "；".join(problems))
        body = json.dumps({**notice, "version": PROTOCOL_VERSION}, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")
        if len(body) > MAX_NOTICE_BYTES:
            raise ConnectorError("这条通知太长，审批连接器不会接受")
        timestamp = str(int(time.time())); nonce = secrets.token_urlsafe(18)
        headers = {
            "Content-Type": "application/json", "Content-Length": str(len(body)),
            "X-SFSS-Approval-Timestamp": timestamp, "X-SFSS-Approval-Nonce": nonce,
            "X-SFSS-Approval-Signature": relay_signature(
                self.settings.approval_relay_submit_hmac_key, timestamp, nonce, body),
        }
        try:
            status, raw = self.transport(body, headers)
        except Exception as exc:
            raise ConnectorError(f"审批连接器无法访问：{type(exc).__name__}: {exc}"[:240]) from exc
        if len(raw) > 64 * 1024:
            raise ConnectorError("审批连接器的响应过大")
        try:
            response = json.loads(raw) if raw else None
        except Exception as exc:
            raise ConnectorError("审批连接器返回了无法解析的内容") from exc
        # 连接器拒绝时状态码是 4xx，原因写在响应体的 error 里（例如“连接器没有配置飞书渠道”）：原样带给管理员
        reason = str(response.get("error") or "")[:200] if isinstance(response, dict) else ""
        if status != 200 or not isinstance(response, dict) or response.get("accepted") is not True:
            raise ConnectorError("审批连接器没有接受这条通知" + (f"：{reason}" if reason else ""))

    def _post(self, body: bytes, headers: dict) -> Tuple[int, bytes]:
        """返回 (状态码, 响应体)。连接器拒绝时是 4xx——不抛出，把原因带回去。"""
        request = Request(self.settings.approval_relay_url, data=body, headers=headers, method="POST")
        try:
            with relay_opener(self.settings).open(request, timeout=self.settings.approval_relay_timeout_seconds) as response:
                return response.status, response.read(64 * 1024 + 1)
        except HTTPError as exc:
            return exc.code, exc.read(64 * 1024)
