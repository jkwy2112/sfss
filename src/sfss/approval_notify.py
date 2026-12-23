"""审批通知的投递：从队列取到期的通知，按账号挑渠道，逐条发出并记录结果。

渠道有三种：邮件（核心自己经企业邮件服务器发）、企业微信与飞书（交给出网区的审批连接器去投递）。
每条通知只走一条渠道：账号上指定了方式就用那个；没指定就按 企业微信 → 飞书 → 邮件 挑第一个
“管理台已启用、且这个账号有地址”的渠道。

带决定的通知（待审批、超时提醒）有一个一次性决定令牌：审批人在 IM 卡片、处理链接上批准或驳回时，
连接器把令牌和决定回传，核心只认“这个令牌对应的人、在它对应的那一级”做出的决定
（service.process_connector_event）。令牌不进审计日志。

通知只是辅助：任何失败都不影响审批本身，失败的通知按退避重试（approval_workflow.MAX_DELIVERY_ATTEMPTS 次），
原因留在记录里给管理员看。
"""
from __future__ import annotations

import secrets
from typing import Dict, Optional, Tuple

from . import approval_notice, approval_workflow, notify_email
from .approval_connector import ApprovalConnector, ConnectorError

CHANNEL_LABELS = {"wecom": "企业微信", "feishu": "飞书", "email": "邮件"}
NO_ADDRESS = {"wecom": "该账号没有绑定企业微信账号", "feishu": "该账号没有邮箱地址，也没有绑定飞书账号",
              "email": "该账号没有邮箱地址"}
ADDRESS_TYPES = {"wecom": "userid", "feishu": "open_id", "email": "email"}


class Undeliverable(Exception):
    """这条通知根本发不出：没有可用的地址，或者指定的渠道没有启用。不算失败重试，直接停止并写明原因。

    silent=True 表示是管理员的配置（哪个渠道都没启用）：不算问题，不进“未送到的通知”。
    """

    def __init__(self, reason: str, *, channel: str = "", silent: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.channel = channel
        self.silent = silent


def channel_for(store, username: str, enabled: Dict) -> Tuple[str, str, str]:
    """挑出这个账号的通知渠道，返回 (渠道, 地址类型, 地址)；发不出就抛 Undeliverable。"""
    account = store.one("SELECT enabled, principal_type FROM users WHERE username=?", (username,))
    if not account or not account["enabled"] or account["principal_type"] != "human":
        # 排队之后才被停用的账号：到此为止，不签发决定令牌（令牌在挑好渠道之后才生成）
        raise Undeliverable("该账号已停用，通知不再发出")
    profile = approval_workflow.notify_profile(store, username)
    email = profile["email"]
    addresses = {
        "wecom": ("userid", profile["wecom_userid"]) if profile["wecom_userid"] else None,
        "feishu": (("open_id", profile["feishu_userid"]) if profile["feishu_userid"]
                   else ("email", email) if email else None),
        "email": ("email", email) if email else None,
    }
    chosen = profile["notify_channel"]
    order = (chosen,) if chosen else approval_workflow.AUTO_CHANNEL_ORDER
    missing = []
    for channel in order:
        if not enabled.get(channel):
            if chosen:
                raise Undeliverable(f"通知方式设为{CHANNEL_LABELS[channel]}，但管理台没有启用这个渠道", channel=channel)
            continue
        found = addresses[channel]
        if not found:
            missing.append(channel)
        else:
            return channel, found[0], found[1]
    if missing:
        reasons = []
        if "wecom" in missing:
            reasons.append(NO_ADDRESS["wecom"])
        if "feishu" in missing or "email" in missing:      # 飞书在没绑定账号时按邮箱定位，所以两者缺的是同一个地址
            reasons.append(NO_ADDRESS["feishu"] if "feishu" in missing else NO_ADDRESS["email"])
        raise Undeliverable(reasons[0] if len(reasons) == 1 else "该账号没有可用的通知地址：" + "；".join(reasons),
                            channel=missing[0] if len(missing) == 1 else "")
    if not any(enabled.get(channel) for channel in approval_workflow.CHANNELS):
        raise Undeliverable("", silent=True)                    # 一个渠道都没启用：管理员的配置，不是问题
    raise Undeliverable("没有可用的通知渠道", silent=True)


def detail_for(store, row: Dict, transfer: Optional[Dict], summarizer=None) -> Dict:
    """这条通知的附加信息：级别与时限（给审批人的），处理结果（给申请人的），文件类型与结构摘要。"""
    detail: Dict = {}
    if row["kind"] in approval_workflow.DECISION_KINDS:
        current = approval_workflow.request(store, row["request_id"]) or {}
        detail = {"level_name": current.get("level_name"), "current_level": current.get("current_level"),
                  "level_count": current.get("level_count"), "approvers": current.get("approvers") or [row["recipient"]],
                  "expires_at": (transfer or {}).get("approval_expires_at")}
    else:
        detail = {"actor": (transfer or {}).get("approval_actor"), "comment": (transfer or {}).get("approval_comment")}
    if transfer and summarizer is not None and row["kind"] in approval_workflow.DECISION_KINDS:
        try:
            detail.update(summarizer(dict(transfer)))
        except Exception:
            pass                      # 摘要只是辅助证据：读不到文件就不写这一段，通知照发
    return detail


def flush(store, settings, now: int = None, limit: int = 20, summarizer=None, connector=None) -> Dict:
    """发送到期的通知。返回 {"sent", "failed", "skipped"}；逐条记录成功或失败原因，失败的按退避重试。"""
    import time
    now = int(time.time()) if now is None else now
    stats = {"sent": 0, "failed": 0, "skipped": 0}
    workflow = approval_workflow.definition(store, settings.zone_registry)
    email_settings, channels = workflow["email"], workflow["channels"]
    enabled = {"wecom": channels["wecom"], "feishu": channels["feishu"], "email": email_settings["notify"]}
    due = store.all("SELECT * FROM approval_notifications WHERE sent_at=0 AND next_attempt_at<=? AND next_attempt_at<>? "
                    "ORDER BY id LIMIT ?", (now, approval_workflow.NEVER, limit))
    if not due:
        return stats
    # 先逐条判断能不能发、走哪条渠道。发不出的到此为止：渠道没启用是管理员的配置，不算问题；没有地址则是需要
    # 处理的事，如实记录原因。两者都不占重试次数，也不该被后面的口令、连接器问题连累。
    plan = []
    for row in due:
        row = dict(row)
        try:
            row["channel"], row["address_type"], row["address"] = channel_for(store, row["recipient"], enabled)
        except Undeliverable as exc:
            _record(store, row, now, attempts=row["attempts"], error=exc.reason, give_up=True, channel=exc.channel)
            stats["skipped"] += 1
            continue
        plan.append(row)
    if not plan:
        return stats
    mail_rows = [row for row in plan if row["channel"] == "email"]
    secret = None
    if mail_rows:
        # 口令只在真的要发第一封时读。文件缺失或权限不对：这一批邮件发不出去，按退避重试，原因留在记录里；
        # 走连接器的通知不受影响，照常发出。
        try:
            secret = notify_email._password(settings.smtp_password_file, email_settings["host"], email_settings["port"])
        except (RuntimeError, OSError) as exc:
            for row in mail_rows:
                _record(store, row, now, attempts=row["attempts"] + 1, error=str(exc), channel="email")
            stats["failed"] += len(mail_rows)
            plan = [row for row in plan if row["channel"] != "email"]
            if not plan:
                return stats
    connector = connector or ApprovalConnector(settings)
    for row in plan:
        transfer = store.one("SELECT id, filename, uploader, size, sha256, created_at, purpose, media_type, classification, type_known, "
                             "type_conflict, storage_path, approval_actor, approval_comment, approval_expires_at "
                             "FROM outbound_transfers WHERE id=?", (row["request_id"],))
        detail = detail_for(store, row, transfer, summarizer)
        try:
            if row["kind"] in approval_workflow.DECISION_KINDS:
                if not row["token"]:
                    # 决定令牌只生成一次：重试时沿用同一个，已经发出去的卡片与链接才不会失效
                    row["token"] = secrets.token_urlsafe(24)
                    store.execute("UPDATE approval_notifications SET token=? WHERE id=?", (row["token"], row["id"]))
                notice = approval_notice.build(row["kind"], transfer or {}, detail)
                if channels["decision_url"] or row["channel"] != "email":
                    # 交给连接器：IM 渠道由它投递；邮件渠道只是登记（不带邮箱地址），好让邮件里的处理链接打开时
                    # 有内容可显示
                    connector.register({
                        "token": row["token"], "channel": row["channel"],
                        "address": row["address"] if row["channel"] != "email" else "",
                        "address_type": row["address_type"] if row["channel"] != "email" else "",
                        "kind": row["kind"], "decision": True,
                        "reference": notice["reference"], "title": notice["title"], "lines": notice["lines"],
                        "expires_at": detail.get("expires_at") or 0, "idempotency_key": row["dedup_key"]})
                if row["channel"] == "email":
                    if channels["decision_url"]:
                        detail["decision_link"] = f"{channels['decision_url'].rstrip('/')}/a/{row['token']}"
                    _send_mail(email_settings, secret, row, transfer, detail)
            else:
                _send_mail(email_settings, secret, row, transfer, detail)
        except Exception as exc:
            attempts = row["attempts"] + 1
            give_up = attempts >= approval_workflow.MAX_DELIVERY_ATTEMPTS
            _record(store, row, now, attempts=attempts, error=f"{type(exc).__name__}: {exc}"[:300], give_up=give_up,
                    channel=row["channel"])
            stats["failed"] += 1
            continue
        _record(store, row, now, attempts=row["attempts"] + 1, sent=True, channel=row["channel"])
        stats["sent"] += 1
    return stats


def _send_mail(email_settings: Dict, secret: str, row: Dict, transfer: Optional[Dict], detail: Dict) -> None:
    subject, body = notify_email.compose(email_settings, row["kind"], dict(
        transfer or {"id": row["request_id"], "filename": row["request_id"], "uploader": "", "size": 0, "created_at": 0}), detail)
    notify_email.send(email_settings, secret, email_settings["sender"], row["address"], subject, body)


def _record(store, row, now: int, *, attempts: int, error: str = "", sent: bool = False, give_up: bool = False,
            channel: str = "") -> None:
    """记录一次发送结果：成功记 sent_at；失败记原因并安排下一次尝试（最多六次，之后不再尝试）。"""
    delay = min(3600, 60 * 2 ** max(0, attempts - 1))
    store.execute(
        "UPDATE approval_notifications SET attempts=?, error=?, sent_at=?, next_attempt_at=?, channel=? WHERE id=?",
        (attempts, error, now if sent else 0, approval_workflow.NEVER if (sent or give_up) else now + delay, channel, row["id"]))
