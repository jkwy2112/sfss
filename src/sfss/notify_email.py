"""审批通知的邮件发送：从队列表里取未发送的通知，经企业邮件服务器发出，逐封记录结果。

邮件服务器的地址、端口、加密方式、账号和发件人由管理台配置（存在数据库里）；口令不进数据库，
只从主机上的私有文件读取（路径来自 SFSS_SMTP_PASSWORD_FILE，与其它秘密文件同一规则）。
任何失败都不会影响审批本身：通知留在队列里按退避重试，超过次数后停止并把原因留在记录里。
"""
from __future__ import annotations

import smtplib
import ssl
import stat
from email.message import EmailMessage
from email.utils import formatdate
from typing import Dict

from . import approval_workflow, structure

SUBJECTS = {
    "pending": "待你审批的外发申请",
    "reminder": "提醒：外发申请仍在等你审批",
    "next_level": "外发申请进入下一级审批",
    "approved": "你的外发申请已批准并放行",
    "rejected": "你的外发申请被驳回",
    "expired": "你的外发申请已过期",
}


def _password(path: str) -> str:
    """读取邮件口令文件：必须是只对属主可读的普通文件。"""
    try:
        info = stat.S_IMODE(_stat(path).st_mode)
    except OSError as exc:
        raise RuntimeError("邮件口令文件不存在或不可读") from exc
    if info & 0o077:
        raise RuntimeError("邮件口令文件的权限必须是 0400 或 0600")
    with open(path, "r", encoding="utf-8") as stream:
        secret = stream.read().strip()
    if not secret:
        raise RuntimeError("邮件口令文件是空的")
    return secret


def _stat(path: str):
    import os
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError("邮件口令文件不是普通文件")
    return info


_CONTEXT = None


def _tls_context():
    """TLS 上下文每个进程只建一次：加载系统证书库不便宜（机器负载高时更要花上好几秒），不该在每封邮件前重做。"""
    global _CONTEXT
    if _CONTEXT is None:
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        _CONTEXT = context
    return _CONTEXT


def send(settings: Dict, secret: str, sender: str, recipient: str, subject: str, body: str) -> None:
    """发送一封纯文本邮件。传输必须加密：starttls（587 等端口）或 ssl（465 等端口）。"""
    # local_hostname 显式给出：标准库默认会先反查本机域名，在没有反向解析的网络里每次都要等到超时。
    if settings["security"] == "ssl":
        client = smtplib.SMTP_SSL(settings["host"], int(settings["port"]), local_hostname="localhost",
                                  timeout=15, context=_tls_context())
    else:
        # STARTTLS 先建立连接再准备 TLS：服务器不可达时不白做一次证书库加载。
        client = smtplib.SMTP(settings["host"], int(settings["port"]), local_hostname="localhost", timeout=15)
    try:
        client.ehlo()
        if settings["security"] != "ssl":
            client.starttls(context=_tls_context())
            client.ehlo()
        if settings["username"]:
            client.login(settings["username"], secret)
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = sender
        message["To"] = recipient
        message["Date"] = formatdate(localtime=False)
        message["X-SFSS-Notify"] = "approval"
        message.set_content(body, subtype="plain", charset="utf-8")
        client.send_message(message)
    finally:
        try:
            client.quit()
        except Exception:
            pass


def compose(settings: Dict, kind: str, transfer: Dict, detail: Dict) -> tuple:
    """生成邮件的主题与正文：申请编号、文件名、文件类型、结构摘要、申请人、级别和处理意见；不含文件内容或预览。

    detail 里的 file_type / structure_facts 来自 service.structure_summary（只读文件的“形状”）。
    """
    reference = transfer.get("reference") or (
        approval_workflow.reference_code(transfer["id"], transfer.get("created_at") or 0) if transfer.get("id") else ""
    )
    subject = f"【SFSS】{SUBJECTS.get(kind, '外发审批通知')}：{transfer['filename']}"
    lines = []
    if reference:
        lines.append(f"申请编号：{reference}")
    lines += [f"文件名称：{transfer['filename']}",
              f"申请人：{transfer['uploader']}",
              f"文件大小：{structure.human_size(transfer['size'])}（{transfer['size']} 字节）",
              f"文件类型：{detail.get('file_type') or structure.file_type(transfer)}"]
    if detail.get("facts"):
        lines.append("文件结构：" + "；".join(detail["facts"]))
    lines.append(f"申请时间：{_clock(transfer['created_at'])}")
    if transfer.get("purpose"):
        lines.append(f"申请说明：{transfer['purpose']}")
    if detail.get("level_name"):
        lines.append(f"当前级别：{detail['level_name']}"
                     + (f"（第 {detail['current_level']}/{detail['level_count']} 级）" if detail.get("level_count") else ""))
    if detail.get("approvers"):
        lines.append("待处理的审批人：" + "、".join(detail["approvers"]))
    if detail.get("comment"):
        lines.append("处理意见：" + detail["comment"])
    if detail.get("actor"):
        lines.append("处理人：" + detail["actor"])
    if detail.get("expires_at"):
        lines.append(f"审批时限：{_clock(detail['expires_at'])}，逾期未处理将自动过期")
    if settings.get("portal_url"):
        lines += ["", f"处理请登录：{settings['portal_url']}，打开「待我审批」。"]
    lines += ["", "这是系统自动发出的通知，请勿直接回复。"]
    return subject, "\n".join(lines)


def _clock(timestamp) -> str:
    import time
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(timestamp))) + " (UTC)" if timestamp else "—"


def flush(store, password_file: str, now: int = None, limit: int = 20, summarizer=None) -> Dict:
    """发送到期的通知。返回计数；逐封记录成功或失败原因，失败的按退避重试。

    summarizer(transfer) 返回 {"file_type", "facts"}（service.structure_summary）：给审批人的通知里带上文件的类型与
    结构摘要——只有“形状”，没有内容。没有传 summarizer 时邮件里只有文件名等基本信息。
    """
    import time
    now = int(time.time()) if now is None else now
    stats = {"sent": 0, "failed": 0, "skipped": 0}
    workflow = approval_workflow.definition(store)
    settings = workflow["email"]
    due = store.all("SELECT * FROM approval_notifications WHERE sent_at=0 AND next_attempt_at<=? AND next_attempt_at<>? "
                    "ORDER BY id LIMIT ?", (now, approval_workflow.NEVER, limit))
    if not due:
        return stats
    # 先逐条判断这封通知是否根本发不出。邮件未启用是管理员的配置：这些通知到此为止，不算问题，
    # 不进“未送到的邮件”（否则没开邮件的管理员会看到一整表“没送到”）。账号没有邮箱地址则是需要处理的事：
    # 如实记录原因。两者都不占重试次数，也不该被后面的口令问题连累。
    ready = []
    for row in due:
        # 收件地址以账号当前的邮箱为准（排队后才补上邮箱、或 SSO 登录才带回邮箱的通知仍然发得出去）。
        row = dict(row)
        row["email"] = (store.one("SELECT email FROM users WHERE username=?", (row["recipient"],)) or {}).get("email") or row["email"]
        if not settings["notify"]:
            _record(store, row, now, attempts=row["attempts"], error="", give_up=True)
            stats["skipped"] += 1
        elif not row["email"]:
            _record(store, row, now, attempts=row["attempts"], error="该账号没有邮箱地址", give_up=True)
            stats["skipped"] += 1
        else:
            ready.append(row)
    if not ready:
        return stats
    # 口令只在真的要发第一封时才读。文件缺失或权限不对：这一批发不出去，按退避重试，原因留在记录里。
    try:
        secret = _password(password_file)
    except (RuntimeError, OSError) as exc:
        for row in ready:
            _record(store, row, now, attempts=row["attempts"] + 1, error=str(exc))
        stats["failed"] += len(ready)
        return stats
    for row in ready:
        transfer = store.one("SELECT id, filename, uploader, size, created_at, purpose, media_type, classification, storage_path "
                             "FROM outbound_transfers WHERE id=?", (row["request_id"],))
        detail = {}
        if row["kind"] in ("pending", "reminder"):
            current = approval_workflow.request(store, row["request_id"]) or {}
            detail = {"level_name": current.get("level_name"), "current_level": current.get("current_level"),
                      "level_count": current.get("level_count"), "approvers": current.get("approvers") or [row["recipient"]]}
        else:
            transfer_row = store.one("SELECT approval_actor, approval_comment, approval_expires_at FROM outbound_transfers WHERE id=?",
                                     (row["request_id"],))
            detail = {"actor": (transfer_row or {}).get("approval_actor"), "comment": (transfer_row or {}).get("approval_comment")}
        if transfer and summarizer is not None and row["kind"] in ("pending", "reminder"):
            try:
                detail.update(summarizer(dict(transfer)))
            except Exception:
                pass                      # 摘要只是辅助证据：读不到文件就不写这一段，邮件照发
        try:
            subject, body = compose(settings, row["kind"], dict(transfer or {"id": row["request_id"], "filename": row["request_id"],
                                                                           "uploader": "", "size": 0, "created_at": 0}), detail)
            send(settings, secret, settings["sender"], row["email"], subject, body)
        except Exception as exc:
            attempts = row["attempts"] + 1
            give_up = attempts >= approval_workflow.MAX_DELIVERY_ATTEMPTS
            _record(store, row, now, attempts=attempts, error=f"{type(exc).__name__}: {exc}"[:300], give_up=give_up)
            stats["failed"] += 1
            continue
        _record(store, row, now, attempts=row["attempts"] + 1, sent=True)
        stats["sent"] += 1
    return stats


def _record(store, row, now: int, *, attempts: int, error: str = "", sent: bool = False, give_up: bool = False) -> None:
    """记录一次发送结果：成功记 sent_at；失败记原因并安排下一次尝试（最多六次，之后不再尝试）。"""
    delay = min(3600, 60 * 2 ** max(0, attempts - 1))
    store.execute(
        "UPDATE approval_notifications SET attempts=?, error=?, sent_at=?, next_attempt_at=? WHERE id=?",
        (attempts, error, now if sent else 0, approval_workflow.NEVER if (sent or give_up) else now + delay, row["id"]))
