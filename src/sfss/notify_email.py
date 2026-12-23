"""审批通知的邮件发送：经企业邮件服务器发出纯文本邮件。

邮件服务器的地址、端口、加密方式、账号和发件人由管理台配置（存在数据库里）；口令不进数据库，
只从主机上的私有文件读取（路径来自 SFSS_SMTP_PASSWORD_FILE，与其它秘密文件同一规则）。
队列、渠道选择与重试在 approval_notify.py；这里只有“把一封邮件发出去”。
"""
from __future__ import annotations

import smtplib
import ssl
import stat
from email.message import EmailMessage
from email.utils import formatdate

from . import approval_notice

FOOTER = "这是系统自动发出的通知，请勿直接回复。"
ENDPOINT_MARK = "smtp-endpoint: "      # 口令文件的第一行：这份口令是为哪一台邮件服务器设置的（主机:端口）


def endpoint(host, port) -> str:
    """口令文件里记的邮件服务器：主机不分大小写，端口是整数。"""
    return f"{str(host or '').strip().lower()}:{int(port or 0)}"


def password_file(host, port, secret: str) -> str:
    """口令文件的内容：第一行记邮件服务器，其后是口令。主机命令 smtp-password 写的就是这个格式。"""
    return f"{ENDPOINT_MARK}{endpoint(host, port)}\n{secret}\n"


def _password(path: str, host: str = "", port=0) -> str:
    """读取邮件口令文件：必须是只对属主可读的普通文件，第一行记着这份口令是为哪一台邮件服务器设置的。

    给出 host / port（管理台当前配置的邮件服务器）时，它必须是那一台：管理台可以改邮件服务器的地址，而主机上的
    口令只发给运维在设置口令时确认过的那一台——否则一个平台管理员把地址改成自己的服务器，就能拿到这个只属于
    主机的口令（2026-12 的安全审计）。只有口令的旧格式文件不再使用：在主机上重新执行 stack.sh smtp-password。
    """
    info = _stat(path)
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise RuntimeError("邮件口令文件的权限必须是 0400 或 0600")
    with open(path, "r", encoding="utf-8") as stream:
        first, _, rest = stream.read().partition("\n")
    if not first.startswith(ENDPOINT_MARK):
        raise RuntimeError("邮件口令文件是旧格式，没有记下它为哪台邮件服务器设置：在主机上重新执行 stack.sh smtp-password")
    recorded = first[len(ENDPOINT_MARK):].strip()
    if host and recorded != endpoint(host, port):
        raise RuntimeError(f"管理台里的邮件服务器（{host}:{port}）不是设置口令时确认的那一台（{recorded}），邮件没有发出；"
                           "要让口令发给新的服务器，在主机上重新执行 stack.sh smtp-password")
    secret = rest.strip()
    if not secret:
        raise RuntimeError("邮件口令文件是空的")
    return secret


def _stat(path: str):
    import os
    try:
        info = os.stat(path)
    except OSError as exc:
        raise RuntimeError("邮件口令文件不存在或不可读") from exc
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError("邮件口令文件不是普通文件")
    return info


_CONTEXT = None


def _tls_context():
    """TLS 上下文每个进程只建一次：加载系统证书库不便宜（机器负载高时更要花上几秒），不该在每封邮件前重做。"""
    global _CONTEXT
    if _CONTEXT is None:
        _CONTEXT = ssl.create_default_context()
        _CONTEXT.minimum_version = ssl.TLSVersion.TLSv1_2
    return _CONTEXT


def send(settings: Dict, secret: str, sender: str, recipient: str, subject: str, body: str, kind: str = "approval") -> None:
    """发送一封纯文本邮件。传输必须加密：starttls（587 等端口）或 ssl（465 等端口）。

    kind 是邮件类别，写进 X-SFSS-Notify 头：审批通知是 approval，存储空间提醒是 storage。
    """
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
        message["X-SFSS-Notify"] = kind
        message.set_content(body, subtype="plain", charset="utf-8")
        client.send_message(message)
    finally:
        try:
            client.quit()
        except Exception:
            pass


def format_bytes(count: int) -> str:
    """容量的人话写法（B、KB、MB、GB、TB，按 1024 进位）：存储空间提醒的邮件里用。"""
    value = float(max(0, int(count)))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":          # 到 TB 为止：更大的数也用 TB 显示
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024


def compose(settings: Dict, kind: str, transfer: Dict, detail: Dict) -> tuple:
    """邮件的主题与正文。detail 可带 decision_link（审批连接器处理页的一次性链接）：有的话收件人不必进门户就能处理。"""
    notice = approval_notice.build(kind, transfer, detail)
    lines = list(notice["lines"])
    if notice["decides"] and detail.get("decision_link"):
        lines += ["", f"批准或驳回请打开：{detail['decision_link']}", "链接只给收件人本人使用，批准或驳回一次后即失效。"]
    if settings.get("portal_url"):
        lines += ["", f"也可以登录处理：{settings['portal_url']}，打开「待我审批」。"]
    lines += ["", FOOTER]
    return f"【SFSS】{notice['title']}", "\n".join(lines)
