import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import threading
import time
import uuid
import logging
import ipaddress
import unicodedata
from typing import BinaryIO, Dict, Optional

from .config import Settings
from .db import MutationConflictError, Store
from . import access_policy
from . import labels
from . import approval_connector, approval_notify, approval_workflow, notify_email
from .jobs import JobQueue
from .payload_store import StorageError, StorageIntegrityError, build_payload_store
from .scanners import Scanner
from .types import (custom_signatures, detect_content,
                     extension_conflicts, parse_custom_types)
from .classifiers import OutboundClassifier
from .approvals import LocalApprovalProvider, WeComApprovalProvider
from .approval_connector import ApprovalConnector
from . import sensitive, structure


ALLOWED_TRANSITIONS = {
    "pending_scan": {"scanning", "expired"},
    "scanning": {"quarantined", "released", "rejected"},
    "quarantined": {"pending_scan", "expired"},
    "released": {"expired"},
    "rejected": {"expired"},
    "expired": set(),
}

OUTBOUND_TRANSITIONS = {
    "pending_scan": {"scanning", "expired"}, "scanning": {"quarantined", "classified"},
    "quarantined": {"pending_scan", "expired"}, "classified": {"pending_approval", "quarantined"},
    "pending_approval": {"approved", "approval_rejected", "expired"},
    "approved": {"released_to_green", "expired"}, "approval_rejected": {"expired"},
    "released_to_green": {"expired"}, "expired": set(),
}


class ScanCancelled(RuntimeError):
    """Cooperative cancel signal raised between scanner stages."""


class ServiceError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def duration_label(seconds: int) -> str:
    """时长的人话写法（天 / 小时 / 分钟 / 秒），后端统一生成后下发。"""
    seconds = int(seconds)
    if seconds >= 86400 and seconds % 86400 == 0: return f"{seconds // 86400} 天"
    if seconds >= 3600 and seconds % 3600 == 0: return f"{seconds // 3600} 小时"
    if seconds >= 60 and seconds % 60 == 0: return f"{seconds // 60} 分钟"
    return f"{seconds} 秒"


class SFSSService:
    def __init__(self, settings: Settings, store: Store, scanners, queue: JobQueue):
        self.settings, self.store, self.scanners, self.queue = settings, store, scanners, queue
        # 网络访问白名单以数据库记录为准（只能在主机上用命令写入，网页只读）；没有记录时回落到部署配置。
        # 启动时读取一次：修改后必须重启才生效，与网关配置的生效方式一致。
        self.access_policy = access_policy.effective(store, settings)
        self.management_source_cidrs = ",".join(self.access_policy["management_source_cidrs"])
        # 各区域网关最近一次心跳的时间（内存状态）：区域健康状态以此为准。
        self.gateway_seen = {}
        self.isolation = settings.data_dir / "objects" / "isolation"
        self.released = settings.data_dir / "objects" / "released"
        self.outbound_isolation = settings.data_dir / "outbound" / "isolation"
        self.outbound_released = settings.data_dir / "outbound" / "released-green"
        self.upload_staging = settings.data_dir / "uploads"
        # F5：载荷存储统一走 store 接口（local 默认 / s3 可选，按功能分桶）
        self.payload_store = build_payload_store(settings)
        self._custom_type_entries = None   # 缓存；为 None 时在下次检测时重新加载
        self.outbound_classifier = OutboundClassifier()
        self.last_maintenance_at = 0
        self.started_at = time.time()        # 本次启动的时刻：之后保存的封存配置都还没有生效（要停服、重新封存、启动）
        self.last_maintenance_error = ""
        self._upload_session_lock = threading.Lock()
        self._upload_locks = {}
        self._accepted_security_artifacts = {}
        private_directories = [settings.data_dir, self.upload_staging]
        if self.workflow_enabled("inbound"):
            private_directories.extend((settings.data_dir / "objects", self.isolation, self.released))
        if self.workflow_enabled("outbound"):
            private_directories.extend((settings.data_dir / "outbound", self.outbound_isolation,
                                        self.outbound_released))
        for directory in private_directories:
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            directory.chmod(0o700)
        if settings.environment == "production":
            configured = {}
            if settings.approval_relay_ca_sha256:
                configured["approval-relay-ca"] = settings.approval_relay_ca_file
            if settings.approval_relay_client_cert_sha256:
                configured["approval-relay-client-cert"] = settings.approval_relay_client_cert
            if settings.clamav_config_file:
                configured["clamav-policy"] = settings.clamav_config_file
            for scanner in scanners:
                if scanner.name == "yara":
                    configured[f"yara:{scanner.rules_path}"] = scanner.rules_path
            for label, path in configured.items():
                self._accepted_security_artifacts[label] = (str(Path(path)), self._artifact_identity(path))

    def workflow_enabled(self, direction: str) -> bool:
        return self.settings.deployment_mode in {"combined", "bidirectional", direction}

    def require_workflow(self, direction: str):
        if direction not in {"inbound", "outbound"} or not self.workflow_enabled(direction):
            raise ServiceError(404, f"{direction} workflow is not deployed on this system")

    @staticmethod
    def _artifact_identity(path):
        metadata = os.lstat(path)
        if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode): raise OSError
        return (metadata.st_dev, metadata.st_ino, metadata.st_size,
                metadata.st_mtime_ns, metadata.st_ctime_ns)

    def security_artifact_errors(self):
        if self.settings.environment != "production": return []
        errors = []
        current = {}
        if self.settings.approval_relay_ca_sha256:
            current["approval-relay-ca"] = self.settings.approval_relay_ca_file
        if self.settings.approval_relay_client_cert_sha256:
            current["approval-relay-client-cert"] = self.settings.approval_relay_client_cert
        if self.settings.clamav_config_file:
            current["clamav-policy"] = self.settings.clamav_config_file
        for scanner in self.scanners:
            if scanner.name == "yara": current[f"yara:{scanner.rules_path}"] = scanner.rules_path
        observed = {}
        for label, path in current.items():
            try: observed[label] = (str(Path(path)), self._artifact_identity(path))
            except OSError: errors.append(f"accepted {label} artifact is unavailable or unsafe")
        if observed != self._accepted_security_artifacts:
            errors.append("accepted security artifact identity drifted")
        return errors

    SEALED_CHANGE_ACTIONS = ("admin.config.update", "admin.content_types.update", "admin.storage_config.update")

    def runtime_acceptance_problems(self) -> list:
        """生产模式下必须让数据面停下来的运行时问题：[(类别, 说明)]。

        类别有四种：fingerprint（封存配置改过，还没停服重新封存）、scanner_policy（病毒扫描的文件数上限待应用）、
        secret（运行时秘密文件的校验没过）、artifact（受信的运行时文件变了）。前两类靠停服 → 重新封存 → 启动解决，
        后两类要主机运维排查——管理台顶部的提示按类别给出不同的说法。
        """
        if self.settings.environment != "production":
            return []
        problems = [("secret", error) for error in self.settings.runtime_secret_errors()]
        fingerprint = self.settings.configuration_fingerprint(self.settings.sealed_configuration(self.store))
        if fingerprint != self.settings.expected_config_sha256:
            problems.append(("fingerprint", "effective configuration fingerprint drifted"))
        problems.extend(("artifact", error) for error in self.security_artifact_errors())
        from .scanner_policy import pending_policy_errors
        problems.extend(("scanner_policy", error) for error in pending_policy_errors(self.settings, self.store))
        return problems

    def runtime_acceptance_errors(self):
        """Return production runtime drift that must stop data-plane progress."""
        return [detail for _kind, detail in self.runtime_acceptance_problems()]

    def configuration_state(self) -> Dict:
        """运行时配置是不是处于“已接受”的状态；不是时列出原因，以及本次启动以来管理台做过的封存配置修改。

        /v1/me 把它下发给平台管理员：管理台顶部据此显示持续的提示，写明要在服务器上停服 → 重新封存 → 启动。
        保存之后的几分钟提示会消失、页面上再没有别的说明，运维直到用户报告传不了文件才发现还没生效。
        """
        problems = self.runtime_acceptance_problems()
        changes = []
        if problems:
            changes = [{"action": row["action"], "actor": row["actor"], "timestamp": row["timestamp"]} for row in self.store.all(
                "SELECT action, actor, timestamp FROM audit_events WHERE action IN (?,?,?) AND timestamp>=? "
                "ORDER BY id DESC LIMIT 5", (*self.SEALED_CHANGE_ACTIONS, int(self.started_at)))]
        return {"accepted": not problems, "started_at": int(self.started_at),
                "reasons": [{"kind": kind, "detail": detail} for kind, detail in problems], "changes": changes}

    def require_runtime_acceptance(self):
        if self.runtime_acceptance_errors():
            raise ServiceError(503, "production runtime configuration is not in the accepted state")

    def _upload_lock(self, upload_id: str):
        with self._upload_session_lock:
            return self._upload_locks.setdefault(upload_id, threading.RLock())

    def _forget_upload_lock(self, upload_id: str):
        with self._upload_session_lock:
            self._upload_locks.pop(upload_id, None)

    @staticmethod
    def _valid_filename(filename: str) -> bool:
        # 结尾的圆点不收：Windows 会把它去掉，“invoice.pdf.” 就成了一个没有扩展名的 PDF，按扩展名的冲突检查被绕过。
        if not filename or filename != filename.strip() or filename in {".", ".."} or filename.endswith("."):
            return False
        try:
            if len(filename.encode("utf-8")) > 255: return False
        except UnicodeEncodeError:
            return False
        if unicodedata.normalize("NFC", filename) != filename:
            return False
        forbidden = set('/\\<>:"|?*')
        bidi_controls = {chr(value) for value in (*range(0x202A, 0x202F), *range(0x2066, 0x206A))}
        return not any(character in forbidden or character in bidi_controls or
                       unicodedata.category(character) in {"Cc", "Cf", "Cs"}
                       for character in filename)

    def storage_status(self) -> Dict[str, int]:
        usage = shutil.disk_usage(self.settings.data_dir)
        reserve = int(self.store.get_config("min_free_bytes", str(self.settings.min_free_bytes)))
        return {"total_bytes": usage.total, "used_bytes": usage.used, "free_bytes": usage.free,
                "reserve_bytes": reserve, "available_bytes": max(0, usage.free - reserve)}

    STORAGE_ALERT_DEFAULT_PERCENT = 80
    STORAGE_ALERT_REPEAT_SECONDS = 24 * 3600
    STORAGE_ALERT_ACTIONS = ("storage.alert_raised", "storage.alert_reminded", "storage.alert_cleared")

    def storage_alert_percent(self) -> int:
        """占用提醒阈值（百分比，1 到 99）：平台管理员在「存储管理」里设置，保存即生效（不计入配置指纹）。"""
        try:
            value = int(self.store.get_config("storage_alert_percent", str(self.STORAGE_ALERT_DEFAULT_PERCENT)))
        except (TypeError, ValueError):
            value = self.STORAGE_ALERT_DEFAULT_PERCENT
        return value if 1 <= value <= 99 else self.STORAGE_ALERT_DEFAULT_PERCENT

    def storage_space(self) -> Dict:
        """磁盘空间与占用比例（存储管理页、/v1/me 的提醒横幅和指标接口用）。

        比例按“总容量 − 安全余量”算：到 100% 时空余正好等于安全余量，上传开始被拒。按整块盘算的话，安全余量大时
        占满整块盘的一半多上传就已经被拒，提醒阈值永远到不了。已占用 = 总容量 − 空余，包括文件、数据库、日志，
        以及文件系统自己保留、服务账号用不了的那部分。
        """
        status = self.storage_status()
        capacity = max(0, status["total_bytes"] - status["reserve_bytes"])
        consumed = max(0, status["total_bytes"] - status["free_bytes"])
        percent = min(100, 100 * consumed // capacity) if capacity else 100
        threshold = self.storage_alert_percent()
        return {**status, "capacity_bytes": capacity, "consumed_bytes": consumed,
                "used_percent": int(percent), "alert_percent": threshold, "alert": percent >= threshold}

    def storage_alert_check(self, now: int) -> Dict[str, int]:
        """存储空间提醒，后台维护任务每轮调用一次。

        占用达到阈值：记审计，并给带邮箱地址的平台管理员发邮件；一直高于阈值时每天再提醒一次；回落到阈值以下时记一条
        解除。当前处在哪种状态直接从审计日志里最近的一条提醒事件读出来，不另存。邮件发不发得出去不影响这里的状态：
        原因留在审计详情里。
        """
        space = self.storage_space()
        percent, threshold = space["used_percent"], space["alert_percent"]
        # 上一条提醒事件说明现在处在哪种状态；再次提醒的间隔按事件详情里的检查时刻算（只用传入的时间，不读时钟）。
        last = self.store.one("SELECT action, details FROM audit_events WHERE action IN (?,?,?) ORDER BY id DESC LIMIT 1",
                              self.STORAGE_ALERT_ACTIONS)
        if space["alert"]:
            if not last or last["action"] == "storage.alert_cleared":
                action = "storage.alert_raised"
            elif now - int(json.loads(last["details"]).get("checked_at", now)) >= self.STORAGE_ALERT_REPEAT_SECONDS:
                action = "storage.alert_reminded"
            else:
                return {}
        elif last and last["action"] != "storage.alert_cleared":
            self.store.audit(request_id=f"storage-alert-cleared-{now}", actor="system", action="storage.alert_cleared",
                             object_id=None, outcome="success", source_zone="maintenance", remote_addr="local",
                             details={"used_percent": percent, "alert_percent": threshold, "checked_at": now})
            return {"storage_alert_cleared": 1}
        else:
            return {}
        mail = self._storage_alert_mail(space)
        self.store.audit(request_id=f"storage-alert-{action.rsplit('.', 1)[-1]}-{now}", actor="system", action=action,
                         object_id=None, outcome="success", source_zone="maintenance", remote_addr="local",
                         details={"used_percent": percent, "alert_percent": threshold, "checked_at": now,
                                  "total_bytes": space["total_bytes"], "consumed_bytes": space["consumed_bytes"],
                                  "free_bytes": space["free_bytes"], "reserve_bytes": space["reserve_bytes"],
                                  "available_bytes": space["available_bytes"], "mail": mail})
        return {"storage_alert_raised": int(action == "storage.alert_raised"),
                "storage_alert_reminded": int(action == "storage.alert_reminded"),
                "storage_alert_mail_sent": len(mail.get("sent") or []),
                "storage_alert_mail_failed": len(mail.get("failed") or [])}

    def _storage_alert_mail(self, space: Dict) -> Dict:
        """给带邮箱地址的平台管理员发存储空间提醒。

        邮件服务器沿用「审批流程」页的设置：那里没有启用邮件通知时不发，如实记下原因（提醒横幅和审计记录不受影响）。
        发不出去不抛出：失败原因写进返回值，由调用方记入审计详情。
        """
        from . import approval_workflow, notify_email
        try:
            email = approval_workflow.definition(self.store, self.settings.zone_registry)["email"]
            if not email["notify"] or not email["host"]:
                return {"skipped": "邮件通知未启用"}
            recipients = [row["email"] for row in self.store.all(
                "SELECT email FROM users WHERE global_admin=1 AND enabled=1 AND principal_type='human' AND email!='' "
                "ORDER BY username")]
            if not recipients:
                return {"skipped": "没有带邮箱地址的平台管理员"}
            secret = notify_email._password(self.settings.smtp_password_file, email["host"], email["port"])
            percent, threshold = space["used_percent"], space["alert_percent"]
            subject = f"【SFSS】存储空间提醒：已占用 {percent}%（提醒阈值 {threshold}%）"
            body = "\n".join([
                "存放文件的磁盘空间已达到提醒阈值。",
                "",
                f"占用比例：{percent}%（提醒阈值 {threshold}%）。这个比例按“总容量 − 安全余量”计算，到 100% 时上传会被拒绝。",
                f"总容量 {notify_email.format_bytes(space['total_bytes'])}，已占用 {notify_email.format_bytes(space['consumed_bytes'])}，"
                f"空余 {notify_email.format_bytes(space['free_bytes'])}，其中安全余量 {notify_email.format_bytes(space['reserve_bytes'])}，"
                f"还能放 {notify_email.format_bytes(space['available_bytes'])}。",
                "",
                "请及时处理：清理不再需要的文件，或扩大存储空间。明细见管理台「存储管理」。",
                "",
                notify_email.FOOTER])
            sent, failed = [], []
            for recipient in recipients:
                try:
                    notify_email.send(email, secret, email["sender"], recipient, subject, body, kind="storage")
                    sent.append(recipient)
                except Exception as exc:
                    failed.append(f"{recipient}: {type(exc).__name__}: {exc}"[:200])
            return {"sent": sent, "failed": failed}
        except Exception as exc:  # 口令文件、邮件设置自身的问题
            return {"error": f"{type(exc).__name__}: {exc}"[:300]}

    def custom_content_types(self):
        """当前生效的自定义内容类型清单（admin API 管理，DB 持久化，带缓存）。"""
        if self._custom_type_entries is None:
            raw = self.store.get_config("custom_content_types", "[]")
            self._custom_type_entries = parse_custom_types(raw)  # 坏数据 fail-closed（抛错）
        return self._custom_type_entries

    def set_custom_content_types(self, entries, actor: str):
        self.store.set_config("custom_content_types", json.dumps(entries, ensure_ascii=False), actor)
        self._custom_type_entries = list(entries)

    def _detect(self, prefix: bytes):
        """带上自定义类型的完整内容检测。"""
        entries = self.custom_content_types()
        detected = detect_content(prefix, custom_signatures(entries))
        extra_ext = {e["extension"]: e["media_type"] for e in entries if e["extension"]}
        return detected, extra_ext

    def require_storage_capacity(self, required_bytes: int):
        status = self.storage_status()
        if required_bytes < 0 or status["free_bytes"] - required_bytes < status["reserve_bytes"]:
            raise ServiceError(507, "insufficient storage capacity while preserving the safety reserve")

    def _require_active_user(self, actor: str):
        row = self.store.one("SELECT enabled FROM users WHERE username=?", (actor,))
        if not row or not row["enabled"]:
            raise ServiceError(403, "account is disabled or unknown")

    MAX_PURPOSE_LENGTH = 500

    @staticmethod
    def _validated_purpose(direction: str, purpose) -> str:
        """Outbound transfers carry a free-text business justification that the
        approver must see before deciding; inbound uploads have none."""
        text = "" if purpose is None else str(purpose).strip()
        if not text: return ""
        if direction != "outbound":
            raise ServiceError(400, "purpose is only accepted for outbound transfers")
        if len(text) > SFSSService.MAX_PURPOSE_LENGTH:
            raise ServiceError(400, "purpose must not exceed 500 characters")
        if any(ord(ch) < 0x20 and ch not in "\t" for ch in text):
            raise ServiceError(400, "purpose must not contain control characters")
        return text

    def create_upload_session(self, direction: str, filename: str, total_size: int,
                              actor: str, expected_sha256: Optional[str] = None,
                              purpose: Optional[str] = None, audit=None, supersedes: Optional[str] = None) -> Dict:
        self.require_workflow(direction)
        self._require_active_user(actor)
        if direction == "outbound" and not self.outbound_policy()["enabled"]:
            raise ServiceError(403, "outbound transfer is disabled by platform policy")
        if direction not in {"inbound", "outbound"}:
            raise ServiceError(400, "invalid upload direction")
        if not self._valid_filename(filename):
            raise ServiceError(400, "invalid filename")
        justification = self._validated_purpose(direction, purpose)
        if direction == "outbound" and supersedes:
            # 驳回后修改重提：只能重新提交本人的、被驳回的申请，且原文件必须还在。
            try: approval_workflow.resubmittable(self.store, str(supersedes), actor)
            except approval_workflow.WorkflowError as exc: raise ServiceError(409, exc.errors[0]) from exc
        maximum = int(self.store.get_config("max_upload_bytes", str(self.settings.max_upload_bytes)))
        if total_size <= 0 or total_size > maximum:
            raise ServiceError(413, "invalid or excessive file size")
        expected = (expected_sha256 or "").lower().strip() or None
        if expected and (len(expected) != 64 or any(ch not in "0123456789abcdef" for ch in expected)):
            raise ServiceError(400, "expected_sha256 must be a hexadecimal SHA-256 digest")
        configured_chunk = int(self.store.get_config("multipart_chunk_bytes", str(self.settings.multipart_chunk_bytes)))
        session_ttl = int(self.store.get_config("upload_session_ttl_seconds", str(self.settings.upload_session_ttl_seconds)))
        chunk_size = min(max(1024 * 1024, configured_chunk), 128 * 1024 * 1024)
        upload_id = str(uuid.uuid4()); now = int(time.time())
        target = self.upload_staging / upload_id
        with self._upload_session_lock:
            active_limit = int(self.store.get_config(
                "max_active_uploads_per_user", str(self.settings.max_active_uploads_per_user)))
            active = self.store.one(
                "SELECT COUNT(*) AS value FROM upload_sessions WHERE actor=? AND state IN ('uploading','completing')",
                (actor,),
            )["value"]
            if active >= active_limit:
                raise ServiceError(429, "too many active upload sessions for this user")
            staged_limit = int(self.store.get_config(
                "max_staged_bytes_per_user", str(self.settings.max_staged_bytes_per_user)))
            reserved = self.store.one(
                "SELECT COALESCE(SUM(total_size),0) AS value FROM upload_sessions "
                "WHERE actor=? AND state IN ('uploading','completing')", (actor,),
            )["value"]
            if reserved + total_size > staged_limit:
                raise ServiceError(429, "user upload staging reservation is exhausted")
            received = self.store.one(
                "SELECT COALESCE(SUM(p.size),0) AS value FROM upload_parts p JOIN upload_sessions s "
                "ON s.id=p.upload_id WHERE s.state IN ('uploading','completing')"
            )["value"]
            all_reserved = self.store.one(
                "SELECT COALESCE(SUM(total_size),0) AS value FROM upload_sessions "
                "WHERE state IN ('uploading','completing')"
            )["value"]
            # Worst case: all remaining parts arrive and every active upload is
            # assembled concurrently before its parts are removed.
            self.require_storage_capacity((2 * all_reserved - received) + 2 * total_size)
            target.mkdir(mode=0o700)
            try:
                statement = (
                    "INSERT INTO upload_sessions(id,actor,direction,filename,total_size,chunk_size,expected_sha256,purpose,state,created_at,updated_at,expires_at,supersedes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (upload_id, actor, direction, filename, total_size, chunk_size, expected,
                     justification, "uploading", now, now, now + max(300, session_ttl),
                     str(supersedes) if direction == "outbound" and supersedes else None),
                )
                audited = (dict(audit) if audit is not None else {
                    "request_id":f"upload-session-created-{upload_id}", "actor":actor,
                    "action":"upload.session.create", "object_id":upload_id,
                    "outcome":"success", "source_zone":direction, "remote_addr":"local", "details":{}})
                audited["object_id"] = upload_id
                details = dict(audited.get("details") or {})
                details.update({"upload_id":upload_id, "direction":direction,
                                "filename":filename, "size":total_size})
                if justification: details["purpose"] = justification
                audited["details"] = details
                self.store.transaction_audited((statement,), audit=audited)
            except Exception:
                shutil.rmtree(target, ignore_errors=True); raise
        return self.get_upload_session(upload_id, actor)

    def get_upload_session(self, upload_id: str, actor: str) -> Dict:
        session = self.store.one("SELECT * FROM upload_sessions WHERE id=?", (upload_id,))
        if not session:
            raise ServiceError(404, "upload session not found")
        if session["actor"] != actor and not self.store.is_global_admin(actor):
            raise ServiceError(403, "upload session permission denied")
        if not self.store.is_global_admin(actor):
            self._require_active_user(actor)
        parts = self.store.all(
            "SELECT part_number,offset,size,sha256,completed_at FROM upload_parts WHERE upload_id=? ORDER BY part_number",
            (upload_id,),
        )
        session["parts"] = parts
        session["received_bytes"] = sum(part["size"] for part in parts)
        session["part_count"] = (session["total_size"] + session["chunk_size"] - 1) // session["chunk_size"]
        return session

    def require_upload_session_write(self, session: Dict, actor: str):
        self.require_workflow(session["direction"])
        self._require_active_user(actor)
        if session["actor"] != actor:
            raise ServiceError(403, "only the upload owner can write this session")
        if session["direction"] == "outbound" and not self.outbound_policy()["enabled"]:
            raise ServiceError(403, "outbound transfer is disabled by platform policy")

    def put_upload_part(self, upload_id: str, part_number: int, stream: BinaryIO, size: int,
                        claimed_sha256: str, actor: str, audit=None) -> Dict:
        session = self.get_upload_session(upload_id, actor)
        self.require_upload_session_write(session, actor)
        if session["state"] != "uploading" or session["expires_at"] <= int(time.time()):
            raise ServiceError(409, "upload session is not writable")
        if part_number < 1 or part_number > session["part_count"]:
            raise ServiceError(400, "invalid part number")
        offset = (part_number - 1) * session["chunk_size"]
        expected_size = min(session["chunk_size"], session["total_size"] - offset)
        if size != expected_size:
            raise ServiceError(400, "part size does not match the upload plan")
        self.require_storage_capacity(size)
        claimed = claimed_sha256.lower().strip()
        if len(claimed) != 64 or any(ch not in "0123456789abcdef" for ch in claimed):
            raise ServiceError(400, "valid X-Part-SHA256 header required")
        directory = self.upload_staging / upload_id
        target = directory / f"part-{part_number:08d}"
        temporary = directory / f".part-{part_number:08d}-{uuid.uuid4().hex}.tmp"
        digest = hashlib.sha256(); written = 0
        try:
            with temporary.open("xb") as output:
                while written < size:
                    block = stream.read(min(1024 * 1024, size - written))
                    if not block: break
                    written += len(block); digest.update(block); output.write(block)
            try: temporary.chmod(0o600)
            except FileNotFoundError as exc:
                raise ServiceError(409, "upload session changed while receiving the part") from exc
            if written != size:
                raise ServiceError(400, "request body shorter than Content-Length")
            actual = digest.hexdigest()
            if actual != claimed:
                raise ServiceError(422, "part SHA-256 mismatch")
            with self._upload_lock(upload_id):
                current = self.get_upload_session(upload_id, actor)
                self.require_upload_session_write(current, actor)
                if current["state"] != "uploading" or current["expires_at"] <= int(time.time()):
                    raise ServiceError(409, "upload session changed while receiving the part")
                os.replace(str(temporary), str(target))
                now = int(time.time())
                statements = (
                    ("INSERT INTO upload_parts(upload_id,part_number,offset,size,sha256,storage_path,completed_at) VALUES(?,?,?,?,?,?,?) "
                     "ON CONFLICT(upload_id,part_number) DO UPDATE SET offset=excluded.offset,size=excluded.size,sha256=excluded.sha256,storage_path=excluded.storage_path,completed_at=excluded.completed_at",
                     (upload_id, part_number, offset, size, actual, str(target), now)),
                    ("UPDATE upload_sessions SET updated_at=? WHERE id=? AND state='uploading'",
                     (now, upload_id)),
                )
                audited = (dict(audit) if audit is not None else {
                    "request_id":f"upload-part-{upload_id}-{part_number}", "actor":actor,
                    "action":"upload.part.complete",
                    "object_id":upload_id, "outcome":"success", "source_zone":current["direction"],
                    "remote_addr":"local", "details":{}})
                details = dict(audited.get("details") or {})
                details.update({"upload_id":upload_id, "part_number":part_number,
                                "offset":offset, "size":size, "sha256":actual})
                audited["details"] = details
                try:
                    self.store.transaction_audited(
                        statements, audit=audited, required_rows={1:1})
                except MutationConflictError as exc:
                    raise ServiceError(409, "upload session changed during part commit") from exc
        finally:
            if temporary.exists(): temporary.unlink()
        return {"part_number": part_number, "offset": offset, "size": size, "sha256": claimed}

    def cancel_upload_session(self, upload_id: str, actor: str):
        with self._upload_lock(upload_id):
            return self._cancel_upload_session_locked(upload_id, actor)

    def _cancel_upload_session_locked(self, upload_id: str, actor: str):
        session = self.get_upload_session(upload_id, actor)
        if session["state"] == "cancelled": return
        if session["state"] != "uploading": raise ServiceError(409, "only an active upload can be cancelled")
        try:
            self.store.execute_audited(
                "UPDATE upload_sessions SET state='cancelled',updated_at=? WHERE id=? AND state='uploading'",
                (int(time.time()), upload_id), error="upload session changed concurrently",
                audit={"request_id":f"upload-cancelled-{upload_id}", "actor":actor,
                       "action":"upload.session.cancelled",
                       "object_id":session.get("object_id"), "outcome":"success",
                       "source_zone":session["direction"], "remote_addr":"local",
                       "details":{"upload_id":upload_id, "direction":session["direction"]}})
        except RuntimeError as exc:
            raise ServiceError(409, str(exc)) from exc
        shutil.rmtree(self.upload_staging / upload_id, ignore_errors=True)
        self.store.execute("DELETE FROM upload_parts WHERE upload_id=?", (upload_id,))
        self._forget_upload_lock(upload_id)

    def complete_upload_session(self, upload_id: str, actor: str) -> Dict:
        with self._upload_lock(upload_id):
            return self._complete_upload_session_locked(upload_id, actor)

    def _complete_upload_session_locked(self, upload_id: str, actor: str) -> Dict:
        session = self.get_upload_session(upload_id, actor)
        if session["state"] == "completed" and session["object_id"]:
            return self.get_object(session["object_id"]) if session["direction"] == "inbound" else self.get_outbound(session["object_id"])
        recovered = self._registered_upload_record(session)
        if recovered:
            self._finalize_upload_session(session, recovered["id"])
            if recovered["state"] == "pending_scan":
                self.queue.submit(self.scan_object if session["direction"] == "inbound" else self.scan_outbound,
                                  recovered["id"])
            return (self.get_object(recovered["id"]) if session["direction"] == "inbound"
                    else self.get_outbound(recovered["id"]))
        if session["state"] != "uploading":
            raise ServiceError(409, "upload session cannot be completed")
        self.require_upload_session_write(session, actor)
        if len(session["parts"]) != session["part_count"] or session["received_bytes"] != session["total_size"]:
            raise ServiceError(409, "upload is incomplete")
        self.require_storage_capacity(session["total_size"])
        planned_object_id = session.get("object_id") or str(uuid.uuid4())
        if self.store.execute(
                "UPDATE upload_sessions SET state='completing',object_id=?,updated_at=? "
                "WHERE id=? AND state='uploading'",
                (planned_object_id, int(time.time()), upload_id)) != 1:
            raise ServiceError(409, "upload completion is already in progress")
        session["object_id"] = planned_object_id
        assembled = self.upload_staging / upload_id / "assembled.tmp"
        digest = hashlib.sha256(); prefix = b""; written = 0
        try:
            with assembled.open("xb") as output:
                for part in session["parts"]:
                    source = self.upload_staging / upload_id / f"part-{part['part_number']:08d}"
                    with source.open("rb") as input_stream:
                        while True:
                            block = input_stream.read(1024 * 1024)
                            if not block: break
                            written += len(block); digest.update(block)
                            if len(prefix) < 8192: prefix += block[:8192 - len(prefix)]
                            output.write(block)
            assembled.chmod(0o600)
            actual = digest.hexdigest()
            if written != session["total_size"] or (session["expected_sha256"] and actual != session["expected_sha256"]):
                raise ServiceError(422, "completed file SHA-256 mismatch")
            record = self._register_assembled_upload(session, assembled, actual, prefix)
            self._finalize_upload_session(session, record["id"])
            self.queue.submit(self.scan_object if session["direction"] == "inbound" else self.scan_outbound,
                              record["id"])
            return (self.get_object(record["id"]) if session["direction"] == "inbound"
                    else self.get_outbound(record["id"]))
        except Exception:
            self.store.execute("UPDATE upload_sessions SET state='uploading',updated_at=? WHERE id=? AND state='completing'",
                               (int(time.time()), upload_id))
            raise
        finally:
            if assembled.exists(): assembled.unlink()

    def _registered_upload_record(self, session: Dict):
        object_id = session.get("object_id")
        if not object_id: return None
        table = "objects" if session["direction"] == "inbound" else "outbound_transfers"
        return self.store.one(f"SELECT * FROM {table} WHERE id=?", (object_id,))

    def _finalize_upload_session(self, session: Dict, object_id: str):
        self.store.execute_audited(
            "UPDATE upload_sessions SET state='completed',object_id=?,updated_at=? "
            "WHERE id=? AND state IN ('uploading','completing','completed')",
            (object_id, int(time.time()), session["id"]),
            error="upload session could not be finalized",
            audit={"request_id":f"upload-completed-{session['id']}", "actor":"system",
                   "action":"upload.session.completed",
                   "object_id":object_id, "outcome":"success", "source_zone":"isolation",
                   "remote_addr":"local", "details":{"upload_id":session["id"],
                   "direction":session["direction"]}})
        shutil.rmtree(self.upload_staging / session["id"], ignore_errors=True)
        self.store.execute("DELETE FROM upload_parts WHERE upload_id=?", (session["id"],))
        self._forget_upload_lock(session["id"])

    def _register_assembled_upload(self, session: Dict, assembled: Path, sha256: str, prefix: bytes) -> Dict:
        self.require_workflow(session["direction"])
        detected, extra_ext = self._detect(prefix); conflict = extension_conflicts(session["filename"], detected, extra_ext)
        object_id = session.get("object_id")
        if not object_id: raise RuntimeError("upload session has no planned object identity")
        now = int(time.time())
        if session["direction"] == "inbound":
            if self._s3:
                with assembled.open("rb") as payload_stream:
                    target = self.payload_store.put(payload_stream, session["total_size"],
                                                    "inbound-isolation", self._payload_key(object_id))
                assembled.unlink(missing_ok=True)
            else:
                target_dir = self.isolation / object_id; target_dir.mkdir(mode=0o700); target = target_dir / "payload"
                os.replace(str(assembled), str(target))
            try:
                self.store.transaction_audited(((
                    "INSERT INTO objects(id,uploader,filename,size,sha256,media_type,type_known,type_conflict,state,storage_path,created_at,updated_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (object_id, session["actor"], session["filename"], session["total_size"], sha256,
                     detected.media_type, int(detected.known), int(conflict), "pending_scan", str(target), now, now,
                     now + int(self.store.get_config("retention_seconds", str(self.settings.retention_seconds)))),
                ),), audit={"request_id":f"object-registered-{object_id}", "actor":session["actor"],
                            "action":"object.registered",
                            "object_id":object_id, "outcome":"success", "source_zone":"isolation",
                            "remote_addr":"local", "details":{"upload_id":session["id"],
                            "sha256":sha256, "size":session["total_size"],
                            "media_type":detected.media_type, "type_conflict":bool(conflict)}})
            except Exception:
                shutil.rmtree(target_dir, ignore_errors=True); raise
            return self.get_object(object_id)
        policy = self.outbound_policy()
        if not policy["enabled"]: raise ServiceError(403, "outbound transfer is disabled by platform policy")
        if self._s3:
            with assembled.open("rb") as payload_stream:
                target = self.payload_store.put(payload_stream, session["total_size"],
                                                "outbound-isolation", self._payload_key(object_id))
            assembled.unlink(missing_ok=True)
        else:
            target_dir = self.outbound_isolation / object_id; target_dir.mkdir(mode=0o700); target = target_dir / "payload"
            os.replace(str(assembled), str(target))
        retention = now + int(self.store.get_config("retention_seconds", str(self.settings.retention_seconds)))
        try:
            self.store.transaction_audited(((
                "INSERT INTO outbound_transfers(id,uploader,filename,size,sha256,media_type,type_known,type_conflict,state,storage_path,approval_provider,retention_expires_at,created_at,updated_at,purpose) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (object_id, session["actor"], session["filename"], session["total_size"], sha256,
                 detected.media_type, int(detected.known), int(conflict), "pending_scan", str(target), policy["approval_provider"], retention, now, now,
                 session.get("purpose") or ""),
            ),), audit={"request_id":f"outbound-registered-{object_id}", "actor":session["actor"],
                        "action":"outbound.registered",
                        "object_id":object_id, "outcome":"success", "source_zone":"isolation",
                        "remote_addr":"local", "details":{"upload_id":session["id"],
                        "sha256":sha256, "size":session["total_size"],
                        "media_type":detected.media_type, "type_conflict":bool(conflict),
                        "purpose":session.get("purpose") or ""}})
        except Exception:
            shutil.rmtree(target_dir, ignore_errors=True); raise
        if session.get("supersedes"):
            approval_workflow.link(self.store, object_id, session["supersedes"])
        return self.get_outbound(object_id)

    def outbound_policy(self) -> Dict:
        self.require_workflow("outbound")
        row = self.store.one("SELECT * FROM outbound_policy WHERE id=1")
        return row or {"enabled": 0,
                       "allowed_classifications": '["GDS","FPGA_BITFILE","GENERAL"]',
                       "approval_provider": "local", "approval_timeout_hours": 72,
                       "download_ttl_hours": 168, "updated_at": 0, "updated_by": "system"}

    def network_policy(self) -> Dict:
        row = self.store.one("SELECT * FROM network_policy WHERE id=1")
        return row or {"inbound_upload_cidrs": '["127.0.0.1/32","::1/128"]',
                       "outbound_upload_cidrs": '["127.0.0.1/32","::1/128"]',
                       "updated_at": 0, "updated_by": "system"}

    @staticmethod
    def normalize_cidrs(values) -> list:
        if not isinstance(values, list) or not values or len(values) > 100:
            raise ServiceError(400, "IP allowlist must contain 1 to 100 entries")
        normalized = []
        for value in values:
            try:
                text = str(value).strip()
                if not text: raise ValueError
                network = ipaddress.ip_network(text if "/" in text else text + ("/128" if ":" in text else "/32"), strict=False)
                canonical = str(network)
            except ValueError as exc:
                raise ServiceError(400, f"invalid IP network: {value}") from exc
            if canonical not in normalized: normalized.append(canonical)
        return normalized

    def set_network_policy(self, data: Dict, actor: str, audit=None) -> Dict:
        if not self.store.is_global_admin(actor):
            raise ServiceError(403, "platform administrator required")
        current = self.network_policy()
        inbound = (self.normalize_cidrs(data.get("inbound_upload_cidrs"))
                   if self.workflow_enabled("inbound") else json.loads(current["inbound_upload_cidrs"]))
        outbound = (self.normalize_cidrs(data.get("outbound_upload_cidrs"))
                    if self.workflow_enabled("outbound") else json.loads(current["outbound_upload_cidrs"]))
        now = int(time.time())
        statement = ("""INSERT INTO network_policy(id,inbound_upload_cidrs,outbound_upload_cidrs,updated_at,updated_by)
          VALUES(1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET inbound_upload_cidrs=excluded.inbound_upload_cidrs,outbound_upload_cidrs=excluded.outbound_upload_cidrs,updated_at=excluded.updated_at,updated_by=excluded.updated_by""",
          (json.dumps(inbound), json.dumps(outbound), now, actor))
        if audit is None: self.store.transaction((statement,))
        else:
            audited = dict(audit); details = dict(audited.get("details") or {})
            details.update({"inbound_upload_cidrs":inbound, "outbound_upload_cidrs":outbound})
            audited["details"] = details
            self.store.transaction_audited((statement,), audit=audited)
        return self.network_policy()

    def require_source_ip(self, direction: str, source_ip: str):
        self.require_workflow(direction)
        key = "inbound_upload_cidrs" if direction == "inbound" else "outbound_upload_cidrs"
        policy = self.network_policy()
        try: address = ipaddress.ip_address(source_ip)
        except ValueError as exc: raise ServiceError(403, "unrecognized source IP") from exc
        networks = [ipaddress.ip_network(value, strict=False) for value in json.loads(policy[key])]
        if not any(address.version == network.version and address in network for network in networks):
            raise ServiceError(403, f"source IP is not allowed for {direction} upload")

    def set_outbound_policy(self, data: Dict, actor: str, audit=None) -> Dict:
        self.require_workflow("outbound")
        if not self.store.is_global_admin(actor):
            raise ServiceError(403, "platform administrator required")
        allowed = data.get("allowed_classifications", ["GDS", "FPGA_BITFILE", "GENERAL"])
        if not isinstance(allowed, list) or not allowed or not set(allowed).issubset({"GDS", "FPGA_BITFILE", "GENERAL"}):
            raise ServiceError(400, "invalid outbound classifications")
        provider = str(data.get("approval_provider", "local"))
        if provider not in {"local", "wecom", "workflow"}: raise ServiceError(400, "invalid approval provider")
        if provider == "workflow" and bool(data.get("enabled", False)) and approval_workflow.snapshot(self.store, self.settings.zone_registry) is None:
            raise ServiceError(400, "the approval workflow is not configured: enable it with at least one level and one approver per level")
        if provider == "local" and not self.settings.allow_local_approval:
            raise ServiceError(400, "local outbound approval is disabled by the platform security policy")
        if provider == "wecom" and bool(data.get("enabled", False)):
            errors = self.settings.approval_relay_errors()
            if errors: raise ServiceError(400, "approval relay is not safely configured: " + "; ".join(errors))
        try: approval_hours = int(data.get("approval_timeout_hours", 72)); download_hours = int(data.get("download_ttl_hours", 168))
        except (TypeError, ValueError) as exc: raise ServiceError(400, "invalid policy duration") from exc
        if not 1 <= approval_hours <= 720 or not 1 <= download_hours <= 8760: raise ServiceError(400, "policy duration out of range")
        now = int(time.time())
        statement = ("""INSERT INTO outbound_policy(id,enabled,allowed_classifications,approval_provider,approval_timeout_hours,download_ttl_hours,updated_at,updated_by)
          VALUES(1,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled,allowed_classifications=excluded.allowed_classifications,approval_provider=excluded.approval_provider,approval_timeout_hours=excluded.approval_timeout_hours,download_ttl_hours=excluded.download_ttl_hours,updated_at=excluded.updated_at,updated_by=excluded.updated_by""",
          (int(bool(data.get("enabled", False))), json.dumps(allowed), provider, approval_hours, download_hours, now, actor))
        if audit is None: self.store.transaction((statement,))
        else:
            audited = dict(audit); details = dict(audited.get("details") or {})
            details.update({"enabled":bool(data.get("enabled", False)),
                            "allowed_classifications":allowed,
                            "approval_provider":provider,
                            "approval_timeout_hours":approval_hours,
                            "download_ttl_hours":download_hours})
            audited["details"] = details
            self.store.transaction_audited((statement,), audit=audited)
        return self.outbound_policy()

    # ---- 区域目录、显示名与健康状态、实际生效的策略 ----------------------------------------
    # 前端不再自带区域清单和通道说明：这里的返回值就是前端显示的全部依据。

    GATEWAY_HEARTBEAT_SECONDS = 30          # 网关容器内的心跳周期（部署包的 gateway-entrypoint.sh 使用同一个值）
    GATEWAY_HEALTHY_SECONDS = 90            # 连续三个周期没有心跳就视为“心跳超时”

    def zone_health(self, zone_id: str) -> Dict:
        """区域健康：以该区域网关发来的心跳为准。开发模式没有网关，标为不适用。"""
        health = {"interval_seconds": self.GATEWAY_HEARTBEAT_SECONDS, "last_seen_seconds_ago": None}
        if not self.settings.require_trusted_proxy:
            return {**health, "status": "not_applicable"}
        seen = self.gateway_seen.get(zone_id)
        if seen is None:
            return {**health, "status": "unknown"}
        age = max(0, int(time.time() - seen))
        return {**health, "status": "healthy" if age <= self.GATEWAY_HEALTHY_SECONDS else "stale", "last_seen_seconds_ago": age}

    def record_gateway_heartbeat(self, zone_id: str) -> Dict:
        if zone_id not in self.settings.zone_registry.ids:
            raise ServiceError(403, "unknown zone gateway")
        self.gateway_seen[zone_id] = time.time()
        return {"status": "ok", "zone": zone_id, "interval_seconds": self.GATEWAY_HEARTBEAT_SECONDS}

    def effective_zones(self) -> list:
        """前端区域目录。区域清单来自运行时注册表（部署清单；有托管区域时来自数据库）；显示名以数据库里
        改过的为准；能力只列本部署启用的方向，免得入站部署里出现“外发下载”。"""
        managed = {row["id"] for row in self.store.all("SELECT id FROM managed_zones")}
        names = {row["zone_id"]: row["display_name"] for row in self.store.all("SELECT zone_id, display_name FROM zone_display_names")}
        result = []
        for zone in self.settings.zone_registry.zones:
            capabilities = sorted(zone.capabilities)
            result.append({
                "id": zone.id, "kind": zone.kind,
                "display_name": names.get(zone.id) or labels.ZONES.get(zone.id, zone.id),
                "renamed": zone.id in names,
                "capabilities": capabilities,
                "effective_capabilities": [name for name in capabilities if self.workflow_enabled(name.split("_", 1)[0])],
                "source": "database" if zone.id in managed else "deployment",
                "health": self.zone_health(zone.id)})
        return result

    def set_zone_display_name(self, zone_id: str, display_name, actor: str, audit=None) -> Dict:
        """管理台上改区域的显示名，存入数据库（不计入配置指纹）。留空即恢复默认名。"""
        if not self.store.is_global_admin(actor):
            raise ServiceError(403, "platform administrator required")
        zone = next((item for item in self.settings.zone_registry.zones if item.id == zone_id), None)
        if zone is None:
            raise ServiceError(404, "unknown zone")
        name = str(display_name or "").strip()
        if len(name) > 32 or any(ord(character) < 32 or ord(character) == 127 for character in name):
            raise ServiceError(400, "display name must be at most 32 characters without control characters")
        before = next(item["display_name"] for item in self.effective_zones() if item["id"] == zone_id)
        now = int(time.time())
        if name:
            statement = ("INSERT INTO zone_display_names(zone_id,display_name,updated_at,updated_by) VALUES(?,?,?,?) "
                         "ON CONFLICT(zone_id) DO UPDATE SET display_name=excluded.display_name,"
                         "updated_at=excluded.updated_at,updated_by=excluded.updated_by", (zone_id, name, now, actor))
        else:
            statement = ("DELETE FROM zone_display_names WHERE zone_id=?", (zone_id,))
        after = name or labels.ZONES.get(zone_id, zone_id)
        if audit is None: self.store.transaction((statement,))
        else:
            self.store.transaction_audited((statement,), audit={**audit, "details": {"zone": zone_id, "before": before, "after": after}})
        return next(item for item in self.effective_zones() if item["id"] == zone_id)

    def virus_scanning_state(self) -> Dict:
        """病毒扫描（ClamAV）现在是否在扫描链里，以及本部署是否允许在管理台关闭它。

        按实际生效的扫描器回答（启动时读数据库里保存的组合，保存后立即更新）；页面据此显示醒目提示——
        病毒扫描关闭时，红区下载的人需要知道文件没有经过查杀。
        """
        return {"enabled": any(scanner.name == "clamav" for scanner in self.scanners),
                "may_disable": bool(self.settings.allow_clamav_disable)}

    def effective_policy(self) -> Dict:
        """按实际配置算出的通道策略：每个方向的源与目的区域、检查环节、来源网段、审批与有效期。
        通道策略页和区域总览都只渲染这份结果，前端不再自己拼。"""
        registry = self.settings.zone_registry
        zone_with = lambda capability: next((zone.id for zone in registry.zones if capability in zone.capabilities), None)
        scanners = [value.strip() for value in self.store.get_config("scanners", self.settings.scanners).split(",") if value.strip()]
        retention_seconds = int(self.store.get_config("retention_seconds", str(self.settings.retention_seconds)))
        network = self.network_policy()
        result = {"generated_at": int(time.time()), "scanner_names": {name: labels.SCANNERS.get(name, name) for name in scanners},
                  "directions": {}}
        inbound_deployed = self.workflow_enabled("inbound")
        result["directions"]["inbound"] = {
            "deployed": inbound_deployed, "enabled": inbound_deployed,
            "source_zone": zone_with("inbound_upload"), "destination_zone": zone_with("inbound_download"),
            "steps": ["type_detection", *scanners, "release"],
            "classification": "recognized_types_only",
            "approval": None, "retention_seconds": retention_seconds,
            "retention_label": f"上传后 {duration_label(retention_seconds)}",
            "upload_source_cidrs": json.loads(network["inbound_upload_cidrs"]) if inbound_deployed else []}
        outbound = {"deployed": False}
        if self.workflow_enabled("outbound"):
            policy = self.outbound_policy()
            outbound = {
                "deployed": True, "enabled": bool(policy["enabled"]),
                "source_zone": zone_with("outbound_upload"), "destination_zone": zone_with("outbound_download"),
                "steps": ["type_detection", *scanners, "classify", "approval", "release"],
                "allowed_classifications": json.loads(policy["allowed_classifications"]),
                "approval": self._approval_summary(policy),
                "download_ttl_hours": policy["download_ttl_hours"],
                "upload_source_cidrs": json.loads(network["outbound_upload_cidrs"])}
        result["directions"]["outbound"] = outbound
        result["steps"] = {"type_detection": "内容类型识别", "classify": "分类", "approval": "审批", "release": "放行 / 隔离"}
        result["classifications"] = {"recognized_types_only": "全部（内容类型必须可识别）",
                                     **{name: name for name in ("GDS", "FPGA_BITFILE", "GENERAL")}}
        # 审批方式的名称与顺序都由后端下发（词汇表 labels.APPROVAL_PROVIDERS 是唯一来源）：
        # 通道策略页和审批方式下拉框都只渲染这两项。
        result["approval_providers"] = dict(labels.APPROVAL_PROVIDERS)
        result["approval_provider_order"] = list(labels.APPROVAL_PROVIDERS)
        return result

    def _approval_summary(self, policy: Dict) -> Dict:
        """实际生效的审批方式：名称、时限；平台内审批流程时附带流程的名称、级别数和是否启用。"""
        provider = policy["approval_provider"]
        summary = {"provider": provider, "provider_label": labels.APPROVAL_PROVIDERS.get(provider, provider),
                   "timeout_hours": policy["approval_timeout_hours"], "timeout_label": f"{policy['approval_timeout_hours']} 小时"}
        if provider == approval_workflow.PROVIDER:
            definition = approval_workflow.definition(self.store, self.settings.zone_registry)
            summary["workflow"] = {"name": definition["name"], "enabled": definition["enabled"],
                                  "level_count": len(definition["levels"]),
                                  # 流程没启用时申请不会等人，直接隔离：让管理员在策略表里就看到这个矛盾。
                                  "ready": definition["enabled"] and bool(definition["levels"])}
        return summary

    def outbound_transition(self, transfer_id: str, target: str, **fields):
        self.require_workflow("outbound")
        current = self.get_outbound(transfer_id)
        if target not in OUTBOUND_TRANSITIONS[current["state"]]: raise RuntimeError(f"invalid outbound transition {current['state']} -> {target}")
        assignments = ["state=?", "updated_at=?", "cancel_requested=0"] + [f"{key}=?" for key in fields]
        values = [target, int(time.time())] + list(fields.values()) + [transfer_id, current["state"]]
        audit_details = {"from":current["state"], "to":target}
        for key in ("classification", "approval_id", "approval_actor", "approval_comment",
                    "approval_expires_at", "download_expires_at", "scan_detail"):
            if key in fields:
                value = fields[key]
                if key == "scan_detail" and isinstance(value, str):
                    try: value = json.loads(value)
                    except json.JSONDecodeError: value = "invalid stored scan detail"
                audit_details[key] = value
        self.store.execute_audited(
            f"UPDATE outbound_transfers SET {','.join(assignments)} WHERE id=? AND state=?", values,
            error="concurrent outbound state transition rejected",
            audit={"request_id":f"outbound-state-{transfer_id}-{target}", "actor":"system",
                   "action":"outbound.state_changed",
                   "object_id":transfer_id, "outcome":"success", "source_zone":"isolation",
                   "remote_addr":"local", "details":audit_details})
        self.log_scan_disposition(transfer_id, "outbound", target, fields.get("scan_detail", current["scan_detail"]))

    def get_outbound(self, transfer_id: str) -> Dict:
        self.require_workflow("outbound")
        row = self.store.one("SELECT * FROM outbound_transfers WHERE id=?", (transfer_id,))
        if not row: raise ServiceError(404, "outbound transfer not found")
        return row

    def upload_outbound(self, filename: str, stream: BinaryIO, size: int, actor: str,
                        audit=None, supersedes: Optional[str] = None) -> Dict:
        self.require_workflow("outbound")
        self._require_active_user(actor)
        if not self._valid_filename(filename): raise ServiceError(400, "invalid filename")
        policy = self.outbound_policy()
        if not policy["enabled"]: raise ServiceError(403, "outbound transfer is disabled by platform policy")
        if supersedes:
            try: approval_workflow.resubmittable(self.store, str(supersedes), actor)
            except approval_workflow.WorkflowError as exc: raise ServiceError(409, exc.errors[0]) from exc
        maximum = int(self.store.get_config("max_upload_bytes", str(self.settings.max_upload_bytes)))
        if size <= 0 or size > maximum: raise ServiceError(413, "invalid or excessive content length")
        self.require_storage_capacity(size)
        transfer_id = str(uuid.uuid4()); target_dir = self.outbound_isolation / transfer_id
        if not self._s3: target_dir.mkdir(mode=0o700)
        target = target_dir / "payload"
        temporary = self.upload_staging / f"tmp-{transfer_id}"
        digest = hashlib.sha256(); prefix = b""; written = 0
        try:
            temp_file = temporary if self._s3 else target
            with temp_file.open("xb") as output:
                while written < size:
                    block = stream.read(min(1024 * 1024, size - written))
                    if not block: break
                    written += len(block); digest.update(block); prefix += block[:max(0, 8192-len(prefix))]; output.write(block)
            if self._s3:
                with temporary.open("rb") as payload_stream:
                    target = self.payload_store.put(payload_stream, written,
                                                    "outbound-isolation", self._payload_key(transfer_id))
                temporary.unlink(missing_ok=True)
            if not self._s3: target.chmod(0o600)
            if written != size: raise ServiceError(400, "request body shorter than Content-Length")
            detected, extra_ext = self._detect(prefix); conflict = extension_conflicts(filename, detected, extra_ext); now = int(time.time())
            retention_expires = now + int(self.store.get_config("retention_seconds", str(self.settings.retention_seconds)))
            statement = ("""INSERT INTO outbound_transfers(id,uploader,filename,size,sha256,media_type,type_known,type_conflict,state,storage_path,approval_provider,retention_expires_at,created_at,updated_at)
              VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (transfer_id, actor, filename, size, digest.hexdigest(), detected.media_type,
              int(detected.known), int(conflict), "pending_scan", str(target), policy["approval_provider"], retention_expires, now, now))
            audited = (dict(audit) if audit is not None else {
                "request_id":f"outbound-upload-{transfer_id}", "actor":actor,
                "action":"outbound.upload", "object_id":transfer_id,
                "outcome":"accepted",
                "source_zone": sorted(self.settings.zone_registry.zones_with("outbound_upload"))[0],
                "remote_addr":"local", "details":{}})
            audited["object_id"] = transfer_id
            details = dict(audited.get("details") or {})
            details.update({"sha256":digest.hexdigest(), "size":size, "media_type":detected.media_type})
            audited["details"] = details
            self.store.transaction_audited((statement,), audit=audited)
        except Exception:
            if not self.store.one("SELECT id FROM outbound_transfers WHERE id=?", (transfer_id,)): shutil.rmtree(target_dir, ignore_errors=True)
            raise
        if supersedes: approval_workflow.link(self.store, transfer_id, str(supersedes))
        self.queue.submit(self.scan_outbound, transfer_id)
        return self.get_outbound(transfer_id)

    @property
    def _s3(self) -> bool:
        return self.settings.storage_backend == "s3"

    @staticmethod
    def _payload_key(object_id: str) -> str:
        return f"{object_id}/payload"

    SPOOL_IDLE_SECONDS = 3600           # S3 暂存副本这么久没人用，就由维护任务删掉

    def discard_staging(self, upload_id: str):
        """删掉一个上传会话在盘上的分片目录（数据库里的行已经删掉）。"""
        shutil.rmtree(self.upload_staging / upload_id, ignore_errors=True)

    def payload_file(self, storage_path: str, size: int = None) -> Path:
        """本地存储直接返回路径；S3 载荷按需落盘到受控临时目录（扫描器/下载需要真实文件）。

        同一份载荷的暂存副本只有一个文件（按存储路径的摘要命名），浏览器的分段下载可以复用。先写到临时文件再原子换名：
        别处看到这个文件时它一定是完整的——直接往最终路径写的话，并发的第二个请求会读到写了一半的副本。
        复用已有副本时刷新它的修改时间：维护任务按“多久没人用”清理（sweep_spool）。
        """
        if not storage_path.startswith("s3://"):
            return Path(storage_path)
        spool = self.upload_staging / "s3-spool" / hashlib.sha256(storage_path.encode()).hexdigest()
        spool.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not spool.exists():
            if size:
                # 整份载荷要先落到本地盘：扣掉安全余量之后放不下就不落，不让一次下载挤占余量（2026-12 的安全审计）
                self.require_storage_capacity(size)
            temporary = spool.with_name(f"{spool.name}.{uuid.uuid4().hex}.tmp")
            try:
                with self.payload_store.open_read(storage_path) as src:
                    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(descriptor, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                os.replace(temporary, spool)
            finally:
                temporary.unlink(missing_ok=True)
        else:
            os.utime(spool, None)
        return spool

    def sweep_spool(self, now: int = None) -> int:
        """删掉很久没人用的 S3 暂存副本，返回删掉的个数。

        下载（以及审批证据预览）用过的副本此前没有人删：只有核心重启时才清一次，两次重启之间每下载一次就在数据目录里
        多留一份与原文件同样大的副本（2026-12-19 在生产上发现：一个 114 MB 的安装包下载后暂存目录里就多了一个 114 MB
        的文件）。正在进行的下载不受影响：它已经打开了文件，删除后照样读到末尾；之后到达的分段请求会重新落盘。
        """
        spool_root = self.upload_staging / "s3-spool"
        if not spool_root.exists():
            return 0
        cutoff = (int(time.time()) if now is None else int(now)) - self.SPOOL_IDLE_SECONDS
        removed = 0
        for spooled in spool_root.iterdir():
            try:
                if spooled.is_file() and spooled.stat().st_mtime < cutoff:
                    spooled.unlink(missing_ok=True); removed += 1
            except OSError:
                continue
        return removed

    def _discard_spool(self, path, storage_path: str):
        if storage_path.startswith("s3://") and path:
            Path(path).unlink(missing_ok=True)

    def _run_scanners(self, path, record_id, *, outbound=False):
        table = "outbound_transfers" if outbound else "objects"
        scanners = tuple(self.scanners)
        results = []
        def progress(stage):
            marker = {"scanner": stage, "status": "running", "completed": len(results),
                      "total": len(scanners), "started_at": int(time.time()),
                      "cancellable": stage not in ("finalizing",)}
            if not self.store.execute(
                f"UPDATE {table} SET scan_detail=? WHERE id=? AND state='scanning'",
                (json.dumps([marker]), record_id),
            ):
                raise RuntimeError("record is no longer scanning")
        def raise_if_cancelled(stage):
            row = self.store.one(f"SELECT cancel_requested AS flag FROM {table} WHERE id=?", (record_id,))
            if row and row["flag"]:
                raise ScanCancelled(f"{stage} aborted: scan cancelled by owner")
        for scanner in scanners:
            raise_if_cancelled(scanner.name)
            progress(scanner.name)
            results.append(scanner.scan(path))
            raise_if_cancelled(scanner.name)
        raise_if_cancelled("finalizing")
        progress("finalizing")
        return results

    CANCEL_DETAIL = [{"scanner": "user-cancel", "status": "error",
                      "detail": "扫描已被用户取消；可联系管理员重新扫描"}]

    def cancel_scan(self, record_id: str, actor: str):
        """Owner (or platform admin) stops a queued or running scan.

        pending_scan: the record parks in quarantined immediately; a durable
        queue row is cancelled so no worker claims it later.
        scanning: a cooperative flag is raised; _run_scanners aborts at the
        next stage boundary and the pipeline parks the record in quarantined.
        The in-flight scanner pass is not killed and its verdict is discarded.
        """
        self._require_active_user(actor)
        record = self.store.one("SELECT uploader,state FROM objects WHERE id=?", (record_id,))
        outbound = False
        if not record:
            record = self.store.one("SELECT uploader,state FROM outbound_transfers WHERE id=?", (record_id,))
            outbound = bool(record)
        if not record:
            raise ServiceError(404, "object not found")
        if not (self.store.is_global_admin(actor) or record["uploader"] == actor):
            raise ServiceError(404, "object not found")
        table = "outbound_transfers" if outbound else "objects"
        state = record["state"]
        if state == "pending_scan":
            updated = self.store.execute(
                f"UPDATE {table} SET state='quarantined',updated_at=?,scan_detail=? "
                "WHERE id=? AND state='pending_scan'",
                (int(time.time()), json.dumps(self.CANCEL_DETAIL, sort_keys=True), record_id))
        elif state == "scanning":
            updated = self.store.execute(
                f"UPDATE {table} SET cancel_requested=1,updated_at=? WHERE id=? AND state='scanning'",
                (int(time.time()), record_id))
        else:
            raise ServiceError(409, "没有可取消的扫描任务（可能已在其他流程或已结束）")
        if not updated:
            raise ServiceError(409, "状态已变化，请刷新后重试")
        kind = "scan_outbound" if outbound else "scan_object"
        try:
            self.store.execute_audited(
                "UPDATE scan_jobs SET state='cancelled',updated_at=? "
                "WHERE kind=? AND object_id=? AND state IN ('queued','running')",
                (int(time.time()), kind, record_id),
                error="scan job changed concurrently",
                audit={"request_id": f"scan-cancel-{record_id}", "actor": actor,
                       "action": "scan.cancelled", "object_id": record_id,
                       "outcome": "success", "source_zone": "isolation", "remote_addr": "local",
                       "details": {"state": state, "kind": kind}})
        except RuntimeError:
            pass  # thread/inline queues keep no durable job rows
        self.store.audit(request_id=f"scan-cancel-{record_id}", actor=actor,
                         action="scan.cancelled", object_id=record_id,
                         outcome="success", source_zone="isolation", remote_addr="local",
                         details={"state": state, "kind": kind})
        return self.get_outbound(record_id) if outbound else self.get_object(record_id)

    def scan_outbound(self, transfer_id: str):
        try:
            self.outbound_transition(transfer_id, "scanning")
        except RuntimeError:
            transfer = self.get_outbound(transfer_id)
            self.store.audit(request_id=f"outbound-duplicate-{transfer_id}", actor="system", action="outbound.scan.duplicate_ignored",
              object_id=transfer_id, outcome="ignored", source_zone="isolation",
              remote_addr="local", details={"state": transfer["state"]})
            return
        path = None; storage = ""
        try:
            transfer = self.get_outbound(transfer_id)
            storage = transfer["storage_path"]
            path = self.payload_file(storage)
            runtime_errors = self.runtime_acceptance_errors()
            if runtime_errors:
                details = [{"scanner":"runtime-policy", "status":"error",
                            "detail":"production runtime configuration is not accepted"}]
                self.outbound_transition(transfer_id, "quarantined", scan_detail=json.dumps(details, sort_keys=True))
                self.audit_outbound_scan(transfer, "quarantined", details); return
            if not self._full_integrity(transfer, path):
                details = [{"scanner":"integrity","status":"error","detail":"payload changed after upload"}]
                self.outbound_transition(transfer_id, "quarantined", scan_detail=json.dumps(details, sort_keys=True))
                self.audit_outbound_scan(transfer, "quarantined", details); return
            results = self._run_scanners(path, transfer_id, outbound=True)
            details = [{"scanner": r.scanner, "status": r.status, "detail": r.detail} for r in results]
            if transfer["type_conflict"]:
                details.append({"scanner":"type-policy", "status":"error", "detail":"filename extension conflicts with detected content type"})
            if any(r.status != "clean" for r in results) or transfer["type_conflict"]:
                self.outbound_transition(transfer_id, "quarantined", scan_detail=json.dumps(details, sort_keys=True))
                self.audit_outbound_scan(transfer, "quarantined", details); return
            if not self._full_integrity(transfer, path):
                details.append({"scanner":"post-scan-integrity", "status":"error",
                                "detail":"payload changed while scanners were running"})
                self.outbound_transition(transfer_id, "quarantined",
                                         scan_detail=json.dumps(details, sort_keys=True))
                self.audit_outbound_scan(transfer, "quarantined", details); return
            classification = self.outbound_classifier.classify(path, transfer["media_type"], bool(transfer["type_known"]))
            details.append({"scanner": self.outbound_classifier.name, "status": "clean" if classification.category else "error", "detail": classification.detail})
            policy = self.outbound_policy(); allowed = set(json.loads(policy["allowed_classifications"]))
            if not policy["enabled"] or not classification.category or classification.category not in allowed:
                reason = ("outbound policy is disabled" if not policy["enabled"] else
                          "content classification is unknown" if not classification.category else
                          "content classification is not allowed by outbound policy")
                details.append({"scanner":"classification-policy", "status":"error", "detail":reason})
                self.outbound_transition(transfer_id, "quarantined", classification=classification.category, scan_detail=json.dumps(details, sort_keys=True))
                self.audit_outbound_scan(transfer, "quarantined", details); return
            self.outbound_transition(transfer_id, "classified", classification=classification.category, scan_detail=json.dumps(details, sort_keys=True))
            if policy["approval_provider"] == approval_workflow.PROVIDER:
                approval_id, problem = self.start_workflow_approval(self.get_outbound(transfer_id))
                if approval_id is None:
                    details.append({"scanner": "approval-workflow", "status": "error", "detail": problem})
                    self.outbound_transition(transfer_id, "quarantined", scan_detail=json.dumps(details, sort_keys=True))
                    self.audit_outbound_scan(transfer, "quarantined", details); return
            else:
                provider = (LocalApprovalProvider() if policy["approval_provider"] == "local"
                            else WeComApprovalProvider(self.settings))
                approval_id = provider.create(self.get_outbound(transfer_id))
            self.outbound_transition(transfer_id, "pending_approval", approval_id=approval_id,
                                     approval_expires_at=int(time.time()) + int(policy["approval_timeout_hours"]) * 3600)
            self.audit_outbound_scan(transfer, "pending_approval", details)
        except ScanCancelled:
            try:
                current = self.get_outbound(transfer_id)
                if current["state"] == "scanning":
                    self.outbound_transition(transfer_id, "quarantined",
                                             scan_detail=json.dumps(self.CANCEL_DETAIL, sort_keys=True))
            finally:
                current = self.get_outbound(transfer_id)
                self.store.audit(request_id=f"outbound-scan-{transfer_id}", actor="system",
                  action="scan.cancelled", object_id=transfer_id, outcome=current["state"],
                  source_zone="isolation", remote_addr="local", details={"results": self.CANCEL_DETAIL})
            return
        except Exception as exc:
            try:
                current = self.get_outbound(transfer_id)
                if current["state"] in {"scanning", "classified"}:
                    self.outbound_transition(transfer_id, "quarantined", scan_detail=json.dumps([{"scanner":"pipeline","status":"error","detail":type(exc).__name__}]))
            finally:
                current = self.get_outbound(transfer_id)
                self.store.audit(request_id=f"outbound-scan-{transfer_id}", actor="system", action="outbound.scan.error",
                  object_id=transfer_id, outcome=current["state"], source_zone="isolation", remote_addr="local", details={"error":type(exc).__name__})
        finally:
            if storage.startswith("s3://"):
                self._discard_spool(path, storage)

    def audit_outbound_scan(self, transfer: Dict, outcome: str, details):
        self.store.audit(request_id=f"outbound-scan-{transfer['id']}", actor="system", action="outbound.scan.complete",
          object_id=transfer["id"], outcome=outcome,
          source_zone="isolation", remote_addr="local", details={"results": details})

    def decide_outbound(self, transfer_id: str, approved: bool, comment: str, actor: str,
                        via_data_zone: bool = False) -> Dict:
        """审批决定。平台内审批流程由当前级别的指定审批人逐级处理；其余提供者沿用原有规则。"""
        transfer = self.get_outbound(transfer_id)
        if transfer["approval_provider"] == approval_workflow.PROVIDER:
            return self.decide_workflow(transfer, approved, comment, actor)
        if via_data_zone:
            raise ServiceError(403, "approval decisions are available only from the management plane")
        if not (self.store.is_approver(actor) or self.store.is_global_admin(actor)):
            raise ServiceError(403, "platform approver required")
        if transfer["approval_provider"] != "local":
            raise ServiceError(403, "enterprise approval transfers cannot be decided locally")
        return self._apply_outbound_decision(transfer, approved, comment, actor)

    # ---- 平台内多级审批（独立于企业微信，只用于外发）-------------------------------------------
    def start_workflow_approval(self, transfer: Dict):
        """扫描与分类通过后发起审批：保存当时的流程快照。返回 (approval_id, 不能发起的原因)；
        发不起时原因为一段说明，调用方据此隔离该文件，不让它去等一个没人能处理的结果。"""
        snap = approval_workflow.snapshot(self.store, self.settings.zone_registry)
        if snap is None:
            return None, "审批流程未启用或没有可用的审批人，申请未进入审批"
        # 申请人不能审批自己的申请：每一级去掉申请人之后必须还剩至少一名审批人。
        # 否则这份申请会停在一个只有申请人本人能处理的级别上——要么等他自批，要么干等到过期。
        for level in snap["levels"]:
            level["approvers"] = [name for name in level["approvers"] if name != transfer["uploader"]]
        if any(not level["approvers"] for level in snap["levels"]):
            return None, "审批流程里有一级除申请人外没有其他审批人，申请未进入审批"
        return approval_workflow.start(self.store, transfer, snap), None

    def decide_workflow(self, transfer: Dict, approved: bool, comment: str, actor: str, via: Dict = None) -> Dict:
        """当前级别的指定审批人批准或驳回。批准后进入下一级；最后一级批准后放行到绿区。

        via 说明决定从哪里来：审批连接器回传时带上渠道（企业微信 / 飞书 / 处理页）与连接器看到的操作者，
        只用于审计——算不算数始终按 actor（令牌对应的审批人）与当前级别判定。
        """
        transfer_id = transfer["id"]
        comment = str(comment)
        if len(comment) > 1000: raise ServiceError(400, "approval comment is too long")
        request = approval_workflow.request(self.store, transfer_id)
        if request is None: raise ServiceError(404, "approval request not found")
        if transfer["state"] != "pending_approval" or request["state"] != "pending":
            raise ServiceError(409, "transfer is not pending approval")
        # 职责分离：申请人不能审批自己的申请。发起审批时申请人已从各级名单里去掉，这里再明确拒绝一次。
        if actor == transfer["uploader"]:
            raise ServiceError(403, "the applicant cannot decide their own request")
        # 审批人必须是在用的个人账号：被停用或删除的审批人，手里还没过期的决定令牌不算数
        # （门户里的决定和审批连接器回传的决定都经过这里）。
        approver = self.store.one("SELECT enabled, principal_type FROM users WHERE username=?", (actor,))
        if not approver or not approver["enabled"] or approver["principal_type"] != "human":
            raise ServiceError(403, "the approver's account is disabled or removed")
        if actor not in request["approvers"]:
            raise ServiceError(403, "only the approvers of the current level may decide this request")
        policy = self.outbound_policy()
        if (not policy["enabled"] or policy["approval_provider"] != transfer["approval_provider"] or
                transfer["classification"] not in set(json.loads(policy["allowed_classifications"]))):
            raise ServiceError(409, "current outbound policy no longer permits this transfer")
        now = int(time.time())
        if transfer["approval_expires_at"] <= now:
            self.outbound_transition(transfer_id, "expired")
            approval_workflow.finish(self.store, transfer_id, "expired", now)
            approval_workflow.queue(self.store, transfer_id, "expired", [transfer["uploader"]])
            raise ServiceError(409, "approval request expired")
        level = request["current_level"]
        approval_workflow.record_decision(self.store, transfer_id, level, actor, "approved" if approved else "rejected", comment, now)
        self.store.audit(request_id=f"approval-decision-{transfer_id}-{level}-{now}", actor=actor,
                         action="approval.decision", object_id=transfer_id,
                         outcome="approved" if approved else "rejected", source_zone="isolation", remote_addr="local",
                         details={"level": level, "level_name": request["level_name"], "comment": comment,
                                  **({"channel": via.get("channel"), "operator": str(via.get("actor", ""))[:128]}
                                     if via else {})})
        if not approved:
            approval_workflow.finish(self.store, transfer_id, "rejected", now)
            self.outbound_transition(transfer_id, "approval_rejected", approval_actor=actor, approval_comment=comment)
            approval_workflow.queue(self.store, transfer_id, "rejected", [transfer["uploader"]])
            return self.get_outbound(transfer_id)
        if level < request["level_count"]:
            approval_workflow.advance(self.store, transfer_id, level + 1, now)
            nxt = approval_workflow.request(self.store, transfer_id)
            approval_workflow.queue(self.store, transfer_id, "pending", nxt["approvers"], level=level + 1)
            approval_workflow.queue(self.store, transfer_id, "next_level", [transfer["uploader"]])
            return self.get_outbound(transfer_id)
        approval_workflow.finish(self.store, transfer_id, "approved", now)
        approved_transfer = self._apply_outbound_decision(transfer, True, comment, actor)
        approval_workflow.queue(self.store, transfer_id, "approved", [transfer["uploader"]])
        return approved_transfer

    def retire_approver(self, username: str, actor: str) -> int:
        """平台管理员删除账号时调用：这个人在审批流程各级的审批人身份随之去掉，在途申请的快照里也去掉。

        不去掉的话，这个人用 SSO 一登录账号就被自动重建，快照里的审批身份原样还在。当前级别或后面任何
        一级因此一个人不剩的申请（申请人不能审批自己）按驳回结束——它走不到头；申请人收到通知，可以
        修改后重新提交。返回因此结束的申请数。
        """
        closed = 0
        rows = self.store.all(
            "SELECT r.id, r.snapshot, r.current_level, t.uploader AS uploader FROM approval_requests r "
            "JOIN outbound_transfers t ON t.id=r.id WHERE r.state='pending' AND t.state='pending_approval'")
        for row in rows:
            snap = json.loads(row["snapshot"] or "{}")
            if not any(username in level.get("approvers", []) for level in snap.get("levels", [])):
                continue
            for level in snap.get("levels", []):
                if username in level.get("approvers", []):
                    level["approvers"].remove(username)
            # 当前级别或后面任何一级一个人不剩（申请人不能审批自己）：这份申请走不到头，按驳回结束
            ahead = [level for level in snap.get("levels", []) if level["order"] >= row["current_level"]]
            if all(level.get("approvers") for level in ahead):
                self.store.execute("UPDATE approval_requests SET snapshot=? WHERE id=?",
                                   (json.dumps(snap, ensure_ascii=False), row["id"]))
                continue
            comment = "某一级的审批人账号已被删除，没有其他人能处理；申请按驳回结束，可以修改后重新提交"
            now = int(time.time())
            approval_workflow.record_decision(self.store, row["id"], row["current_level"], actor, "rejected", comment, now)
            approval_workflow.finish(self.store, row["id"], "rejected", now)
            self.outbound_transition(row["id"], "approval_rejected", approval_actor=actor, approval_comment=comment)
            approval_workflow.queue(self.store, row["id"], "rejected", [row["uploader"]])
            self.store.audit(request_id=f"approval-retired-{row['id']}-{now}", actor=actor,
                             action="approval.decision", object_id=row["id"], outcome="rejected",
                             source_zone="isolation", remote_addr="local",
                             details={"level": row["current_level"], "comment": comment, "retired_approver": username})
            closed += 1
        return closed

    def smtp_password_present(self) -> bool:
        """邮件口令文件是否就绪：只检查存在、类型与权限，不读出内容。"""
        try:
            info = os.stat(self.settings.smtp_password_file)
            return stat.S_ISREG(info.st_mode) and not (stat.S_IMODE(info.st_mode) & 0o077)
        except OSError:
            return False

    def approval_view(self, transfer_id: str):
        """给前端显示的审批进度与历史；不是平台内审批的申请没有这一项。"""
        return approval_workflow.request(self.store, transfer_id)

    def service_approvals(self, now: int) -> Dict[str, int]:
        """维护任务里处理审批的两件事：超时提醒排队、发送到期的邮件。任何失败都不影响审批本身。"""
        stats = {"approval_reminders": 0, "approval_emails_sent": 0, "approval_emails_failed": 0}
        try:
            for reminder in approval_workflow.due_reminders(self.store, now):
                approval_workflow.queue(self.store, reminder["id"], "reminder", reminder["approvers"],
                                        level=reminder["level"], seq=reminder["count"], now=now)
                stats["approval_reminders"] += 1
            for row in self.store.all("SELECT r.id FROM approval_requests r JOIN outbound_transfers t ON t.id=r.id "
                                      "WHERE r.state='pending' AND t.state='expired'"):
                approval_workflow.finish(self.store, row["id"], "expired", now)
                approval_workflow.queue(self.store, row["id"], "expired",
                                        [self.store.one("SELECT uploader FROM outbound_transfers WHERE id=?", (row["id"],))["uploader"]])
            result = approval_notify.flush(self.store, self.settings, now, summarizer=self.structure_summary,
                                           connector=ApprovalConnector(self.settings))
            stats["approval_emails_sent"] = result["sent"]
            stats["approval_emails_failed"] = result["failed"]
        except Exception as exc:  # 通知只是辅助：记录后继续下一次维护
            self.last_maintenance_error = f"approval notifications: {type(exc).__name__}: {exc}"[:300]
        return stats

    def _apply_outbound_decision(self, transfer: Dict, approved: bool,
                                 comment: str, actor: str) -> Dict:
        transfer_id = transfer["id"]
        comment = str(comment)
        if len(comment) > 1000: raise ServiceError(400, "approval comment is too long")
        if transfer["state"] != "pending_approval": raise ServiceError(409, "transfer is not pending approval")
        policy = self.outbound_policy()
        if (not policy["enabled"] or policy["approval_provider"] != transfer["approval_provider"] or
                transfer["classification"] not in set(json.loads(policy["allowed_classifications"]))):
            raise ServiceError(409, "current outbound policy no longer permits this transfer")
        if transfer["approval_expires_at"] <= int(time.time()): self.outbound_transition(transfer_id, "expired"); raise ServiceError(409, "approval request expired")
        if not approved:
            self.outbound_transition(transfer_id, "approval_rejected", approval_actor=actor, approval_comment=comment); return self.get_outbound(transfer_id)
        if not self._full_integrity(transfer, Path(transfer["storage_path"])):
            self.outbound_transition(transfer_id, "expired", approval_actor=actor,
                                     approval_comment="integrity verification failed before approval")
            raise ServiceError(409, "outbound payload integrity verification failed")
        # Persist the approval decision before crossing the filesystem boundary.
        # A crash or move failure therefore leaves an explicit recoverable
        # `approved` state, never a misleading pending approval with a missing file.
        self.outbound_transition(transfer_id, "approved", approval_actor=actor, approval_comment=comment)
        return self.release_approved_outbound(transfer_id)

    def process_approval_callback(self, event: Dict, payload_hash: str) -> Dict:
        self.require_workflow("outbound")
        event_id = str(event.get("event_id", "")).strip()
        approval_id = str(event.get("approval_id", "")).strip()
        decision = str(event.get("status", "")).strip().lower()
        actor = str(event.get("actor", "")).strip()
        comment = str(event.get("comment", ""))[:1000]
        safe = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
        if (not 1 <= len(event_id) <= 128 or any(ch not in safe for ch in event_id) or
                not 1 <= len(approval_id) <= 128 or any(ch not in safe for ch in approval_id) or
                decision not in {"approved", "rejected"} or not 1 <= len(actor) <= 128 or
                any(ch not in safe + "@" for ch in actor)):
            raise ServiceError(400, "invalid normalized approval callback")
        existing = self.store.one("SELECT * FROM approval_callback_events WHERE event_id=?", (event_id,))
        if existing and existing["payload_hash"] != payload_hash:
            raise ServiceError(409, "approval event id was reused with a different payload")
        transfer = self.store.one("SELECT * FROM outbound_transfers WHERE approval_id=?", (approval_id,))
        if not transfer or transfer["approval_provider"] != "wecom":
            raise ServiceError(404, "enterprise approval request not found")
        callback_actor = f"wecom:{actor}:{event_id}"
        if existing and existing["outcome"] == "processed":
            return {"status":"duplicate", "transfer":self.get_outbound(transfer["id"])}
        if not existing:
            try:
                self.store.execute(
                    "INSERT INTO approval_callback_events(event_id,approval_id,payload_hash,decision,actor,received_at,outcome) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (event_id, approval_id, payload_hash, decision, callback_actor, int(time.time()), "processing"),
                )
            except Exception:
                existing = self.store.one("SELECT * FROM approval_callback_events WHERE event_id=?", (event_id,))
                if not existing or existing["payload_hash"] != payload_hash: raise ServiceError(409, "approval event replay conflict")
        try:
            current = self.get_outbound(transfer["id"])
            if current["state"] == "approved" and decision == "approved":
                result = self.release_approved_outbound(current["id"])
            elif ((current["state"] == "released_to_green" and decision == "approved") or
                  (current["state"] == "approval_rejected" and decision == "rejected")):
                if current.get("approval_actor") != callback_actor:
                    raise ServiceError(409, "approval callback conflicts with an existing decision")
                result = current
            else:
                result = self._apply_outbound_decision(current, decision == "approved",
                                                       comment, callback_actor)
            self.store.execute("UPDATE approval_callback_events SET outcome='processed' WHERE event_id=?", (event_id,))
            return {"status":"processed", "transfer":result}
        except Exception as exc:
            self.store.execute("UPDATE approval_callback_events SET outcome=? WHERE event_id=?",
                               ("error:" + type(exc).__name__, event_id))
            raise

    # ---- 审批连接器：IM 卡片与处理页上的决定、IM 账号绑定 ----------------------------------------
    def connector_status(self) -> Dict:
        """审批连接器链路是否配齐了（地址、证书、两把密钥）；给管理台显示，不是健康检查。"""
        errors = ApprovalConnector(self.settings).errors()
        return {"configured": not errors, "errors": errors}

    def process_connector_event(self, event: Dict, payload_hash: str) -> Dict:
        """审批连接器回传的事件：审批人在 IM 卡片或处理页上做出的决定，或一个 IM 账号绑定码。

        连接器只负责把“谁在哪个会话里操作”与它发出的令牌对上；决定算不算数全部在这里判定：
        令牌对应一个审批人与一个级别，申请必须仍停在那一级，其余规则与门户里审批完全相同。
        """
        self.require_workflow("outbound")
        event = event if isinstance(event, dict) else {}
        kind = str(event.get("type", "")).strip()
        event_id = str(event.get("event_id", "")).strip()
        channel = str(event.get("channel", "")).strip()
        safe = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
        if (event.get("version") != approval_connector.PROTOCOL_VERSION or kind not in {"decision", "bind"} or
                not 1 <= len(event_id) <= 128 or any(ch not in safe for ch in event_id) or
                channel not in approval_workflow.CHANNELS):
            raise ServiceError(400, "invalid approval connector event")
        existing = self.store.one("SELECT * FROM approval_callback_events WHERE event_id=?", (event_id,))
        if existing and existing["payload_hash"] != payload_hash:
            raise ServiceError(409, "connector event id was reused with a different payload")
        if kind == "bind":
            return self._bind_im_account(event, event_id, payload_hash, channel)
        token = str(event.get("token", "")).strip()
        decision = str(event.get("decision", "")).strip().lower()
        comment = str(event.get("comment", ""))                  # 不截断：与门户里一样，超过 1000 个字符直接拒绝
        operator = str(event.get("actor", ""))[:128]
        if (not 16 <= len(token) <= 128 or any(ch not in safe for ch in token) or
                decision not in {"approved", "rejected"} or len(comment) > 1000):
            raise ServiceError(400, "invalid approval connector decision")
        row = self.store.one("SELECT * FROM approval_notifications WHERE token=? AND token<>''", (token,))
        if not row or row["kind"] not in approval_workflow.DECISION_KINDS:
            raise ServiceError(404, "unknown decision token")
        transfer = self.get_outbound(row["request_id"])
        if existing and existing["outcome"] == "processed":
            return {"status": "duplicate", "transfer": transfer}
        request = approval_workflow.request(self.store, row["request_id"])
        if not request or request["state"] != "pending" or request["current_level"] != row["level"] or not row["sent_at"]:
            raise ServiceError(409, "this decision link is no longer valid")
        if existing:
            # 上一次回传在处理途中断了：这个人已经就这一级留下同样的决定，就当作已经处理
            done = self.store.one("SELECT 1 AS ok FROM approval_steps WHERE request_id=? AND level_order=? AND username=? "
                                  "AND decision=? AND created_at>=?", (row["request_id"], row["level"], row["recipient"],
                                                                       decision, existing["received_at"]))
            if done:
                self.store.execute("UPDATE approval_callback_events SET outcome='processed' WHERE event_id=?", (event_id,))
                return {"status": "duplicate", "transfer": transfer}
        else:
            self.store.execute(
                "INSERT INTO approval_callback_events(event_id,approval_id,payload_hash,decision,actor,received_at,outcome) "
                "VALUES(?,?,?,?,?,?,?)",
                (event_id, f"connector:{row['request_id']}", payload_hash, decision,
                 f"{channel}:{operator}", int(time.time()), "processing"))
        try:
            result = self.decide_workflow(transfer, decision == "approved", comment, row["recipient"],
                                          via={"channel": channel, "actor": operator, "event_id": event_id})
        except Exception as exc:
            self.store.execute("UPDATE approval_callback_events SET outcome=? WHERE event_id=?",
                               ("error:" + type(exc).__name__, event_id))
            raise
        self.store.execute("UPDATE approval_callback_events SET outcome='processed' WHERE event_id=?", (event_id,))
        return {"status": "processed", "transfer": result}

    def _bind_im_account(self, event: Dict, event_id: str, payload_hash: str, channel: str) -> Dict:
        """把一个企业微信账号记到发出绑定码的账号上。连接器只转述“谁发来了这个码”，码本身证明操作者拿到了它。
        只有企业微信用绑定码；飞书按账号邮箱定位，不签发绑定码，所以它的回传到不了这里。"""
        code = str(event.get("code", "")).strip().upper()
        address = str(event.get("address", "")).strip()
        if (channel not in approval_workflow.BINDING_CHANNELS or not 4 <= len(code) <= 32 or
                any(ch not in approval_workflow.BINDING_ALPHABET for ch in code) or
                not approval_workflow.IM_ADDRESS.fullmatch(address)):
            raise ServiceError(400, "invalid approval connector binding")
        username = approval_workflow.use_binding(self.store, code, channel, event_id)
        if not username:
            raise ServiceError(404, "unknown or expired binding code")
        column = f"{channel}_userid"
        previous = (self.store.one(f"SELECT {column} AS address FROM users WHERE username=?", (username,)) or {}).get("address") or ""
        self.store.execute_audited(f"UPDATE users SET {column}=? WHERE username=?", (address, username),
                                   error="the IM account could not be recorded",
                                   audit={"request_id": f"approval-bind-{event_id}", "actor": "approval-connector",
                                          "action": "approval.im.bind", "object_id": username, "outcome": "success",
                                          "source_zone": "isolation", "remote_addr": "local",
                                          "details": {"channel": channel, "changed": bool(previous != address)}})
        if previous != address:
            # 绑定到了另一个账号：发到旧账号的决定卡片随之作废
            approval_workflow.revoke_decision_tokens(self.store, username, [channel])
        return {"status": "bound", "username": username, "channel": channel}

    def release_approved_outbound(self, transfer_id: str) -> Dict:
        self.require_runtime_acceptance()
        transfer = self.get_outbound(transfer_id)
        if transfer["state"] == "released_to_green": return transfer
        if transfer["state"] != "approved": raise ServiceError(409, "transfer has no durable approval decision")
        policy = self.outbound_policy()
        if (not policy["enabled"] or policy["approval_provider"] != transfer["approval_provider"] or
                transfer["classification"] not in set(json.loads(policy["allowed_classifications"]))):
            self.outbound_transition(transfer_id, "expired")
            raise ServiceError(409, "current outbound policy no longer permits this transfer")
        if self._s3:
            storage = transfer["storage_path"]
            if storage.startswith("s3://sfss-outbound-released/"):
                target = storage  # 恢复场景：晋升已完成
            else:
                target = self.payload_store.copy(storage, "outbound-released", self._payload_key(transfer_id))
                self.payload_store.delete(storage)
                self.store.execute(
                    "UPDATE outbound_transfers SET storage_path=?,updated_at=? WHERE id=? AND state='approved'",
                    (target, int(time.time()), transfer_id))
            self._seal_payload(target, "outbound_transfers", transfer_id, storage_path=target)
        else:
            target_dir = self.outbound_released / transfer_id; target_dir.mkdir(mode=0o700, exist_ok=True)
            target = target_dir / "payload"; source = Path(transfer["storage_path"])
            try:
                if source.resolve() != target.resolve():
                    if target.exists():
                        if source.exists() or not self._full_integrity(transfer, target):
                            raise ServiceError(409, "ambiguous or invalid approved payload recovery state")
                    else:
                        os.replace(str(source), str(target))
            except Exception as exc:
                if not target.exists(): shutil.rmtree(target_dir, ignore_errors=True)
                if isinstance(exc, ServiceError): raise
                raise ServiceError(503, "could not move approved payload to green release buffer") from exc
            if source.resolve() != target.resolve():
                self.store.execute("UPDATE outbound_transfers SET storage_path=?,updated_at=? WHERE id=? AND state='approved'",
                                   (str(target), int(time.time()), transfer_id))
                shutil.rmtree(source.parent, ignore_errors=True)
            self._seal_payload(target, "outbound_transfers", transfer_id)
        self.outbound_transition(transfer_id, "released_to_green", download_expires_at=int(time.time()) + int(policy["download_ttl_hours"]) * 3600)
        return self.get_outbound(transfer_id)

    def outbound_for_download(self, transfer_id: str, actor: str) -> Dict:
        # An approved release stays personal: only the submitting user (or a
        # platform administrator for recovery) may receive it in green.
        transfer = self.get_outbound(transfer_id)
        if transfer["uploader"] != actor and not self.store.is_global_admin(actor):
            raise ServiceError(404, "outbound transfer not found")
        self._require_active_user(actor)
        if transfer["state"] == "released_to_green" and transfer["download_expires_at"] <= int(time.time()): self.outbound_transition(transfer_id, "expired"); transfer = self.get_outbound(transfer_id)
        if transfer["state"] != "released_to_green": raise ServiceError(409, "outbound transfer is not released to green")
        if not self.outbound_policy()["enabled"]:
            raise ServiceError(409, "outbound downloads are disabled by current platform policy")
        if not self._payload_integrity(transfer):
            self.outbound_transition(transfer_id, "expired")
            raise ServiceError(409, "outbound payload integrity verification failed")
        return transfer

    def rescan_outbound(self, transfer_id: str):
        transfer = self.get_outbound(transfer_id)
        if transfer["state"] != "quarantined":
            raise ServiceError(409, "only quarantined outbound transfers can be rescanned")
        self.outbound_transition(transfer_id, "pending_scan")
        self.queue.submit(self.scan_outbound, transfer_id)

    def expire_outbound(self, transfer_id: str):
        transfer = self.get_outbound(transfer_id)
        if transfer["state"] == "expired": return
        if "expired" not in OUTBOUND_TRANSITIONS[transfer["state"]]:
            raise ServiceError(409, "outbound transfer cannot expire in its current state")
        self.outbound_transition(transfer_id, "expired")

    # ---------------------------------------------------------------- approval preview
    # A bounded, evidence-only view of an isolated outbound payload for the
    # approver. It never streams the whole file and reuses the conservative
    # structure checks the classifier already trusts.
    PREVIEW_TEXT_BYTES = 4096
    PREVIEW_HEX_BYTES = 512
    PREVIEW_GDS_HEAD_BYTES = 1024 * 1024
    PREVIEW_MAX_TEXT = 64 * 1024

    def outbound_preview(self, transfer_id: str, actor: str) -> Dict:
        self.require_workflow("outbound")
        self.require_runtime_acceptance()
        if not (self.store.is_approver(actor) or self.store.is_global_admin(actor)):
            raise ServiceError(403, "platform approver required")
        transfer = self.get_outbound(transfer_id)
        if transfer["state"] not in {"pending_approval", "quarantined"}:
            raise ServiceError(409, "preview is available only while awaiting approval or quarantined")
        session = self.store.one("SELECT expected_sha256 FROM upload_sessions WHERE object_id=?", (transfer_id,))
        expected = (session or {}).get("expected_sha256") if session else None
        record = {
            "id": transfer["id"], "filename": transfer["filename"], "size": transfer["size"],
            "sha256": transfer["sha256"], "media_type": transfer["media_type"],
            "type_conflict": bool(transfer["type_conflict"]),
            "classification": transfer["classification"], "state": transfer["state"],
            "scan_detail": transfer["scan_detail"], "purpose": transfer.get("purpose") or "",
            "expected_sha256": expected,
            "hash_commitment": ("matched" if expected == transfer["sha256"]
                                else "not_declared" if not expected else "mismatch"),
        }
        try:
            descriptor = os.open(str(self.payload_file(transfer["storage_path"])),
                                 os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            raise ServiceError(409, "preview payload is unavailable") from exc
        try:
            head = os.read(descriptor, self.PREVIEW_GDS_HEAD_BYTES)
        finally:
            os.close(descriptor)
        if transfer["classification"] == "GDS":
            record.update(self._gds_summary(head))
        elif transfer["classification"] == "FPGA_BITFILE":
            record.update(self._fpga_summary(head))
        elif transfer["media_type"] == "text/plain":
            text = head[:self.PREVIEW_TEXT_BYTES].decode("utf-8", errors="replace")
            text = "".join(ch if ch in "\n\t" or ord(ch) >= 0x20 else "·" for ch in text)
            record.update({"kind": "text", "preview": text[:self.PREVIEW_MAX_TEXT]})
        else:
            record.update(self._hex_summary(head[:self.PREVIEW_HEX_BYTES]))
        encoded = json.dumps(record, ensure_ascii=False)
        if len(encoded) > 128 * 1024:
            raise ServiceError(500, "preview payload exceeded its bound")
        return record

    @classmethod
    def _gds_summary(cls, head: bytes) -> Dict:
        """审批证据预览里的 GDSII 一段：解析与结构摘要（structure.py）共用同一份头部解析。"""
        parsed = structure.parse_gds(head)
        if parsed is None:
            return cls._hex_summary(head[:cls.PREVIEW_HEX_BYTES])
        return {"kind": "gds", "preview": "\n".join(filter(None, [
            f"GDSII 版本: {parsed['version']}" if parsed["version"] is not None else None,
            f"库名 (LIBNAME): {parsed['libname']}" if parsed["libname"] else None,
            f"单元数 (BGNSTR): {parsed['structures']}{'+' if parsed['truncated'] else ''}{'（头部截断，仅统计前 1 MiB）' if parsed['truncated'] else ''}",
            f"首批单元名: {', '.join(parsed['names'])}" if parsed["names"] else None,
        ])) or "(GDSII 结构已识别但头部无摘要字段)"}

    @classmethod
    def _fpga_summary(cls, head: bytes) -> Dict:
        parsed = structure.parse_fpga(head)
        if parsed is None:
            return cls._hex_summary(head[:cls.PREVIEW_HEX_BYTES])
        lines = [f"{label}: {value}" for label, value in parsed["fields"] if value]
        if parsed["bit_length"] is not None: lines.append(f"位流数据长度: {parsed['bit_length']} 字节")
        return {"kind": "fpga", "preview": "\n".join(lines) or "(FPGA 位流容器已识别)"}

    @staticmethod
    def _hex_summary(data: bytes) -> Dict:
        lines = []
        for base in range(0, len(data), 16):
            block = data[base:base + 16]
            hex_part = " ".join(f"{byte:02x}" for byte in block)
            ascii_part = "".join(chr(byte) if 0x20 <= byte < 0x7f else "." for byte in block)
            lines.append(f"{base:08x}  {hex_part:<47}  {ascii_part}")
        return {"kind": "hex", "preview": "\n".join(lines) or "(空文件)"}

    # ---- 文件结构摘要（通知与待办共用；不含文件内容）--------------------------------------------
    STRUCTURE_SPOOL_MAX_BYTES = 256 * 1024 * 1024   # 对象存储上的文件不超过这个大小才落盘解析结构

    # ---- 敏感内容关键词：管理员在管理台维护，保存即生效，不计入配置指纹 ------------------------------------
    def sensitive_keywords(self) -> list:
        """管理员维护的敏感内容关键词。存的内容损坏时按空表处理——内置规则照常运行，不让一份坏数据挡住通知；
        写入接口严格校验，正常情况下存不进坏数据。"""
        try:
            return sensitive.normalize_keywords(json.loads(self.store.get_config(sensitive.KEY, "[]")))
        except (ValueError, TypeError, sensitive.KeywordError):
            return []

    def set_sensitive_keywords(self, words, actor: str, audit=None) -> list:
        clean = sensitive.normalize_keywords(words)
        self.store.set_config(sensitive.KEY, json.dumps(clean, ensure_ascii=False), actor)
        if audit is not None:
            # 关键词本身（项目代号、客户名称）不进审计详情，只记条数：审计日志的可见范围比管理台大
            self.store.audit(**{**audit, "details": {"count": len(clean)}})
        return clean

    def structure_summary(self, transfer: Dict) -> Dict:
        """审批人判断申请时要看的文件“形状”：类型、结构事实（structure.py）与敏感内容检查结果（sensitive.py），
        不含正文、单元格或十六进制转储。

        文件读不到、或在对象存储上且过大时只报类型并写明原因，绝不因此让通知或待办失败。
        """
        result = {"file_type": structure.file_type(transfer), "facts": [], "sensitive": []}
        storage = str(transfer.get("storage_path") or "")
        if not storage:
            result["facts"] = ["文件已按保留策略清除"]
            return result
        spooled = None
        try:
            if storage.startswith("s3://"):
                if int(transfer.get("size") or 0) > self.STRUCTURE_SPOOL_MAX_BYTES:
                    result["facts"] = [f"文件在对象存储上且超过 {structure.human_size(self.STRUCTURE_SPOOL_MAX_BYTES)}，未解析结构"]
                    return result
                spooled = self.payload_file(storage)
            with structure.PayloadSource(spooled if spooled is not None else self.payload_file(storage)) as source:
                result["facts"] = structure.facts(transfer, source)
                if str(transfer.get("media_type") or "") == "text/plain" and result["facts"][:1] != ["空文件"]:
                    try:                                   # 检查失败要让人看见，不能悄悄变成“没有这一项”
                        result["sensitive"] = sensitive.facts(sensitive.scan(source, self.sensitive_keywords()))
                    except Exception as exc:
                        result["sensitive"] = [f"敏感内容检查没有完成（{type(exc).__name__}）"]
        except OSError:
            result["facts"] = ["文件暂时读不到，未解析结构"]
        finally:
            self._discard_spool(spooled, storage)
        return result

    def approval_evidence(self, transfer_id: str, actor: str) -> Dict:
        """「待我审批」里点开一份申请时看到的证据：文件类型、结构摘要、编号。只有当前级别的审批人能看。"""
        pending = next((item for item in approval_workflow.pending_for(self.store, actor) if item["id"] == transfer_id), None)
        if pending is None:
            raise ServiceError(404, "approval request not found")
        transfer = self.get_outbound(transfer_id)
        summary = self.structure_summary(transfer)
        return {"id": transfer_id, "reference": pending["reference"], "file_type": summary["file_type"],
                "facts": summary["facts"], "sensitive": summary.get("sensitive") or []}

    def rescan(self, object_id: str):
        self.require_workflow("inbound")
        obj = self.get_object(object_id)
        if obj["state"] != "quarantined":
            raise ServiceError(409, "only quarantined objects can be rescanned")
        self.transition(object_id, "pending_scan")
        self.queue.submit(self.scan_object, object_id)

    def expire_object(self, object_id: str):
        self.require_workflow("inbound")
        obj = self.get_object(object_id)
        if obj["state"] == "expired":
            return
        if "expired" not in ALLOWED_TRANSITIONS[obj["state"]]:
            raise ServiceError(409, "object cannot expire while scanning")
        self.transition(object_id, "expired")

    def upload(self, filename: str, stream: BinaryIO, size: int, actor: str,
               audit=None) -> Dict:
        self.require_workflow("inbound")
        self._require_active_user(actor)
        if not self._valid_filename(filename): raise ServiceError(400, "invalid filename")
        max_upload_bytes = int(self.store.get_config("max_upload_bytes", str(self.settings.max_upload_bytes)))
        if size <= 0 or size > max_upload_bytes:
            raise ServiceError(413, "invalid or excessive content length")
        self.require_storage_capacity(size)
        object_id = str(uuid.uuid4())
        target_dir = self.isolation / object_id
        if not self._s3: target_dir.mkdir(mode=0o700)
        target = target_dir / "payload"
        digest = hashlib.sha256()
        prefix = b""
        written = 0
        temporary = self.upload_staging / f"tmp-{object_id}"
        try:
            with (temporary if self._s3 else target).open("xb") as output:
                while written < size:
                    block = stream.read(min(1024 * 1024, size - written))
                    if not block:
                        break
                    written += len(block)
                    digest.update(block)
                    if len(prefix) < 8192:
                        prefix += block[:8192 - len(prefix)]
                    output.write(block)
            if self._s3:
                with temporary.open("rb") as payload_stream:
                    target = self.payload_store.put(payload_stream, written,
                                                    "inbound-isolation", self._payload_key(object_id))
                temporary.unlink(missing_ok=True)
            if not self._s3: target.chmod(0o600)
            if written != size:
                raise ServiceError(400, "request body shorter than Content-Length")
            detected, extra_ext = self._detect(prefix)
            conflict = extension_conflicts(filename, detected, extra_ext)
            now = int(time.time())
            statement = (
                "INSERT INTO objects(id,uploader,filename,size,sha256,media_type,type_known,type_conflict,state,storage_path,created_at,updated_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (object_id, actor, filename, written, digest.hexdigest(), detected.media_type,
                 int(detected.known), int(conflict), "pending_scan", str(target), now, now,
                 now + int(self.store.get_config("retention_seconds", str(self.settings.retention_seconds)))),
            )
            audited = (dict(audit) if audit is not None else {
                "request_id":f"object-upload-{object_id}", "actor":actor,
                "action":"object.upload", "object_id":object_id,
                "outcome":"accepted",
                "source_zone": sorted(self.settings.zone_registry.zones_with("inbound_upload"))[0],
                "remote_addr":"local", "details":{}})
            audited["object_id"] = object_id
            details = dict(audited.get("details") or {})
            details.update({"sha256":digest.hexdigest(), "size":written,
                            "media_type":detected.media_type, "type_conflict":bool(conflict)})
            audited["details"] = details
            self.store.transaction_audited((statement,), audit=audited)
        except Exception:
            if not self.store.one("SELECT id FROM objects WHERE id=?", (object_id,)):
                shutil.rmtree(target_dir, ignore_errors=True)
            raise
        self.queue.submit(self.scan_object, object_id)
        return self.get_object(object_id)

    @staticmethod
    def log_scan_disposition(object_id, direction, target, raw):
        if target not in {"quarantined", "rejected"}:
            return
        try:
            details = json.loads(raw) if isinstance(raw, str) else raw
        except (ValueError, TypeError):
            details = []
        logging.getLogger("sfss.scan").warning("scan_disposition %s", json.dumps({
            "object_id": object_id, "direction": direction, "state": target,
            "reason": details or [{"scanner":"pipeline", "status":"error", "detail":"no scan detail recorded"}]
        }, ensure_ascii=True, sort_keys=True))

    def transition(self, object_id: str, target: str, scan_detail=None):
        self.require_workflow("inbound")
        current = self.get_object(object_id)
        if target not in ALLOWED_TRANSITIONS[current["state"]]:
            raise RuntimeError(f"invalid state transition {current['state']} -> {target}")
        detail = current["scan_detail"] if scan_detail is None else json.dumps(scan_detail, sort_keys=True)
        audit_details = {"from":current["state"], "to":target}
        if scan_detail is not None: audit_details["scan_detail"] = scan_detail
        self.store.execute_audited(
            "UPDATE objects SET state=?,updated_at=?,cancel_requested=0,scan_detail=? WHERE id=? AND state=?",
            (target, int(time.time()), detail, object_id, current["state"]),
            error="concurrent object state transition rejected",
            audit={"request_id":f"state-{object_id}-{target}", "actor":"system",
                   "action":"object.state_changed",
                   "object_id":object_id, "outcome":"success", "source_zone":"isolation",
                   "remote_addr":"local", "details":audit_details})
        self.log_scan_disposition(object_id, "inbound", target, detail)

    def scan_object(self, object_id: str):
        try:
            self.transition(object_id, "scanning")
        except RuntimeError:
            obj = self.get_object(object_id)
            self.store.audit(request_id=f"scan-duplicate-{object_id}", actor="system", action="scan.duplicate_ignored",
                             object_id=object_id, outcome="ignored",
                             source_zone="isolation", remote_addr="local", details={"state": obj["state"]})
            return
        path = None; storage = ""
        try:
            obj = self.get_object(object_id)
            storage = obj["storage_path"]
            path = self.payload_file(storage)
            runtime_errors = self.runtime_acceptance_errors()
            if runtime_errors:
                details = [{"scanner":"runtime-policy", "status":"error",
                            "detail":"production runtime configuration is not accepted"}]
                self.transition(object_id, "quarantined", details)
                self.store.audit(request_id=f"scan-{object_id}", actor="system", action="scan.complete",
                                 object_id=object_id, outcome="quarantined",
                                 source_zone="isolation", remote_addr="local", details={"results":details})
                return
            if not self._full_integrity(obj, path):
                details = [{"scanner":"integrity","status":"error","detail":"payload changed after upload"}]
                self.transition(object_id, "quarantined", details)
                self.store.audit(request_id=f"scan-{object_id}", actor="system", action="scan.complete",
                                 object_id=object_id, outcome="quarantined",
                                 source_zone="isolation", remote_addr="local", details={"results":details})
                return
            results = self._run_scanners(path, object_id)
            details = [{"scanner": r.scanner, "status": r.status, "detail": r.detail} for r in results]
            if not obj["type_known"]:
                details.append({"scanner":"type-policy", "status":"error", "detail":"unknown file content type"})
            if obj["type_conflict"]:
                details.append({"scanner":"type-policy", "status":"error", "detail":"filename extension conflicts with detected content type"})
            if any(r.status == "infected" for r in results):
                target = "rejected"
            elif any(r.status != "clean" for r in results) or not obj["type_known"] or obj["type_conflict"]:
                target = "quarantined"
            elif not self._full_integrity(obj, path):
                details.append({"scanner":"post-scan-integrity", "status":"error",
                                "detail":"payload changed while scanners were running"})
                target = "quarantined"
            else:
                if self._s3:
                    released_path = self.payload_store.copy(obj["storage_path"], "inbound-released",
                                                            self._payload_key(object_id))
                    self.payload_store.delete(obj["storage_path"])
                    self.store.execute("UPDATE objects SET storage_path=? WHERE id=?",
                                       (released_path, object_id))
                    self._seal_payload(released_path, "objects", object_id, storage_path=released_path)
                else:
                    released_dir = self.released / object_id
                    released_dir.mkdir(mode=0o700)
                    released_path = released_dir / "payload"
                    os.replace(str(path), str(released_path))
                    shutil.rmtree(path.parent, ignore_errors=True)
                    self.store.execute("UPDATE objects SET storage_path=? WHERE id=?", (str(released_path), object_id))
                    self._seal_payload(released_path, "objects", object_id)
                target = "released"
            self.transition(object_id, target, details)
            self.store.audit(request_id=f"scan-{object_id}", actor="system", action="scan.complete",
                             object_id=object_id, outcome=target,
                             source_zone="isolation", remote_addr="local", details={"results": details})
        except ScanCancelled:
            try:
                current = self.get_object(object_id)
                if current["state"] == "scanning":
                    self.transition(object_id, "quarantined", self.CANCEL_DETAIL)
            finally:
                current = self.get_object(object_id)
                self.store.audit(request_id=f"scan-{object_id}", actor="system", action="scan.cancelled",
                                 object_id=object_id, outcome=current["state"],
                                 source_zone="isolation", remote_addr="local",
                                 details={"results": self.CANCEL_DETAIL})
            return
        except Exception as exc:
            # Any pipeline exception is fail-closed. A scanning object remains inaccessible.
            try:
                current = self.get_object(object_id)
                if current["state"] == "scanning":
                    self.transition(object_id, "quarantined", [{"scanner": "pipeline", "status": "error", "detail": type(exc).__name__}])
            finally:
                obj = self.get_object(object_id)
                self.store.audit(request_id=f"scan-{object_id}", actor="system", action="scan.error",
                                 object_id=object_id, outcome=obj["state"],
                                 source_zone="isolation", remote_addr="local", details={"error": type(exc).__name__})
        finally:
            if storage.startswith("s3://"):
                self._discard_spool(path, storage)

    def get_object(self, object_id: str) -> Dict:
        self.require_workflow("inbound")
        obj = self.store.one("SELECT * FROM objects WHERE id=?", (object_id,))
        if not obj:
            raise ServiceError(404, "object not found")
        return obj

    def object_for_download(self, object_id: str, actor: str) -> Dict:
        self.require_workflow("inbound")
        obj = self.get_object(object_id)
        if obj["uploader"] != actor and not self.store.is_global_admin(actor):
            raise ServiceError(404, "object not found")
        if obj["expires_at"] <= int(time.time()) and obj["state"] != "expired":
            self.transition(object_id, "expired")
            obj = self.get_object(object_id)
        if obj["state"] != "released":
            raise ServiceError(409, "object is not released")
        if not self._payload_integrity(obj):
            self.transition(object_id, "expired")
            raise ServiceError(409, "payload integrity verification failed")
        return obj

    def _payload_integrity(self, record: Dict) -> bool:
        storage_path = record.get("storage_path", "")
        if not storage_path: return False
        if storage_path.startswith("s3://"):
            try:
                stat = self.payload_store.stat(storage_path)
            except StorageError:
                return False
            if stat["size"] != record["size"]: return False
            if (record.get("integrity_mtime_ns") == stat["mtime_ns"] and
                    record.get("integrity_ctime_ns") == stat["ctime_ns"]):
                return True
            try:
                self.payload_store.verify_hash(storage_path, record["sha256"])
            except (StorageError, StorageIntegrityError):
                return False
            table = "outbound_transfers" if "classification" in record else "objects"
            self._seal_payload(None, table, record["id"], storage_path=storage_path)
            return True
        root = self.settings.data_dir.resolve(); path = Path(storage_path).resolve()
        try: inside = os.path.commonpath((str(root), str(path))) == str(root)
        except ValueError: inside = False
        if not inside or not path.is_file(): return False
        stat = path.stat()
        if stat.st_size != record["size"]: return False
        if (record.get("integrity_mtime_ns") == stat.st_mtime_ns and
                record.get("integrity_ctime_ns") == stat.st_ctime_ns):
            return True
        valid = self._full_integrity(record, path)
        if valid:
            table = "outbound_transfers" if "classification" in record else "objects"
            self._seal_payload(path, table, record["id"])
        return valid

    @staticmethod
    def _full_integrity(record: Dict, path) -> bool:
        if str(path).startswith("s3://"):
            try:
                from .payload_store import build_payload_store as _bps  # pragma: no cover
            except Exception:
                return False
        digest = hashlib.sha256(); size = 0
        try: descriptor = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError: return False
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode): return False
            while True:
                block = os.read(descriptor, 1024 * 1024)
                if not block: break
                size += len(block); digest.update(block)
            after = os.fstat(descriptor)
            stable = ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                       before.st_ctime_ns) ==
                      (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                       after.st_ctime_ns))
            return stable and size == record["size"] and digest.hexdigest() == record["sha256"]
        finally:
            os.close(descriptor)

    def harden_existing_storage_permissions(self) -> Dict[str, int]:
        stats = {"sealed":0, "isolated":0, "invalid":0, "stale_parts_removed":0}
        released_roots = tuple(root.resolve() for root in
                               (([self.released] if self.workflow_enabled("inbound") else []) +
                                ([self.outbound_released] if self.workflow_enabled("outbound") else [])))
        data_root = self.settings.data_dir.resolve()
        tables = ((["objects"] if self.workflow_enabled("inbound") else []) +
                  (["outbound_transfers"] if self.workflow_enabled("outbound") else []))
        for table in tables:
            for record in self.store.all(f"SELECT * FROM {table} WHERE storage_path!=''"):
                if record["storage_path"].startswith("s3://"):
                    try:
                        self.payload_store.verify_hash(record["storage_path"], record["sha256"])
                    except (StorageError, StorageIntegrityError):
                        stats["invalid"] += 1
                    continue
                path = Path(record["storage_path"]).resolve()
                try: inside = os.path.commonpath((str(data_root), str(path))) == str(data_root)
                except ValueError: inside = False
                if not inside or not path.is_file() or path.is_symlink():
                    stats["invalid"] += 1; continue
                released = any(os.path.commonpath((str(root), str(path))) == str(root) for root in released_roots)
                expected_mode = 0o400 if released else 0o600
                if self.settings.environment == "production" and path.stat().st_mode & 0o777 != expected_mode:
                    stats["invalid"] += 1; continue
                if not self._full_integrity(record, path):
                    stats["invalid"] += 1; continue
                if released:
                    stat = path.stat()
                    already_sealed = (
                        stat.st_mode & 0o777 == 0o400 and stat.st_size == record["size"] and
                        record.get("integrity_mtime_ns") == stat.st_mtime_ns and
                        record.get("integrity_ctime_ns") == stat.st_ctime_ns
                    )
                    if already_sealed:
                        stats["sealed"] += 1; continue
                    self._seal_payload(path, table, record["id"]); stats["sealed"] += 1
                else:
                    path.chmod(0o600); stats["isolated"] += 1
        spool_root = self.upload_staging / "s3-spool"
        if spool_root.exists():
            stale = int(time.time()) - 6 * 3600
            for spooled in spool_root.rglob("*"):
                if spooled.is_file() and spooled.stat().st_mtime < stale:
                    spooled.unlink(missing_ok=True)
        stats["stale_parts_removed"] = self.store.execute(
            "DELETE FROM upload_parts WHERE upload_id IN "
            "(SELECT id FROM upload_sessions WHERE state IN ('completed','cancelled','expired'))"
        )
        for part in self.store.all(
            "SELECT p.* FROM upload_parts p JOIN upload_sessions s ON s.id=p.upload_id "
            "WHERE s.state IN ('uploading','completing')"
        ):
            path = Path(part["storage_path"]).resolve()
            try: inside = os.path.commonpath((str(data_root), str(path))) == str(data_root)
            except ValueError: inside = False
            if not inside or not path.is_file() or path.is_symlink() or not self._full_integrity(part, path):
                stats["invalid"] += 1; continue
            if self.settings.environment == "production" and path.stat().st_mode & 0o777 != 0o600:
                stats["invalid"] += 1; continue
            path.chmod(0o600); stats["isolated"] += 1
        return stats

    def _seal_payload(self, path, table: str, object_id: str, storage_path=None):
        if table not in {"objects", "outbound_transfers"}: raise ValueError("invalid payload table")
        storage = storage_path or str(path)
        if storage.startswith("s3://"):
            stat = self.payload_store.stat(storage)
            mtime, ctime = stat["mtime_ns"], stat["ctime_ns"]
        else:
            Path(path).chmod(0o400)
            stat = Path(path).stat()
            mtime, ctime = stat.st_mtime_ns, stat.st_ctime_ns
        self.store.execute(f"UPDATE {table} SET integrity_mtime_ns=?,integrity_ctime_ns=? WHERE id=?",
                           (mtime, ctime, object_id))

    def expire_due(self) -> int:
        if not self.workflow_enabled("inbound"): return 0
        now = int(time.time())
        due = self.store.all("SELECT id,state FROM objects WHERE expires_at<=? AND state IN ('pending_scan','quarantined','released','rejected')", (now,))
        for obj in due:
            self.transition(obj["id"], "expired")
        return len(due)

    def run_maintenance(self) -> Dict[str, int]:
        now = int(time.time())
        stats = {"inbound_expired": self.expire_due(), "outbound_expired": 0,
                 "upload_sessions_expired": 0, "auth_sessions_purged": 0, "payloads_purged": 0,
                 "service_tokens_expired": 0, "approved_release_retried": 0,
                 "approved_release_errors": 0, "integration_nonces_purged": 0,
                 "scan_jobs_purged": 0}
        # 存储空间提醒与两个方向是否启用无关，放在最前面：后面的任何一步出错都不会漏掉它。
        stats.update(self.storage_alert_check(now))
        # 下载留下的 S3 暂存副本：超过闲置时间的删掉，不然每下载一次数据目录就多一份同样大的文件。
        stats["spool_removed"] = self.sweep_spool(now)
        stats["auth_sessions_purged"] = self.store.execute_audited_counted(
            "DELETE FROM auth_sessions WHERE revoked=1 OR expires_at<=?", (now,),
            audit_factory=lambda count: {
                "request_id":f"maintenance-session-purge-{now}", "actor":"system",
                "action":"session.records_purged", "object_id":None,
                "outcome":"success", "source_zone":"maintenance", "remote_addr":"local",
                "details":{"purged":count, "criteria":"revoked_or_expired"}})
        stats["service_tokens_expired"] = self.store.execute_audited_counted(
            "UPDATE service_tokens SET revoked=1 WHERE revoked=0 AND expires_at<=?", (now,),
            audit_factory=lambda count: {
                "request_id":f"maintenance-service-token-expiry-{now}", "actor":"system",
                "action":"service_token.expired", "object_id":None,
                "outcome":"success", "source_zone":"maintenance", "remote_addr":"local",
                "details":{"revoked":count, "criteria":"expires_at"}})
        stats["integration_nonces_purged"] = self.store.execute(
            "DELETE FROM integration_nonces WHERE expires_at<=?", (now,)
        )
        stale_uploads = self.store.all(
            "SELECT * FROM upload_sessions WHERE state IN ('uploading','completing') AND expires_at<=?", (now,)
        )
        for upload in stale_uploads:
            with self._upload_lock(upload["id"]):
                try:
                    self.store.execute_audited(
                        "UPDATE upload_sessions SET state='expired',updated_at=? "
                        "WHERE id=? AND state IN ('uploading','completing')",
                        (now, upload["id"]), error="upload session changed during expiry",
                        audit={"request_id":f"upload-expired-{upload['id']}", "actor":"system",
                               "action":"upload.session.expired",
                               "object_id":upload.get("object_id"), "outcome":"success",
                               "source_zone":"maintenance", "remote_addr":"local",
                               "details":{"upload_id":upload["id"],
                                          "direction":upload["direction"]}})
                    shutil.rmtree(self.upload_staging / upload["id"], ignore_errors=True)
                    self.store.execute("DELETE FROM upload_parts WHERE upload_id=?", (upload["id"],))
                    self._forget_upload_lock(upload["id"])
                    stats["upload_sessions_expired"] += 1
                except RuntimeError:
                    continue
        scan_cutoff = now - max(60, self.settings.scan_timeout_seconds)
        if self.workflow_enabled("inbound"):
            for obj in self.store.all("SELECT id FROM objects WHERE state='scanning' AND updated_at<=?", (scan_cutoff,)):
                self.transition(obj["id"], "quarantined", [{"scanner":"maintenance","status":"error","detail":"scan timeout"}])
        outbound_rows = self.store.all(
                "SELECT id,state FROM outbound_transfers WHERE state IN ('scanning','classified') AND updated_at<=?",
                (scan_cutoff,)) if self.workflow_enabled("outbound") else []
        for transfer in outbound_rows:
            detail = ("scan timeout" if transfer["state"] == "scanning" else
                      "approval submission interrupted after classification")
            self.outbound_transition(
                transfer["id"], "quarantined",
                scan_detail=json.dumps([{"scanner":"maintenance", "status":"error", "detail":detail}]))
        approved_rows = (self.store.all("SELECT id FROM outbound_transfers WHERE state='approved'")
                         if self.workflow_enabled("outbound") else [])
        for transfer in approved_rows:
            try:
                self.release_approved_outbound(transfer["id"]); stats["approved_release_retried"] += 1
            except ServiceError:
                stats["approved_release_errors"] += 1
        outbound_due = self.store.all("""SELECT id FROM outbound_transfers WHERE
          (state='pending_approval' AND approval_expires_at IS NOT NULL AND approval_expires_at<=?) OR
          (state='released_to_green' AND download_expires_at IS NOT NULL AND download_expires_at<=?) OR
          (state IN ('pending_scan','quarantined','approved','approval_rejected') AND retention_expires_at IS NOT NULL AND retention_expires_at<=?)""",
          (now, now, now)) if self.workflow_enabled("outbound") else []
        for transfer in outbound_due:
            self.expire_outbound(transfer["id"]); stats["outbound_expired"] += 1
        stats.update(self.service_approvals(now))
        cutoff = now - max(0, self.settings.purge_grace_seconds)
        purge_tables = (([("objects", "object.payload_purged")] if self.workflow_enabled("inbound") else []) +
                        ([("outbound_transfers", "outbound.payload_purged")] if self.workflow_enabled("outbound") else []))
        for table, action in purge_tables:
            rows = self.store.all(f"SELECT id,storage_path FROM {table} WHERE state='expired' AND updated_at<=? AND storage_path!=''", (cutoff,))
            for row in rows:
                self._purge_payload(row)
                self.store.execute_audited(
                    f"UPDATE {table} SET storage_path='' WHERE id=?", (row["id"],),
                    error="expired payload record disappeared during purge",
                    audit={"request_id":f"purge-{row['id']}", "actor":"system", "action":action,
                           "object_id":row["id"],
                           "outcome":"success", "source_zone":"maintenance",
                           "remote_addr":"local", "details":{}})
                stats["payloads_purged"] += 1
        if hasattr(self.queue, "purge_completed"):
            stats["scan_jobs_purged"] = self.queue.purge_completed(now - 7 * 24 * 3600)
        self.last_maintenance_at = now; self.last_maintenance_error = ""
        return stats

    def fail_scan_job(self, kind: str, object_id: str, error: str):
        """Fail closed after the durable queue exhausts all delivery attempts."""
        detail = [{"scanner":"queue","status":"error","detail":f"job failed after retries: {error}"}]
        if kind == "scan_object":
            current = self.get_object(object_id)
            if current["state"] == "pending_scan": self.transition(object_id, "scanning")
            current = self.get_object(object_id)
            if current["state"] == "scanning": self.transition(object_id, "quarantined", detail)
        elif kind == "scan_outbound":
            current = self.get_outbound(object_id)
            if current["state"] == "pending_scan": self.outbound_transition(object_id, "scanning")
            current = self.get_outbound(object_id)
            if current["state"] in {"scanning", "classified"}:
                self.outbound_transition(object_id, "quarantined", scan_detail=json.dumps(detail, sort_keys=True))

    def recover_interrupted_jobs(self) -> Dict[str, int]:
        stats = {"inbound_requeued":0, "outbound_requeued":0, "interrupted_quarantined":0,
                 "upload_completions_recovered":0, "upload_completions_reset":0,
                 "terminal_upload_staging_cleaned":0}
        for session in self.store.all("SELECT * FROM upload_sessions WHERE state='completing'"):
            record = self._registered_upload_record(session)
            if record:
                self._finalize_upload_session(session, record["id"])
                stats["upload_completions_recovered"] += 1
                continue
            object_id = session.get("object_id")
            if object_id:
                target_root = (self.isolation if session["direction"] == "inbound" else
                               self.outbound_isolation)
                shutil.rmtree(target_root / object_id, ignore_errors=True)
            assembled = self.upload_staging / session["id"] / "assembled.tmp"
            assembled.unlink(missing_ok=True)
            self.store.execute_audited(
                "UPDATE upload_sessions SET state='uploading',updated_at=? "
                "WHERE id=? AND state='completing'", (int(time.time()), session["id"]),
                error="interrupted upload completion changed during recovery",
                audit={"request_id":f"upload-reset-{session['id']}", "actor":"system",
                       "action":"upload.session.completion_reset",
                       "object_id":object_id, "outcome":"quarantined", "source_zone":"startup",
                       "remote_addr":"local", "details":{"upload_id":session["id"],
                       "direction":session["direction"], "reason":"object registration incomplete"}})
            stats["upload_completions_reset"] += 1
        for session in self.store.all(
                "SELECT id FROM upload_sessions WHERE state IN ('completed','cancelled','expired')"):
            staging = self.upload_staging / session["id"]
            if staging.exists():
                shutil.rmtree(staging, ignore_errors=True)
                stats["terminal_upload_staging_cleaned"] += 1
            self.store.execute("DELETE FROM upload_parts WHERE upload_id=?", (session["id"],))
        inbound_scanning = (self.store.all("SELECT id FROM objects WHERE state='scanning'")
                            if self.workflow_enabled("inbound") else [])
        for obj in inbound_scanning:
            self.transition(obj["id"], "quarantined", [{"scanner":"startup","status":"error","detail":"scan interrupted by service restart"}])
            stats["interrupted_quarantined"] += 1
        outbound_scanning = (self.store.all(
                "SELECT id,state FROM outbound_transfers WHERE state IN ('scanning','classified')")
                if self.workflow_enabled("outbound") else [])
        for transfer in outbound_scanning:
            detail = ("scan interrupted by service restart" if transfer["state"] == "scanning" else
                      "approval submission interrupted after classification")
            self.outbound_transition(
                transfer["id"], "quarantined",
                scan_detail=json.dumps([{"scanner":"startup", "status":"error", "detail":detail}]))
            stats["interrupted_quarantined"] += 1
        inbound_pending = (self.store.all("SELECT id FROM objects WHERE state='pending_scan'")
                           if self.workflow_enabled("inbound") else [])
        for obj in inbound_pending:
            self.queue.submit(self.scan_object, obj["id"]); stats["inbound_requeued"] += 1
        outbound_pending = (self.store.all("SELECT id FROM outbound_transfers WHERE state='pending_scan'")
                            if self.workflow_enabled("outbound") else [])
        for transfer in outbound_pending:
            self.queue.submit(self.scan_outbound, transfer["id"]); stats["outbound_requeued"] += 1
        return stats

    def _purge_payload(self, record: Dict):
        storage_path = record.get("storage_path", "")
        if not storage_path: return
        if storage_path.startswith("s3://"):
            archive_path = None
            if self.settings.s3_archive_enabled:
                # 过期件归档：保留期满后转存 archive 桶（键含对象与来源桶，供追溯），
                # 归档桶自身的老化策略由运维在 MinIO 侧配置生命周期规则管理。
                bucket, key = self.payload_store.parse(storage_path)
                archive_path = self.payload_store.copy(
                    storage_path, "archive",
                    f"expired/{record.get('id')}/{bucket}/{key}")
                self.payload_store.delete(storage_path)
                self.store.audit(request_id=f"archive-{record.get('id')}", actor="system",
                                 action="payload.archived", object_id=record.get("id"),
                                 outcome="success", source_zone="maintenance", remote_addr="local",
                                 details={"archive_path": archive_path,
                                          "source_path": storage_path})
                return
            self.payload_store.delete(storage_path); return
        root = self.settings.data_dir.resolve(); path = Path(storage_path).resolve()
        try: inside = os.path.commonpath((str(root), str(path))) == str(root)
        except ValueError: inside = False
        if not inside:
            raise RuntimeError("refusing to purge payload outside SFSS data directory")
        if path.is_file(): path.unlink()
        parent = path.parent
        if parent != root and parent.exists(): shutil.rmtree(parent)
