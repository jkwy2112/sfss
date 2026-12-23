"""Offline integrity verification and backup/restore operations for SFSS data."""
import argparse
from dataclasses import replace
import fcntl
import hashlib
import hmac
import io
import json
import os
import platform
import re
from pathlib import Path, PurePosixPath
import shutil
import tarfile
import tempfile
import time
import sqlite3
import stat

from .config import Settings
from .db import Store
from .auth import EMERGENCY_ADMIN, LocalAuthenticator
from .scanners import build_scanners
from . import __version__
from . import access_policy


class OperationError(RuntimeError):
    pass


def acquire_runtime_lock(data_dir: Path):
    data_dir.mkdir(parents=True, exist_ok=True, mode=0o700); data_dir.chmod(0o700)
    path = data_dir / "runtime.lock"
    handle = path.open("a+b"); path.chmod(0o600)
    try: fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        handle.close(); raise OperationError("SFSS data directory is in use; stop the service first") from exc
    return handle


def _sha256(path: Path):
    digest = hashlib.sha256(); size = 0
    try: descriptor = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc: raise OperationError(f"unsafe or unavailable file while hashing: {path}") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise OperationError(f"non-regular file while hashing: {path}")
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block: break
            size += len(block); digest.update(block)
        after = os.fstat(descriptor)
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise OperationError(f"file changed while hashing: {path}")
        return size, digest.hexdigest()
    finally:
        os.close(descriptor)


def _release_file(path: Path):
    """Hash one artifact without following links and detect concurrent mutation."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise OperationError(f"release artifact is not a regular file: {path}")
        digest = hashlib.sha256()
        while True:
            block = os.read(fd, 1024 * 1024)
            if not block: break
            digest.update(block)
        after = os.fstat(fd)
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) !=
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
            raise OperationError(f"release artifact changed while hashing: {path}")
        return before.st_size, stat.S_IMODE(before.st_mode), digest.hexdigest()
    finally:
        os.close(fd)


def release_manifest(source_root: Path, output: Path):
    """Create a canonical hash inventory for an already sealed build directory."""
    root = source_root.resolve(); destination = output.resolve()
    if not root.is_dir(): raise OperationError("release artifact root does not exist")
    if _inside(root, destination):
        raise OperationError("release manifest output must be outside the artifact root")
    files = []
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            raise OperationError(f"release artifact contains a symbolic link: {relative}")
        if stat.S_ISDIR(metadata.st_mode): continue
        if not stat.S_ISREG(metadata.st_mode):
            raise OperationError(f"release artifact contains a special file: {relative}")
        size, mode, digest = _release_file(path)
        files.append({"path":relative, "size":size, "mode":f"{mode:04o}", "sha256":digest})
    if not files: raise OperationError("release artifact root contains no files")
    document = {"format":1, "hash":"sha256", "files":files}
    payload = (json.dumps(document, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":")) + "\n").encode("utf-8")
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(destination), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload); stream.flush(); os.fsync(stream.fileno())
    except Exception:
        destination.unlink(missing_ok=True); raise
    return {"status":"ok", "output":str(destination), "files":len(files),
            "sha256":hashlib.sha256(payload).hexdigest()}


def _inside(root: Path, path: Path) -> bool:
    try: return os.path.commonpath((str(root), str(path))) == str(root)
    except ValueError: return False


def initialize_data(data_dir: Path):
    root = data_dir.resolve(); database = root / "sfss.db"
    if database.exists(): raise OperationError("SFSS data directory is already initialized")
    lock = acquire_runtime_lock(root)
    try:
        store = Store(database)
        return {"status":"ok", "data_dir":str(root), "schema":store.schema_version()}
    finally:
        lock.close()


def migrate_data(data_dir: Path) -> dict:
    """Apply pending schema migrations to an offline data directory and report the version change.

    verify/config-fingerprint/preflight open the database read-only and refuse an older schema, so
    an upgrade runs this first, then reseals the configuration fingerprint, then starts the service.
    """
    root = data_dir.resolve(); database = root / "sfss.db"
    if not database.is_file(): raise OperationError("SFSS data directory is not initialized")
    lock = acquire_runtime_lock(root)
    try:
        before = None
        probe = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)
        try:
            row = probe.execute("SELECT version FROM schema_metadata WHERE id=1").fetchone()
            before = row[0] if row else None
        except sqlite3.Error:
            before = None      # 没有 schema 元数据：由 Store.initialize() 判定
        finally:
            probe.close()
        store = Store(database)
        return {"status":"ok", "data_dir":str(root), "schema_version_before":before,
                "schema_version_after":store.schema_version()}
    finally:
        lock.close()


def config_fingerprint(data_dir: Path, settings: Settings):
    """重新封存配置指纹：算出当前配置的指纹。主机命令 fingerprint（stack.sh 停服之后执行）在一次性容器里调用它。

    同时在审计日志里记一条 platform.configuration.resealed（新指纹、发布编号）。封存是运维操作，此前只有屏幕输出，
    管理台里查不到“什么时候封存过、封存的是哪个指纹”。指纹只算封存的配置行，审计事件不计入，所以先算后记不影响结果。
    """
    root = data_dir.resolve()
    lock = acquire_runtime_lock(root)
    try:
        store = Store(root / "sfss.db", read_only=True)
        digest = settings.configuration_fingerprint(
            settings.sealed_configuration(store))
        python = platform.python_version()
        Store(root / "sfss.db").audit(
            request_id=f"config-fingerprint-{time.time_ns()}", actor="system",
            action="platform.configuration.resealed", object_id=None, outcome="success",
            source_zone="local", remote_addr="local",
            details={"sha256": digest, "release_id": settings.release_id, "python": python})
        return {"status":"ok", "sha256":digest, "release_id":settings.release_id,
                "python":python}
    finally:
        lock.close()


def verify_data(data_dir: Path, *, verify_s3=True):
    root = data_dir.resolve()
    if not root.is_dir(): raise OperationError("SFSS data directory does not exist")
    if root.stat().st_mode & 0o077: raise OperationError("SFSS data directory permissions are broader than 0700")
    if not (root / "sfss.db").is_file(): raise OperationError("SFSS database does not exist")
    for database_file in root.glob("sfss.db*"):
        try:
            if database_file.is_file() and database_file.stat().st_mode & 0o077:
                raise OperationError(f"SFSS database file permissions are broader than 0600: {database_file.name}")
        except FileNotFoundError:
            continue        # SQLite 的临时文件在校验途中被最后一个连接关闭时删掉了
    for path in root.rglob("*"):
        # SQLite 自己的临时文件（-wal、-shm）：最后一个连接关闭时就被删掉，遍历途中可能恰好消失
        # （连接对象是被垃圾回收关闭的）。符号链接不在此列，照常拒绝。
        if path.name.startswith("sfss.db-") and not path.is_symlink(): continue
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise OperationError(f"unsupported filesystem entry in SFSS data: {path}")
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise OperationError(f"SFSS data entry permissions grant group or other access: {path}")
    store = Store(root / "sfss.db", read_only=True)
    # S3 载荷校验需要存储配置：核心容器内运行时环境即部署配置（离线备份校验场景
    # 若环境未配置 S3 而库里存在 s3:// 记录，会以 StorageError 形式失败关闭）。
    settings = replace(Settings.from_env(), data_dir=root)
    audit = store.verify_audit_chain(); payload_count = 0; payload_bytes = 0
    for table in ("objects", "outbound_transfers"):
        for record in store.all(f"SELECT id,size,sha256,storage_path FROM {table} WHERE storage_path!=''"):
            if record["storage_path"].startswith("s3://"):
                # S3 载荷：离线校验经 PayloadStore 完成（head 封存一致性 + 流式 SHA-256），
                # 不落本地数据树，因此跳过本地路径/权限检查。
                if not verify_s3:
                    # 恢复容器没有对象存储网络：这里只校验本地结构，载荷由部署侧完整校验。
                    continue
                from .payload_store import build_payload_store, StorageError, StorageIntegrityError
                store_backend = build_payload_store(settings)
                try:
                    payload_stat = store_backend.stat(record["storage_path"])
                except StorageError as exc:
                    raise OperationError(f"invalid or missing payload path for {table}:{record['id']}") from exc
                if payload_stat["size"] != record["size"]:
                    raise OperationError(f"payload integrity mismatch for {table}:{record['id']}")
                try:
                    store_backend.verify_hash(record["storage_path"], record["sha256"])
                except (StorageError, StorageIntegrityError) as exc:
                    raise OperationError(f"payload integrity mismatch for {table}:{record['id']}") from exc
                payload_count += 1; payload_bytes += payload_stat["size"]
                continue
            path = Path(record["storage_path"]).resolve()
            if not _inside(root, path) or not path.is_file() or path.is_symlink():
                raise OperationError(f"invalid or missing payload path for {table}:{record['id']}")
            mode = path.stat().st_mode & 0o777
            if mode not in {0o400, 0o600}: raise OperationError(f"unsafe payload mode for {table}:{record['id']}")
            size, digest = _sha256(path)
            if size != record["size"] or digest != record["sha256"]:
                raise OperationError(f"payload integrity mismatch for {table}:{record['id']}")
            payload_count += 1; payload_bytes += size
    part_count = 0
    stale_parts = store.one(
        "SELECT COUNT(*) AS value FROM upload_parts p JOIN upload_sessions s ON s.id=p.upload_id "
        "WHERE s.state NOT IN ('uploading','completing')"
    )["value"]
    if stale_parts: raise OperationError("terminated upload sessions retain stale part metadata; start SFSS once to migrate")
    for part in store.all(
        "SELECT p.upload_id,p.part_number,p.size,p.sha256,p.storage_path FROM upload_parts p "
        "JOIN upload_sessions s ON s.id=p.upload_id WHERE s.state IN ('uploading','completing')"
    ):
        path = Path(part["storage_path"]).resolve()
        if not _inside(root, path) or not path.is_file() or path.is_symlink():
            raise OperationError(f"invalid or missing upload part {part['upload_id']}:{part['part_number']}")
        if path.stat().st_mode & 0o777 != 0o600:
            raise OperationError(f"unsafe upload part mode {part['upload_id']}:{part['part_number']}")
        size, digest = _sha256(path)
        if size != part["size"] or digest != part["sha256"]:
            raise OperationError(f"upload part integrity mismatch {part['upload_id']}:{part['part_number']}")
        part_count += 1
    return {"status":"ok", "audit":audit, "payloads":payload_count,
            "payload_bytes":payload_bytes, "upload_parts":part_count}


def backup(data_dir: Path, output: Path):
    root = data_dir.resolve(); destination = output.resolve()
    if _inside(root, destination): raise OperationError("backup output must be outside the SFSS data directory")
    lock = acquire_runtime_lock(root)
    try:
        if (root / "backup-manifest.json").exists():
            raise OperationError("reserved backup manifest path already exists in SFSS data")
        verification = verify_data(root)
        # Checkpoint without invoking schema initialization/migration. The
        # service is exclusively locked and the current schema was verified.
        import sqlite3
        with sqlite3.connect(str(root / "sfss.db"), timeout=15) as db:
            result = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if result and result[0] != 0: raise OperationError("database WAL checkpoint is busy")
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(destination), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w") as archive:
                archive.add(root, arcname="sfss-data", recursive=True)
                manifest = json.dumps({"format":1, "original_data_dir":str(root),
                                       "audit_head":verification["audit"]["head"]},
                                      sort_keys=True).encode("utf-8")
                info = tarfile.TarInfo("sfss-data/backup-manifest.json")
                info.size = len(manifest); info.mode = 0o600; info.mtime = int(time.time())
                archive.addfile(info, io.BytesIO(manifest))
        except Exception:
            destination.unlink(missing_ok=True); raise
        size, digest = _sha256(destination)
        return {"status":"ok", "archive":str(destination), "size":size, "sha256":digest,
                "verified":verification}
    finally:
        lock.close()


def export_audit(data_dir: Path, output: Path):
    root = data_dir.resolve(); destination = output.resolve()
    if _inside(root, destination):
        raise OperationError("audit export output must be outside the SFSS data directory")
    lock = acquire_runtime_lock(root)
    try:
        store = Store(root / "sfss.db", read_only=True); verified = store.verify_audit_chain()
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(destination), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        digest = hashlib.sha256(); count = 0
        try:
            with os.fdopen(fd, "wb") as stream, store.connect() as db:
                rows = db.execute(
                    "SELECT e.*,c.prev_hash,c.event_hash FROM audit_events e "
                    "JOIN audit_chain c ON c.event_id=e.id ORDER BY e.id"
                )
                for raw in rows:
                    record = dict(raw); previous = record.pop("prev_hash"); event_hash = record.pop("event_hash")
                    line = (json.dumps({"format":1, "event":record, "prev_hash":previous,
                                        "event_hash":event_hash}, ensure_ascii=False,
                                       sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
                    stream.write(line); digest.update(line); count += 1
                stream.flush(); os.fsync(stream.fileno())
        except Exception:
            destination.unlink(missing_ok=True); raise
        if count != verified["events"]:
            destination.unlink(missing_ok=True)
            raise OperationError("audit export count changed during offline export")
        return {"status":"ok", "output":str(destination), "events":count,
                "audit_head":verified["head"], "sha256":digest.hexdigest()}
    finally:
        lock.close()


def verify_audit_export(source: Path, expected_sha256: str = "",
                        expected_head: str = "", expected_events=None):
    """Verify an exported JSONL chain without trusting or opening the SFSS DB."""
    path = source.resolve(strict=False)
    try:
        link_metadata = os.lstat(source)
    except FileNotFoundError as exc:
        raise OperationError("audit export does not exist") from exc
    if stat.S_ISLNK(link_metadata.st_mode):
        raise OperationError("audit export must not be a symbolic link")
    if expected_sha256 and not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise OperationError("expected audit export SHA-256 must be 64 lowercase hexadecimal characters")
    if expected_head and not re.fullmatch(r"[0-9a-f]{64}", expected_head):
        raise OperationError("expected audit chain head must be 64 lowercase hexadecimal characters")
    if expected_events is not None and expected_events < 0:
        raise OperationError("expected audit event count cannot be negative")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try: descriptor = os.open(str(source), flags)
    except OSError as exc: raise OperationError("could not safely open audit export") from exc
    digest = hashlib.sha256(); head = ""; count = 0; previous_id = 0
    required_event_fields = {"id", "timestamp", "request_id", "actor", "action",
                             "object_id", "outcome", "source_zone", "remote_addr", "details"}
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise OperationError("audit export must be a regular file")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            while True:
                line = stream.readline(2 * 1024 * 1024 + 1)
                if not line: break
                if len(line) > 2 * 1024 * 1024:
                    raise OperationError("audit export contains an excessive line")
                if not line.endswith(b"\n"):
                    raise OperationError("audit export contains a truncated line")
                digest.update(line)
                try:
                    document = json.loads(line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise OperationError("audit export contains invalid JSONL") from exc
                if (not isinstance(document, dict) or set(document) != {"format", "event", "prev_hash", "event_hash"}
                        or document.get("format") != 1 or not isinstance(document.get("event"), dict)):
                    raise OperationError("audit export record format is invalid")
                event = document["event"]
                if set(event) != required_event_fields:
                    raise OperationError("audit export event fields are invalid")
                event_id = event.get("id")
                if not isinstance(event_id, int) or isinstance(event_id, bool) or event_id != previous_id + 1:
                    raise OperationError("audit export event sequence is invalid")
                if (not isinstance(event.get("timestamp"), int) or isinstance(event.get("timestamp"), bool) or
                        event["timestamp"] < 0 or
                        any(not isinstance(event.get(name), str) for name in
                            ("request_id", "actor", "action", "outcome", "source_zone", "remote_addr", "details")) or
                        any(event.get(name) is not None and not isinstance(event.get(name), str)
                            for name in ("object_id",))):
                    raise OperationError("audit export event value types are invalid")
                try: detail_value = json.loads(event["details"])
                except json.JSONDecodeError as exc:
                    raise OperationError("audit export event details are not valid JSON") from exc
                if not isinstance(detail_value, dict):
                    raise OperationError("audit export event details must be a JSON object")
                stored_previous = document.get("prev_hash"); stored_hash = document.get("event_hash")
                if stored_previous != head or not isinstance(stored_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", stored_hash):
                    raise OperationError("audit export chain linkage is invalid")
                calculated = Store._audit_digest(event, head)
                if not hmac.compare_digest(stored_hash, calculated):
                    raise OperationError(f"audit export chain verification failed at event {event_id}")
                head = stored_hash; previous_id = event_id; count += 1
            after = os.fstat(stream.fileno())
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise OperationError("audit export changed while it was being verified")
    finally:
        if descriptor >= 0: os.close(descriptor)
    actual_sha256 = digest.hexdigest()
    if expected_sha256 and not hmac.compare_digest(actual_sha256, expected_sha256):
        raise OperationError("audit export SHA-256 does not match the trusted expected value")
    if expected_head and not hmac.compare_digest(head, expected_head):
        raise OperationError("audit chain head does not match the trusted expected value")
    if expected_events is not None and count != expected_events:
        raise OperationError("audit event count does not match the trusted expected value")
    return {"status":"ok", "input":str(path), "events":count,
            "audit_head":head, "sha256":actual_sha256}


def preflight(settings: Settings, require_production: bool = True):
    checks = {}; failures = []

    def record(name, value):
        checks[name] = value
        if value.get("status") == "error": failures.append(name)

    try:
        settings.validate()
        if require_production and settings.environment != "production":
            raise ValueError("strict preflight requires SFSS_ENVIRONMENT=production")
        record("configuration", {"status":"ok", "environment":settings.environment})
    except Exception as exc:
        record("configuration", {"status":"error", "detail":str(exc)})
    record("runtime", {"status":"ok", "sfss_version":__version__,
                       "release_id":settings.release_id, "python":platform.python_version(),
                       "implementation":platform.python_implementation(),
                       "platform":platform.platform()})

    root = settings.data_dir.resolve()
    if not root.is_dir() or not (root / "sfss.db").is_file():
        record("data", {"status":"error", "detail":"initialized SFSS data directory is unavailable"})
        return {"status":"degraded", "production_candidate":False, "checks":checks,
                "failed_checks":failures}

    lock = acquire_runtime_lock(root)
    try:
        try:
            verified = verify_data(root)
            record("data", {"status":"ok", **verified})
        except Exception as exc:
            record("data", {"status":"error", "detail":f"offline verification failed: {type(exc).__name__}: {exc}"})

        try:
            store = Store(root / "sfss.db", read_only=True)
            fingerprint = settings.configuration_fingerprint(
                settings.sealed_configuration(store))
            fingerprint_ok = (settings.environment != "production" or
                              fingerprint == settings.expected_config_sha256)
            record("configuration_fingerprint", {
                "status":"ok" if fingerprint_ok else "error", "sha256":fingerprint,
                "expected_sha256":settings.expected_config_sha256 or None,
            })
            bootstrap = {value.strip() for value in settings.bootstrap_admins.split(",") if value.strip()}
            identity_errors = []
            if settings.environment == "production" and store.one(
                "SELECT id FROM service_tokens WHERE revoked=0 AND expires_at>? "
                "AND (expires_at<=created_at OR expires_at-created_at>?) LIMIT 1",
                (int(time.time()), settings.service_token_max_ttl_seconds)):
                identity_errors.append("an active service token exceeds the maximum production lifetime")
            if settings.environment == "production" and store.one(
                "SELECT id FROM outbound_policy WHERE enabled=1 AND approval_provider='local' LIMIT 1"):
                identity_errors.append("the enabled platform outbound policy still uses local approval")
            record("identity_policy", {"status":"error" if identity_errors else "ok",
                                       "detail":"; ".join(identity_errors) if identity_errors else "persisted identity and approval policy accepted"})
            # 网络访问白名单：生产环境必须记录在数据库里（只能在主机上用命令写入，网页只读），
            # 并且要与渲染进核心配置的管理来源网段一致——不一致说明改完没有重新渲染，拒绝启动。
            access_errors, policy = [], None
            try:
                policy = access_policy.effective(store, settings)
                if settings.environment == "production" and not policy["recorded"]:
                    access_errors.append("the access policy is not recorded in the database; "
                                         "record it on the host with stack.sh set-access-policy")
                if policy["recorded"]:
                    rendered = access_policy.normalize_networks(
                        [value for value in (item.strip() for item in settings.admin_source_cidrs.split(",")) if value],
                        "management source networks")
                    if sorted(rendered) != sorted(policy["management_source_cidrs"]):
                        access_errors.append("the rendered core configuration disagrees with the access policy recorded in the database; "
                                             "run stack.sh set-access-policy again to re-render the gateways")
            except access_policy.AccessPolicyError as exc:
                access_errors.append(f"the recorded access policy is invalid: {exc}")
            record("access_policy", {"status": "error" if access_errors else "ok",
                                     "recorded": bool(policy and policy["recorded"]),
                                     "detail": "; ".join(access_errors) if access_errors else
                                               "management source networks come from the database record" if policy["recorded"] else
                                               "no database record: management source networks come from the deployment configuration"})

            relay_required = bool(store.one(
                "SELECT id FROM outbound_policy WHERE enabled=1 AND approval_provider='wecom' LIMIT 1"))
            relay_errors = settings.approval_relay_errors() if relay_required else []
            record("approval_relay", {"status":"error" if relay_errors else "ok",
                                      "required":relay_required,
                                      "detail":"; ".join(relay_errors) if relay_errors else
                                               "configuration accepted" if relay_required else "not required"})

            scanners = build_scanners(
                store.get_config("scanners", settings.scanners),
                store.get_config("clamav_host", settings.clamav_host),
                int(store.get_config("clamav_port", str(settings.clamav_port))),
                store.get_config("yara_rules", settings.yara_rules),
                clamav_scan_timeout=settings.clamav_scan_timeout_seconds,
            )
            scanner_results = []
            for scanner in scanners:
                try:
                    result = scanner.health()
                    scanner_results.append({"name":result.scanner, "status":result.status, "detail":result.detail})
                except Exception as exc:
                    scanner_results.append({"name":scanner.name, "status":"error",
                                            "detail":f"health check failed: {type(exc).__name__}"})
            scanner_names = {item["name"] for item in scanner_results}
            from .scanner_policy import required_scanner_errors
            scanner_policy = required_scanner_errors(settings, store.get_config("scanners", settings.scanners))
            scanner_ok = (all(item["status"] == "clean" for item in scanner_results) and not scanner_policy)
            persisted_max_upload = int(store.get_config("max_upload_bytes", str(settings.max_upload_bytes)))
            if "clamav" in scanner_names and persisted_max_upload > settings.clamav_stream_max_bytes:
                scanner_ok = False
            record("scanners", {"status":"ok" if scanner_ok else "error", "adapters":scanner_results,
                                "policy_errors":scanner_policy, "upload_limit_bytes":persisted_max_upload,
                                "declared_clamav_stream_max_bytes":settings.clamav_stream_max_bytes})

            from .scanner_policy import pending_policy_errors
            policy_errors = pending_policy_errors(settings, store)
            record("clamav_file_count_policy", {"status":"error" if policy_errors else "ok", "errors":policy_errors})

            usage = shutil.disk_usage(root)
            reserve = int(store.get_config("min_free_bytes", str(settings.min_free_bytes)))
            available = max(0, usage.free - reserve)
            record("storage", {"status":"ok" if available > 0 else "error",
                               "free_bytes":usage.free, "reserve_bytes":reserve,
                               "available_after_reserve":available})
        except Exception as exc:
            record("persisted_state", {"status":"error", "detail":f"persisted state check failed: {type(exc).__name__}: {exc}"})

    finally:
        lock.close()

    return {"status":"ok" if not failures else "degraded",
            "production_candidate":not failures and settings.environment == "production",
            "checks":checks, "failed_checks":failures}


def restore(archive_path: Path, target: Path, expected_sha256=""):
    source = archive_path.absolute(); destination = target.resolve()
    if expected_sha256 and not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise OperationError("trusted backup SHA-256 must be 64 lowercase hexadecimal characters")
    if destination.exists(): raise OperationError("restore target must not already exist")
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=".sfss-restore-", dir=str(destination.parent)))
    descriptor = -1; promoted = False; success = False
    try:
        try: descriptor = os.open(str(source), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc: raise OperationError("backup archive is unavailable or unsafe") from exc
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode): raise OperationError("backup archive is not a regular file")
        digest = hashlib.sha256()
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block: break
            digest.update(block)
        observed_sha256 = digest.hexdigest()
        if expected_sha256 and not hmac.compare_digest(observed_sha256, expected_sha256):
            raise OperationError("backup SHA-256 does not match trusted expected value")
        os.lseek(descriptor, 0, os.SEEK_SET)
        with os.fdopen(os.dup(descriptor), "rb") as stream, tarfile.open(fileobj=stream, mode="r") as archive:
            members = archive.getmembers()
            if len(members) > 1_000_000:
                raise OperationError("backup archive contains too many filesystem entries")
            seen = {}; extracted_bytes = 0
            for member in members:
                name = PurePosixPath(member.name)
                canonical = name.as_posix()
                if (name.is_absolute() or not name.parts or name.parts[0] != "sfss-data" or
                        ".." in name.parts or canonical != member.name.rstrip("/")):
                    raise OperationError("backup archive contains an unsafe path")
                if canonical in seen: raise OperationError("backup archive contains a duplicate path")
                if not (member.isdir() or member.isreg()):
                    raise OperationError("backup archive contains an unsupported filesystem entry")
                for parent in name.parents:
                    parent_name = parent.as_posix()
                    if parent_name == ".": continue
                    if parent_name in seen and not seen[parent_name]:
                        raise OperationError("backup archive contains a file/directory path conflict")
                seen[canonical] = member.isdir()
                mode = member.mode & 0o7777
                if ((member.isdir() and mode != 0o700) or
                        (member.isreg() and mode not in {0o400, 0o600})):
                    raise OperationError("backup archive contains unsafe filesystem permissions")
                # Never honor archive-supplied ownership, even when a restore
                # drill is run by root. Ownership transfer is a separate,
                # explicit deployment step after verification.
                member.uid = os.geteuid(); member.gid = os.getegid()
                member.uname = ""; member.gname = ""
                if member.isreg(): extracted_bytes += member.size
            if seen.get("sfss-data") is not True:
                raise OperationError("backup archive root directory is missing")
            if "sfss-data/backup-manifest.json" not in seen:
                raise OperationError("backup manifest is missing")
            # Check every member's ancestors after collecting the complete path
            # map. This catches conflicts regardless of tar member order in
            # O(total path depth), without repeatedly scanning all prior names.
            for member in members:
                for parent in PurePosixPath(member.name).parents:
                    parent_name = parent.as_posix()
                    if parent_name == ".": continue
                    if parent_name in seen and not seen[parent_name]:
                        raise OperationError("backup archive contains a file/directory path conflict")
            restore_reserve = 1024 * 1024 * 1024
            if extracted_bytes > max(0, shutil.disk_usage(destination.parent).free - restore_reserve):
                raise OperationError("insufficient free space and restore safety reserve for declared backup contents")
            # Extract explicitly after validation so runtime filter defaults
            # and archive metadata cannot loosen SFSS filesystem permissions.
            directories = {"sfss-data"}
            for member in members:
                name = PurePosixPath(member.name)
                output_path = temporary.joinpath(*name.parts)
                if member.isdir():
                    directories.add(name.as_posix())
                    output_path.mkdir(mode=0o700, parents=True, exist_ok=True)
                    output_path.chmod(0o700)
                    continue
                parent = output_path.parent
                parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                for directory in (parent, *parent.parents):
                    if directory == temporary.parent: break
                    if directory == temporary: continue
                    directory.chmod(0o700)
                source_member = archive.extractfile(member)
                if source_member is None:
                    raise OperationError("backup archive regular file could not be read")
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                descriptor_out = os.open(str(output_path), flags, 0o600)
                copied = 0
                with source_member, os.fdopen(descriptor_out, "wb") as output:
                    while True:
                        block = source_member.read(1024 * 1024)
                        if not block: break
                        copied += len(block)
                        output.write(block)
                    output.flush()
                    os.fsync(output.fileno())
                if copied != member.size:
                    raise OperationError("backup archive file size does not match its header")
                output_path.chmod(0o400 if member.mode & 0o7777 == 0o400 else 0o600)
            for directory_name in sorted(directories, key=lambda value: value.count("/"), reverse=True):
                (temporary / directory_name).chmod(0o700)
        after = os.fstat(descriptor)
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) !=
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
            raise OperationError("backup archive changed during restore")
        os.lseek(descriptor, 0, os.SEEK_SET); final_digest = hashlib.sha256()
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block: break
            final_digest.update(block)
        if not hmac.compare_digest(observed_sha256, final_digest.hexdigest()):
            raise OperationError("backup archive content changed during restore")
        restored = temporary / "sfss-data"
        manifest_path = restored / "backup-manifest.json"
        if not manifest_path.is_file(): raise OperationError("backup manifest is missing")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        original = Path(str(manifest.get("original_data_dir", ""))).resolve()
        if manifest.get("format") != 1 or not original.is_absolute():
            raise OperationError("backup manifest is invalid")
        store = Store(restored / "sfss.db")
        for table in ("objects", "outbound_transfers"):
            for record in store.all(f"SELECT id,storage_path FROM {table} WHERE storage_path!=''"):
                if record["storage_path"].startswith("s3://"):
                    # 对象存储路径是桶内地址，不是数据目录里的文件，恢复时不重写。
                    continue
                source_path = Path(record["storage_path"]).resolve()
                if not _inside(original, source_path):
                    raise OperationError(f"stored payload path is outside original data root: {table}:{record['id']}")
                rebased = restored / source_path.relative_to(original)
                store.execute(f"UPDATE {table} SET storage_path=? WHERE id=?", (str(rebased), record["id"]))
        for part in store.all("SELECT upload_id,part_number,storage_path FROM upload_parts"):
            source_path = Path(part["storage_path"]).resolve()
            if not _inside(original, source_path): raise OperationError("stored upload part path is outside original data root")
            rebased = restored / source_path.relative_to(original)
            store.execute("UPDATE upload_parts SET storage_path=? WHERE upload_id=? AND part_number=?",
                          (str(rebased), part["upload_id"], part["part_number"]))
        manifest_path.unlink()
        verification = verify_data(restored, verify_s3=False)
        if verification["audit"]["head"] != manifest.get("audit_head"):
            raise OperationError("restored audit head does not match backup manifest")
        os.replace(str(restored), str(destination))
        promoted = True
        final_store = Store(destination / "sfss.db")
        for table in ("objects", "outbound_transfers"):
            for record in final_store.all(f"SELECT id,storage_path FROM {table} WHERE storage_path!=''"):
                if record["storage_path"].startswith("s3://"):
                    continue
                current = Path(record["storage_path"]).resolve()
                final_store.execute(f"UPDATE {table} SET storage_path=? WHERE id=?",
                                    (str(destination / current.relative_to(restored)), record["id"]))
        for part in final_store.all("SELECT upload_id,part_number,storage_path FROM upload_parts"):
            current = Path(part["storage_path"]).resolve()
            final_store.execute("UPDATE upload_parts SET storage_path=? WHERE upload_id=? AND part_number=?",
                                (str(destination / current.relative_to(restored)), part["upload_id"], part["part_number"]))
        verification = verify_data(destination, verify_s3=False)
        success = True
        return {"status":"ok", "target":str(destination), "archive_sha256":observed_sha256,
                "verified":verification}
    finally:
        if descriptor >= 0: os.close(descriptor)
        if promoted and not success and destination.exists():
            shutil.rmtree(destination, ignore_errors=True)
        shutil.rmtree(temporary, ignore_errors=True)


def init_admin(data_dir: str, password_file: str = "", username: str = EMERGENCY_ADMIN) -> dict:
    """F9：设置或重置本机应急管理员的口令，只能在主机上执行。

    账号不存在时创建为平台管理员；已存在时必须已是平台管理员——不把现有的普通账号（例如经 SSO
    自动创建的账号）悄悄提升为应急管理员。SSO 部署里，登录框只留给持有本地口令的账号。
    """
    import getpass
    from .auth import valid_username
    from pathlib import Path as _P
    username = (username or EMERGENCY_ADMIN).strip()
    if not valid_username(username):
        raise ValueError("应急管理员用户名不合法")
    password = _P(password_file).read_text().strip() if password_file else getpass.getpass("管理员密码: ")
    if len(password) < 8:
        raise ValueError("密码至少 8 位")
    db_path = _P(data_dir) / "sfss.db"
    if not db_path.is_file():
        raise ValueError(f"数据库不存在: {db_path}")
    store = Store(db_path)
    existing = store.one("SELECT global_admin,enabled,principal_type FROM users WHERE username=?", (username,))
    if existing and (existing["principal_type"] != "human" or not existing["enabled"] or not existing["global_admin"]):
        raise ValueError(f"{username} 已存在且不是在用的平台管理员；应急管理员不能是已有的普通账号")
    store.ensure_user(username, global_admin=True, role="admin")
    LocalAuthenticator({}, {username: password}, store).set_password(username, password)
    store.mark_admin_initialized()
    store.audit(request_id=f"init-admin-{int(time.time())}", actor=username,
                action="admin.initialized", object_id=None, outcome="success",
                source_zone="local", remote_addr="local",
                details={"username": username, "created": existing is None})
    return {"status": "initialized", "username": username, "data_dir": data_dir, "created": existing is None}


def revoke_local_password(data_dir: str, username: str) -> dict:
    """撤销一个账号的本地口令：此后它只能经企业 SSO 登录。至少保留一个持有本地口令的平台管理员。"""
    from .auth import valid_username
    from pathlib import Path as _P
    username = (username or "").strip()
    if not valid_username(username):
        raise ValueError("用户名不合法")
    db_path = _P(data_dir) / "sfss.db"
    if not db_path.is_file():
        raise ValueError(f"数据库不存在: {db_path}")
    store = Store(db_path)
    if not store.one("SELECT 1 AS ok FROM local_accounts WHERE username=?", (username,)):
        raise ValueError(f"{username} 没有本地口令")
    keep = store.one(
        "SELECT COUNT(*) AS n FROM local_accounts a JOIN users u ON u.username=a.username "
        "WHERE a.username<>? AND a.enabled=1 AND u.enabled=1 AND u.global_admin=1", (username,))
    if not keep["n"]:
        raise ValueError("至少保留一个持有本地口令的平台管理员；请先为应急管理员设置口令")
    # 口令删除、会话吊销与审计记录是同一个事务：此前分两步，中间崩溃或数据库出错会留下“口令没了、旧会话还在”的状态
    store.transaction_audited(
        [("DELETE FROM local_accounts WHERE username=?", (username,)),
         ("UPDATE auth_sessions SET revoked=1 WHERE username=? AND revoked=0", (username,))],
        audit={"request_id":f"revoke-password-{int(time.time())}", "actor":"system",
               "action":"admin.local_password_revoked", "object_id":None, "outcome":"success",
               "source_zone":"local", "remote_addr":"local", "details":{"username":username}})
    return {"status": "revoked", "username": username, "data_dir": data_dir}


def show_access_policy(data_dir: str, settings: Settings = None) -> dict:
    """读取生效的网络访问白名单（只读）：数据库记录优先，没有记录时管理来源网段取部署配置。"""
    db_path = Path(data_dir) / "sfss.db"
    if not db_path.is_file():
        raise OperationError(f"数据库不存在: {db_path}")
    return access_policy.effective(Store(db_path, read_only=True), settings or Settings.from_env())


def set_access_policy(data_dir: str, management: str = None, landing_green: str = None,
                      landing_red: str = None, initial: bool = False, green_portal: str = None,
                      red_portal: str = None) -> dict:
    """在主机上写入网络访问白名单（管理台、统一入口的来源网段，以及各区域门户允许访问的来源网段）。

    网页上没有写入接口：这是唯一的写入途径，操作入口是部署包的 ``stack.sh set-access-policy``（root）。
    没有给出的列表保持不变；``initial`` 只在还没有记录时写入部署时的初始值，绝不覆盖已有记录。
    只能在核心停止时执行：必须拿到数据目录的运行锁，因此改完要重新渲染配置并重启才生效。
    """
    def split(text):
        return None if text is None else [value.strip() for value in text.split(",") if value.strip()]

    root = Path(data_dir)
    db_path = root / "sfss.db"
    if not db_path.is_file():
        raise OperationError(f"数据库不存在: {db_path}")
    if (not initial and management is None and landing_green is None and landing_red is None
            and green_portal is None and red_portal is None):
        raise OperationError("没有要修改的内容：至少给出管理来源网段、绿区来源网段、红区来源网段、绿区门户或红区门户的访问来源之一")
    lock = acquire_runtime_lock(root)
    try:
        store = Store(db_path)
        before = access_policy.read(store)
        if initial and before is not None:
            return {"status": "unchanged", "before": before, "access_policy": before, "data_dir": str(root)}
        if management is None and before is None:
            raise OperationError("数据库里还没有访问白名单记录：必须给出管理来源网段")
        merged = {
            access_policy.MANAGEMENT: split(management) if management is not None else before[access_policy.MANAGEMENT],
            access_policy.LANDING_GREEN: (split(landing_green) if landing_green is not None
                                          else (before or {}).get(access_policy.LANDING_GREEN, [])),
            access_policy.LANDING_RED: (split(landing_red) if landing_red is not None
                                        else (before or {}).get(access_policy.LANDING_RED, [])),
            access_policy.PORTAL_GREEN: (split(green_portal) if green_portal is not None
                                         else (before or {}).get(access_policy.PORTAL_GREEN, [])),
            access_policy.PORTAL_RED: (split(red_portal) if red_portal is not None
                                       else (before or {}).get(access_policy.PORTAL_RED, [])),
        }
        try:
            written = access_policy.write(
                store, merged[access_policy.MANAGEMENT], merged[access_policy.LANDING_GREEN], merged[access_policy.LANDING_RED],
                merged[access_policy.PORTAL_GREEN], merged[access_policy.PORTAL_RED],
                action="admin.access_policy.initialized" if initial else "admin.access_policy.updated", before=before)
        except access_policy.AccessPolicyError as exc:
            raise OperationError(f"访问白名单被拒绝：{exc}") from exc
    finally:
        lock.close()
    return {"status": "initialized" if initial else "updated", "data_dir": str(root),
            "before": {field: before[field] for field in access_policy.FIELDS} if before else None,
            "access_policy": written}


RELEASE_CHANGES = {"upgraded": "platform.release.upgraded", "rolled_back": "platform.release.rolled_back"}


def record_release_change(data_dir: str, action: str, previous: str, release: str, backup_sha256: str = "") -> dict:
    """把主机上的发布包变更记入审计日志：管理台的审计页据此显示何时从哪个版本换到了哪个版本。

    只用于原地升级（数据库结构不变的升级）及其回退，由部署工具在核心停止时调用。除了这条审计记录，不改动任何数据。
    """
    event = RELEASE_CHANGES.get(action)
    if not event:
        raise OperationError(f"未知的发布包变更类型: {action}")
    for label, value in (("原发布编号", previous), ("新发布编号", release)):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value or ""):
            raise OperationError(f"{label}不合法")
    root = Path(data_dir)
    db_path = root / "sfss.db"
    if not db_path.is_file():
        raise OperationError(f"数据库不存在: {db_path}")
    lock = acquire_runtime_lock(root)
    try:
        details = {"previous": previous, "release": release}
        if backup_sha256:
            if not re.fullmatch(r"[0-9a-f]{64}", backup_sha256):
                raise OperationError("备份摘要必须是 64 位十六进制")
            details["backup_sha256"] = backup_sha256
        store = Store(db_path)
        store.transaction_audited((), audit={
            "request_id": f"release-change-{int(time.time())}", "actor": "system", "action": event,
            "object_id": "release", "outcome": "success", "source_zone": "local", "remote_addr": "local",
            "details": details})
    finally:
        lock.close()
    return {"status": "recorded", "action": event, "data_dir": str(root), **details}


def main():
    parser = argparse.ArgumentParser(description="SFSS offline integrity and backup operations")
    commands = parser.add_subparsers(dest="command", required=True)
    verify_parser = commands.add_parser("verify"); verify_parser.add_argument("--data-dir", required=True)
    init_parser = commands.add_parser("initialize"); init_parser.add_argument("--data-dir", required=True)
    admin_init_parser = commands.add_parser("init-admin"); admin_init_parser.add_argument("--data-dir", required=True)
    admin_init_parser.add_argument("--password-file", default="")
    admin_init_parser.add_argument("--username", default=EMERGENCY_ADMIN)
    revoke_password_parser = commands.add_parser("revoke-local-password")
    revoke_password_parser.add_argument("--data-dir", required=True); revoke_password_parser.add_argument("--username", required=True)
    access_show_parser = commands.add_parser("show-access-policy"); access_show_parser.add_argument("--data-dir", required=True)
    access_set_parser = commands.add_parser("set-access-policy"); access_set_parser.add_argument("--data-dir", required=True)
    access_set_parser.add_argument("--management-cidrs", help="comma-separated networks allowed to reach the management console")
    access_set_parser.add_argument("--landing-green-cidrs", help="comma-separated source networks the landing entry sends to the green portal")
    access_set_parser.add_argument("--landing-red-cidrs", help="comma-separated source networks the landing entry sends to the red portal")
    access_set_parser.add_argument("--green-portal-cidrs", help="comma-separated networks allowed to open the green portal itself (empty: no restriction)")
    access_set_parser.add_argument("--red-portal-cidrs", help="comma-separated networks allowed to open the red portal itself (empty: no restriction)")
    access_set_parser.add_argument("--initial", action="store_true", help="record the deployment values only when no record exists; never overwrite")
    release_parser = commands.add_parser("record-release-change")
    release_parser.add_argument("--data-dir", required=True)
    release_parser.add_argument("--action", choices=tuple(RELEASE_CHANGES), required=True)
    release_parser.add_argument("--previous", required=True, help="release installed before the change")
    release_parser.add_argument("--release", required=True, help="release installed after the change")
    release_parser.add_argument("--backup-sha256", default="", help="SHA-256 of the backup taken before an upgrade")
    fingerprint_parser = commands.add_parser("config-fingerprint"); fingerprint_parser.add_argument("--data-dir")
    migrate_parser = commands.add_parser("migrate"); migrate_parser.add_argument("--data-dir", required=True)
    backup_parser = commands.add_parser("backup"); backup_parser.add_argument("--data-dir", required=True); backup_parser.add_argument("--output", required=True)
    export_parser = commands.add_parser("export-audit"); export_parser.add_argument("--data-dir", required=True); export_parser.add_argument("--output", required=True)
    audit_verify_parser = commands.add_parser("verify-audit-export")
    audit_verify_parser.add_argument("--input", required=True)
    audit_verify_parser.add_argument("--expected-sha256", default="")
    audit_verify_parser.add_argument("--expected-head", default="")
    audit_verify_parser.add_argument("--expected-events", type=int)
    manifest_parser = commands.add_parser("release-manifest"); manifest_parser.add_argument("--root", required=True); manifest_parser.add_argument("--output", required=True)
    preflight_parser = commands.add_parser("preflight")
    preflight_parser.add_argument("--data-dir")
    preflight_parser.add_argument("--allow-non-production", action="store_true")
    restore_parser = commands.add_parser("restore"); restore_parser.add_argument("--archive", required=True); restore_parser.add_argument("--target", required=True); restore_parser.add_argument("--expected-sha256", default="")
    args = parser.parse_args()
    try:
        if args.command == "verify":
            lock = acquire_runtime_lock(Path(args.data_dir))
            try: result = verify_data(Path(args.data_dir))
            finally: lock.close()
        elif args.command == "initialize": result = initialize_data(Path(args.data_dir))
        elif args.command == "init-admin":
            lock = acquire_runtime_lock(Path(args.data_dir))
            try: result = init_admin(args.data_dir, args.password_file, args.username)
            finally: lock.close()
        elif args.command == "revoke-local-password":
            lock = acquire_runtime_lock(Path(args.data_dir))
            try: result = revoke_local_password(args.data_dir, args.username)
            finally: lock.close()
        elif args.command == "show-access-policy": result = show_access_policy(args.data_dir)
        elif args.command == "set-access-policy":
            result = set_access_policy(args.data_dir, args.management_cidrs, args.landing_green_cidrs,
                                       args.landing_red_cidrs, args.initial, args.green_portal_cidrs, args.red_portal_cidrs)
        elif args.command == "record-release-change":
            result = record_release_change(args.data_dir, args.action, args.previous, args.release, args.backup_sha256)
        elif args.command == "migrate": result = migrate_data(Path(args.data_dir))
        elif args.command == "config-fingerprint":
            settings = Settings.from_env()
            data_dir = Path(args.data_dir) if args.data_dir else settings.data_dir
            result = config_fingerprint(data_dir, settings)
        elif args.command == "backup": result = backup(Path(args.data_dir), Path(args.output))
        elif args.command == "export-audit": result = export_audit(Path(args.data_dir), Path(args.output))
        elif args.command == "verify-audit-export":
            result = verify_audit_export(Path(args.input), args.expected_sha256,
                                         args.expected_head, args.expected_events)
        elif args.command == "release-manifest": result = release_manifest(Path(args.root), Path(args.output))
        elif args.command == "preflight":
            settings = Settings.from_env()
            if args.data_dir: settings = replace(settings, data_dir=Path(args.data_dir))
            result = preflight(settings, require_production=not args.allow_non_production)
            print(json.dumps(result, ensure_ascii=False, sort_keys=True))
            if result["status"] != "ok": raise SystemExit(1)
            return
        else: result = restore(Path(args.archive), Path(args.target), args.expected_sha256)
    except (OperationError, RuntimeError, OSError, tarfile.TarError) as exc:
        raise SystemExit(f"error: {exc}")
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))


if __name__ == "__main__": main()
