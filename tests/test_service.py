import io
import hashlib
import json
import os
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace

from sfss.auth import LocalAuthenticator, ServiceTokens
from sfss.approvals import relay_signature
from sfss.config import Settings
from sfss.db import Store
from sfss.jobs import InlineJobQueue, JobQueue, ThreadJobQueue
from sfss.scanners import MockScanner, ScanResult, Scanner, YaraScanner
from sfss.server import create_runtime, validate_bind_host, validate_listener
from sfss.service import SFSSService, ServiceError
from sfss.types import detect_content, extension_conflicts


class ErrorScanner(Scanner):
    name = "broken"
    def scan(self, path):
        return ScanResult(self.name, "error", "timeout")


class RaisingScanner(Scanner):
    name = "raising"
    def scan(self, path):
        raise RuntimeError("adapter crashed")


class MutatingCleanScanner(Scanner):
    name = "mutating-clean"
    def scan(self, path):
        with path.open("r+b") as stream:
            stream.seek(0); stream.write(b"X"); stream.flush(); os.fsync(stream.fileno())
        return ScanResult(self.name, "clean", "claimed clean after mutation")


class HoldingQueue(JobQueue):
    def __init__(self):
        self.jobs = []

    def submit(self, job, *args):
        self.jobs.append((job, args))


class ServiceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.settings = Settings(data_dir=Path(self.temp.name), retention_seconds=60)
        self.store = Store(self.settings.data_dir / "sfss.db")
        self.store.ensure_user("admin", True)
        self.store.ensure_user("alice")
        self.store.ensure_user("reader")
        self.store.ensure_user("approver")
        self.store.execute("UPDATE users SET approver=1 WHERE username IN ('admin','approver')")
        self.service = SFSSService(self.settings, self.store, [MockScanner()], InlineJobQueue())

    def tearDown(self):
        self.temp.cleanup()

    def upload(self, filename, body):
        return self.service.upload(filename, io.BytesIO(body), len(body), "alice")

    def secure_production_settings(self, deployment_mode="inbound"):
        sso_secret = self.settings.data_dir / "sso-client.secret"
        sso_secret.write_text("s" * 64 + "\n", encoding="utf-8"); sso_secret.chmod(0o600)
        manifest_key_file = self.settings.data_dir / "manifest-hmac.key"
        manifest_key_file.write_text("x" * 32, encoding="utf-8"); manifest_key_file.chmod(0o600)
        candidate = replace(
            self.settings, environment="production", deployment_mode=deployment_mode,
            auth_backend="oidc", dev_tokens_enabled=False,
            scanners="clamav", require_trusted_proxy=True, trusted_zone_proxy_cidrs="127.0.0.1/32",
            require_forwarded_https=True, manifest_hmac_key="x" * 32,
            manifest_hmac_key_file=str(manifest_key_file), allow_basic_auth=False, bootstrap_admins="admin",
            sso_issuer_url="https://sso.example.internal/realms/sfss", sso_client_secret_file=str(sso_secret),
            sso_redirect_uris="https://green.example.internal:8443/v1/auth/sso/callback",
            allow_local_approval=False, release_id="test-release",
            session_ttl_seconds=3600, session_idle_seconds=900, max_sessions_per_user=3,
            expected_python_version="3.12.12", expected_config_sha256="0" * 64,
        )
        return replace(candidate, expected_config_sha256=candidate.configuration_fingerprint(
            self.store.all("SELECT key,value FROM system_config ORDER BY key")))

    def test_quarantine_reason_is_persisted_audited_and_logged(self):
        with self.assertLogs("sfss.scan", level="WARNING") as captured:
            obj = self.upload("layout.gds", b"\x00\x01\x02\x03")
        details = json.loads(obj["scan_detail"])
        self.assertIn({"scanner":"type-policy", "status":"error", "detail":"unknown file content type"}, details)
        event = self.store.one("SELECT details FROM audit_events WHERE object_id=? AND action='object.state_changed' ORDER BY id DESC LIMIT 1", (obj["id"],))
        self.assertEqual(details, json.loads(event["details"])["scan_detail"])
        self.assertIn(obj["id"], captured.output[-1])
        self.assertIn("unknown file content type", captured.output[-1])
        self.assertIn('"state": "quarantined"', captured.output[-1])

    def test_gbk_text_is_treated_as_text_instead_of_being_quarantined(self):
        """Windows 工具导出的文本常是 GBK / GB2312。此前它不是 UTF-8，被当成未知二进制，.txt / .csv 又声明自己是文本，
        于是因“扩展名与内容不符”被隔离。现在按 GB18030 认出来，与 UTF-8 文本同样处理；像二进制的仍然不是文本。"""
        body = "项目说明：下一版发布时间待定。\n".encode("gbk") * 400
        obj = self.upload("说明.txt", body)
        self.assertEqual(("released", "text/plain", 1, 0), (obj["state"], obj["media_type"], obj["type_known"], obj["type_conflict"]))
        downloaded = self.service.object_for_download(obj["id"], "alice")
        self.assertEqual(body, Path(downloaded["storage_path"]).read_bytes())
        table = self.upload("清单.csv", "名称,数量\n甲,1\n".encode("gbk"))
        self.assertEqual("released", table["state"])
        import random
        blob = bytes(byte for byte in random.Random(3).randbytes(20000) if byte not in (0x00, 0x80, 0xFF))
        unknown = self.upload("blob.bin", blob)                 # 没有 NUL 的随机字节：仍然不是文本
        self.assertEqual(("quarantined", 0, "application/octet-stream"), (unknown["state"], unknown["type_known"], unknown["media_type"]))

    def test_clean_known_content_is_released_and_hashed(self):
        obj = self.upload("notes.txt", b"hello secure shuttle\n")
        self.assertEqual("released", obj["state"])
        self.assertEqual("text/plain", obj["media_type"])
        self.assertEqual(64, len(obj["sha256"]))
        downloaded = self.service.object_for_download(obj["id"], "alice")
        self.assertEqual(b"hello secure shuttle\n", Path(downloaded["storage_path"]).read_bytes())

    def test_content_extension_conflict_is_quarantined(self):
        obj = self.upload("deceptive.pdf", b"PK\x03\x04archive")
        self.assertEqual("quarantined", obj["state"])
        self.assertIn("filename extension conflicts", obj["scan_detail"])
        with self.assertRaises(ServiceError):
            self.service.object_for_download(obj["id"], "reader")

    def test_text_detection_tolerates_a_multibyte_character_cut_at_the_sample_boundary(self):
        """取来判定的前缀可能正好截断在一个汉字中间：结尾这个不完整的字符不能让整份文本被当成二进制。
        此前超过 8 KB 的中文 .txt/.csv/.json 约有三分之二因此被隔离（“扩展名与检测到的类型冲突”）。"""
        line = "外发流程演练：两级审批后放行到绿区。\n".encode()            # 每行 55 字节
        for size in (8192, 8193, 8194, 16384, 32768, 65536):                # 这些长度都不在行尾
            detected = detect_content((line * 1000)[:size])
            self.assertEqual(("text/plain", ".txt", True), (detected.media_type, detected.extension, detected.known), size)
        emoji = "报表 🙂 请查收\n".encode()
        for cut in (1, 2, 3):                                               # 四字节字符被截掉 1 到 3 个字节
            self.assertEqual("text/plain", detect_content(emoji * 10 + emoji[:len(emoji) - cut]).media_type, cut)
        # 其余判定不变：非法字节、空字节、空内容不是文本；纯英文是文本；内置签名仍然优先
        self.assertEqual("application/octet-stream", detect_content(b"abc\xff\xfe").media_type)
        self.assertEqual("application/octet-stream", detect_content(b"text\x00with nul").media_type)
        self.assertEqual("application/octet-stream", detect_content(b"").media_type)
        self.assertEqual("text/plain", detect_content(b"plain ascii text\n" * 2000).media_type)
        self.assertEqual("application/pdf", detect_content(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n").media_type)

    def test_large_chinese_text_is_released_even_when_the_sample_boundary_splits_a_character(self):
        """整条上传流程：第 8192 个字节落在汉字中间的中文文本照常放行；同样的内容冒充 .pdf 仍然被隔离。"""
        content = ("外发流程演练：两级审批后放行到绿区。\n" * 3000).encode()  # 165000 字节
        with self.assertRaises(UnicodeDecodeError):
            content[:8192].decode("utf-8")                                  # 确认这份内容确实会在取样边界被截断
        obj = self.upload("design.txt", content)
        self.assertEqual(("released", "text/plain"), (obj["state"], obj["media_type"]), obj["scan_detail"])
        self.assertEqual(hashlib.sha256(content).hexdigest(), obj["sha256"])
        deceptive = self.upload("design.pdf", content)                       # 文本冒充 .pdf：扩展名冲突照旧隔离
        self.assertEqual("quarantined", deceptive["state"])
        self.assertIn("filename extension conflicts", deceptive["scan_detail"])

    def test_deceptive_or_nonportable_filenames_are_rejected_at_service_boundary(self):
        invalid = ("../escape.txt", "folder/file.txt", "folder\\file.txt", " report.txt",
                   "report.txt ", "safe\u202egnp.exe", "zero\u200bwidth.txt", "line\nbreak.txt", "e\u0301.txt")
        for filename in invalid:
            with self.subTest(filename=filename), self.assertRaisesRegex(ServiceError, "invalid filename"):
                self.service.create_upload_session("inbound", filename, 1, "alice")
        session = self.service.create_upload_session("inbound", "芯片设计.txt", 1, "alice")
        self.assertEqual("芯片设计.txt", session["filename"])

    def test_unknown_binary_is_quarantined(self):
        obj = self.upload("layout.gds", b"\x00\x01\x02\x03")
        self.assertEqual("quarantined", obj["state"])

    def test_malware_is_rejected(self):
        obj = self.upload("eicar.txt", b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE")
        self.assertEqual("rejected", obj["state"])

    def test_user_can_cancel_running_scan_and_rescan_revives_job(self):
        release = threading.Event()
        started = threading.Event()
        store = self.store

        class BlockingScanner(Scanner):
            name = "blocking"
            def scan(self, path):
                started.set()
                release.wait(10)
                return ScanResult(self.name, "clean", "slow scanner finished")

        service = SFSSService(self.settings, store, [BlockingScanner()], ThreadJobQueue(workers=1))
        obj = service.upload("cancel-me.txt", io.BytesIO(b"cancel flow\n"), len(b"cancel flow\n"), "alice")
        self.assertTrue(started.wait(5))
        self.assertEqual("scanning", service.get_object(obj["id"])["state"])
        service.cancel_scan(obj["id"], "alice")
        # ThreadJobQueue 持久行不存在：取消完全靠记录上的协作取消标记
        self.assertIsNone(store.one("SELECT state FROM scan_jobs WHERE kind='scan_object' AND object_id=?", (obj["id"],)))
        self.assertEqual(1, service.get_object(obj["id"])["cancel_requested"])
        release.set()
        deadline = __import__("time").monotonic() + 10
        while service.get_object(obj["id"])["state"] == "scanning" and __import__("time").monotonic() < deadline:
            __import__("time").sleep(0.05)
        obj = service.get_object(obj["id"])
        self.assertEqual("quarantined", obj["state"])
        self.assertIn("user-cancel", obj["scan_detail"])
        # Rescan after cancel resets the flag and runs a fresh attempt.
        service.rescan(obj["id"])
        deadline = __import__("time").monotonic() + 10
        while service.get_object(obj["id"])["state"] != "released" and __import__("time").monotonic() < deadline:
            __import__("time").sleep(0.05)
        obj = service.get_object(obj["id"])
        self.assertEqual("released", obj["state"])
        self.assertEqual(0, obj["cancel_requested"])
        __import__("time").sleep(0.3)  # let the worker thread finish its audit write
        deadline = __import__("time").monotonic() + 10
        while service.get_object(obj["id"])["state"] != "released" and __import__("time").monotonic() < deadline:
            __import__("time").sleep(0.05)
        self.assertEqual("released", service.get_object(obj["id"])["state"])

    def test_cancel_requires_ownership_or_admin_and_active_job(self):
        service = SFSSService(self.settings, self.store, [MockScanner()], InlineJobQueue())
        obj = self.upload("no-job.txt", b"plain\n")
        with self.assertRaises(ServiceError) as ctx:
            service.cancel_scan(obj["id"], "alice")  # scan already finished: nothing to cancel
        self.assertEqual(409, ctx.exception.status)
        with self.assertRaises(ServiceError) as ctx:
            service.cancel_scan(obj["id"], "reader")  # not owner, not admin
        self.assertEqual(404, ctx.exception.status)

    def test_s3_backend_roundtrip_uses_functional_buckets(self):
        """S3 后端全链路：上传落隔离桶→扫描→放行复制到 released 桶→完整性/下载。"""
        import io as _io
        from sfss.payload_store import S3PayloadStore

        class FakeS3:
            """方法签名与 boto3 S3 client 的 kwargs 调用一致。"""
            def __init__(self): self.objects = {}
            def upload_fileobj(self, stream, bucket, key):
                self.objects[(bucket, key)] = stream.read()
            def get_object(self, Bucket, Key):
                return {"Body": _io.BytesIO(self.objects[(Bucket, Key)])}
            def copy_object(self, Bucket, Key, CopySource):
                self.objects[(Bucket, Key)] = self.objects[(CopySource["Bucket"], CopySource["Key"])]
            def delete_object(self, Bucket, Key): self.objects.pop((Bucket, Key), None)
            def head_object(self, Bucket, Key):
                data = self.objects[(Bucket, Key)]
                return {"ContentLength": len(data), "ETag": '"s3-fake-stable-etag"'}

        fake = FakeS3()
        object.__setattr__(self.settings, "storage_backend", "s3")
        self.service.payload_store = S3PayloadStore(endpoint_url="http://s3.test",
                                                    access_key_file="", secret_file="",
                                                    bucket_prefix="sfss", client=fake)
        obj = self.upload("s3-roundtrip.txt", b"s3 payload body\n")
        # InlineJobQueue 同步扫描：upload 返回时对象已完成"隔离桶→放行桶"复制
        self.assertTrue(obj["storage_path"].startswith("s3://sfss-inbound-released/"),
                        obj["storage_path"])
        final = self.service.get_object(obj["id"])
        self.assertEqual("released", final["state"])
        self.assertNotIn(("sfss-inbound-isolation", obj["id"] + "/payload"), fake.objects)
        self.assertIn(("sfss-inbound-released", obj["id"] + "/payload"), fake.objects)
        self.assertTrue(self.service._payload_integrity(final))
        spooled = self.service.payload_file(final["storage_path"])
        self.assertEqual(b"s3 payload body\n", spooled.read_bytes())
        record = self.service.object_for_download(obj["id"], "alice")
        self.assertEqual(final["storage_path"], record["storage_path"])
        # 完整性（ETag 封存一致 → True），下载读取（spool）内容一致
        self.assertTrue(self.service._payload_integrity(final))
        spooled = self.service.payload_file(final["storage_path"])
        self.assertEqual(b"s3 payload body\n", spooled.read_bytes())
        record = self.service.object_for_download(obj["id"], "alice")
        self.assertEqual(final["storage_path"], record["storage_path"])

    def test_expired_purge_archives_s3_payload_when_archive_enabled(self):
        """S3+归档：过期清除时复制到 archive 桶（键含对象/来源桶）并删除原件、写审计。"""
        import io as _io
        from sfss.payload_store import S3PayloadStore

        class FakeS3:
            def __init__(self): self.objects = {}
            def upload_fileobj(self, stream, bucket, key): self.objects[(bucket, key)] = stream.read()
            def get_object(self, Bucket, Key): return {"Body": _io.BytesIO(self.objects[(Bucket, Key)])}
            def copy_object(self, Bucket, Key, CopySource):
                self.objects[(Bucket, Key)] = self.objects[(CopySource["Bucket"], CopySource["Key"])]
            def delete_object(self, Bucket, Key): self.objects.pop((Bucket, Key), None)
            def head_object(self, Bucket, Key):
                data = self.objects[(Bucket, Key)]
                return {"ContentLength": len(data), "ETag": '"s3-fake-stable-etag"'}
            def get_paginator(self, operation):
                store = self
                class P:
                    def paginate(self, Bucket):
                        return [{ "Contents": [{"Size": len(v)} for (b, k), v in store.objects.items() if b == Bucket]}]
                return P()

        fake = FakeS3()
        object.__setattr__(self.settings, "storage_backend", "s3")
        object.__setattr__(self.settings, "s3_archive_enabled", True)
        self.service.payload_store = S3PayloadStore(endpoint_url="http://s3.test",
                                                    access_key_file="", secret_file="",
                                                    bucket_prefix="sfss", client=fake)
        obj = self.upload("archive-me.txt", b"archive payload\n")
        final = self.service.get_object(obj["id"])
        self.assertTrue(final["storage_path"].startswith("s3://sfss-inbound-released/"))
        self.service.expire_object(obj["id"])
        # 过期后 purge：grace 归零后由 run_maintenance 真实调用点清除（DB 置空 + 审计）
        object.__setattr__(self.settings, "purge_grace_seconds", 0)
        stats = self.service.run_maintenance()
        self.assertGreaterEqual(stats.get("payloads_purged", 0), 1)
        self.assertIn(("sfss-archive", f"expired/{obj['id']}/sfss-inbound-released/{obj['id']}/payload"), fake.objects)
        self.assertNotIn(("sfss-inbound-released", obj["id"] + "/payload"), fake.objects)
        self.assertEqual("", self.store.one("SELECT storage_path FROM objects WHERE id=?", (obj["id"],))["storage_path"])
        event = self.store.one("SELECT details FROM audit_events WHERE action='payload.archived' AND object_id=?", (obj["id"],))
        self.assertIn("sfss-archive", event["details"])

    def test_admin_content_type_allowlist_releases_der_certificate(self):
        """管理员追加 DER 证书类型后，同一二进制从隔离变为放行。"""
        der = bytes.fromhex("30820331") + b"\x30\x82\x02\x19\xa0\x03\x02\x01\x02" + b"\x00" * 64
        # 未配置自定义类型：DER 二进制被隔离
        obj = self.upload("ca_root.crt", der)
        final = self.service.get_object(obj["id"])
        self.assertEqual("quarantined", final["state"])
        detail = json.loads(final["scan_detail"])
        self.assertTrue(any("unknown file content type" in r.get("detail", "") for r in detail))
        # 管理员追加 DER 证书类型
        self.service.set_custom_content_types(
            [{"media_type": "application/x-x509-ca-cert", "extension": ".crt",
              "magic_hex": "3082", "label": "DER X.509"}], "admin")
        detected, extra = self.service._detect(der[:8192])
        self.assertTrue(detected.known)
        self.assertEqual("application/x-x509-ca-cert", detected.media_type)
        self.assertFalse(extension_conflicts("ca_root.crt", detected, extra))
        # 同一文件重新上传：放行
        obj2 = self.upload("ca_root.crt", der)
        final2 = self.service.get_object(obj2["id"])
        self.assertEqual("released", final2["state"])
        # 扩展名冲突仍被拦截（.crt 声明与检测到的 zip 冲突）
        self.assertTrue(extension_conflicts("ca_root.zip", detected, extra))
        # 清除缓存验证 fail-closed：坏数据抛错
        self.store.set_config("custom_content_types", "{bad json", "admin")
        self.service._custom_type_entries = None
        with self.assertRaises(Exception):
            self.service.custom_content_types()

    def test_custom_types_never_override_builtin_types_and_ignore_storage_order(self):
        """内置类型是底线：自定义魔数不能改变内置类型的判定；条目之间长魔数优先，与存储顺序无关。"""
        der = {"media_type": "application/x-x509-ca-cert", "extension": ".crt", "magic_hex": "3082", "label": "DER"}
        p12 = {"media_type": "application/x-pkcs12", "extension": ".p12", "magic_hex": "30820f", "label": "PKCS#12"}
        short = {"media_type": "application/x-percent-p", "extension": "", "magic_hex": "2550", "label": "宽泛魔数"}
        pdf = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
        self.service.set_custom_content_types([short], "admin")
        detected, extra = self.service._detect(pdf)
        self.assertEqual("application/pdf", detected.media_type)               # 内置优先
        self.assertFalse(extension_conflicts("report.pdf", detected, extra))    # 正常 PDF 不会被判为类型冲突
        self.assertEqual("application/x-percent-p", self.service._detect(b"%P\x00\x01")[0].media_type)  # 内置覆盖不到的仍被识别
        self.assertEqual("released", self.service.get_object(self.upload("report.pdf", pdf)["id"])["state"])
        keystore = bytes.fromhex("30820f0002010330820d")
        certificate = bytes.fromhex("30820331") + b"\x30\x82\x02\x19\xa0\x03\x02\x01\x02"
        for entries in ([der, p12], [p12, der]):
            with self.subTest(order=[e["label"] for e in entries]):
                self.service.set_custom_content_types(entries, "admin")
                detected, extra = self.service._detect(keystore)
                self.assertEqual("application/x-pkcs12", detected.media_type)    # 长魔数 30820f 优先于 3082
                self.assertFalse(extension_conflicts("keystore.p12", detected, extra))
                self.assertEqual("application/x-x509-ca-cert", self.service._detect(certificate)[0].media_type)

    def test_custom_extension_binding_rejects_other_formats_sharing_the_extension(self):
        """绑定扩展名即该扩展名“声明”为此类型：同扩展名的其他格式判为冲突；留空则只按魔数识别。"""
        pem = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
        der = bytes.fromhex("30820331") + b"\x30\x82\x02\x19\xa0\x03\x02\x01\x02"
        base = {"media_type": "application/x-x509-ca-cert", "magic_hex": "3082", "label": "DER"}
        self.service.set_custom_content_types([{**base, "extension": ".crt"}], "admin")
        detected, extra = self.service._detect(pem)
        self.assertTrue(extension_conflicts("server.crt", detected, extra))     # PEM 文本的 .crt → 冲突
        self.assertFalse(extension_conflicts("server.pem", detected, extra))
        self.service.set_custom_content_types([{**base, "extension": ""}], "admin")
        detected, extra = self.service._detect(pem)
        self.assertFalse(extension_conflicts("server.crt", detected, extra))    # 留空 → PEM .crt 不再冲突
        self.assertEqual("application/x-x509-ca-cert", self.service._detect(der)[0].media_type)  # DER 仍按魔数识别

    def test_scan_progress_visible_during_scan_is_replaced_by_final_verdicts(self):
        seen = []
        store = self.store
        class Observer(MockScanner):
            def scan(self, path):
                row = store.one("SELECT scan_detail FROM objects WHERE storage_path=? AND state='scanning'", (str(path),))
                seen.extend(json.loads(row["scan_detail"]))
                return super().scan(path)
        self.service.scanners = [MockScanner(), Observer()]
        obj = self.upload("progress.txt", b"progress test\n")
        self.assertEqual([(1, 2, "running")], [(r["completed"], r["total"], r["status"]) for r in seen])
        obj = self.service.get_object(obj["id"])
        self.assertEqual("released", obj["state"])
        self.assertEqual(["clean", "clean"], [r["status"] for r in json.loads(obj["scan_detail"])])

    def test_scanner_error_fails_closed(self):
        service = SFSSService(self.settings, self.store, [ErrorScanner()], InlineJobQueue())
        obj = service.upload("notes.txt", io.BytesIO(b"safe looking"), 12, "alice")
        self.assertEqual("quarantined", obj["state"])

    def test_scanner_exception_fails_closed(self):
        service = SFSSService(self.settings, self.store, [RaisingScanner()], InlineJobQueue())
        obj = service.upload("notes.txt", io.BytesIO(b"safe looking"), 12, "alice")
        self.assertEqual("quarantined", obj["state"])

    def test_inbound_payload_changed_by_scanner_is_quarantined_before_release(self):
        service = SFSSService(self.settings, self.store, [MutatingCleanScanner()], InlineJobQueue())
        obj = service.upload("notes.txt", io.BytesIO(b"safe looking"), 12, "alice")
        self.assertEqual("quarantined", obj["state"])
        self.assertIn("post-scan-integrity", obj["scan_detail"])

    def test_outbound_payload_changed_by_scanner_never_reaches_approval(self):
        self.enable_outbound()
        self.service.scanners = [MutatingCleanScanner()]
        body = b"safe outbound text"
        transfer = self.service.upload_outbound(
            "handoff.txt", io.BytesIO(body), len(body), "alice")
        self.assertEqual("quarantined", transfer["state"])
        self.assertIsNone(transfer["approval_id"])
        self.assertIn("post-scan-integrity", transfer["scan_detail"])

    def test_production_runtime_drift_quarantines_background_scan_without_invoking_scanner(self):
        secret = self.settings.data_dir / "runtime-manifest.key"
        secret.write_text("m" * 32, encoding="utf-8"); secret.chmod(0o600)
        candidate = replace(self.settings, environment="production", manifest_hmac_key="m" * 32,
                            manifest_hmac_key_file=str(secret), expected_config_sha256="0" * 64)
        self.service.settings = replace(candidate, expected_config_sha256=candidate.configuration_fingerprint(
            self.store.all("SELECT key,value FROM system_config ORDER BY key")))
        self.store.set_config("retention_seconds", "7200", "test-drift")
        scanner = self.service.scanners[0]; original_scan = scanner.scan
        scanner.scan = lambda _path: self.fail("scanner must not run under unaccepted configuration")
        try:
            obj = self.upload("drift.txt", b"drift")
        finally:
            scanner.scan = original_scan
            self.service.settings = self.settings
        current = self.service.get_object(obj["id"])
        self.assertEqual("quarantined", current["state"])
        self.assertEqual("runtime-policy", json.loads(current["scan_detail"])[0]["scanner"])

    def test_only_owner_and_platform_admin_reach_personal_files(self):
        obj = self.upload("notes.txt", b"safe")
        with self.assertRaises(ServiceError):
            self.service.object_for_download(obj["id"], "reader")
        self.store.ensure_user("platform-operator", True)
        downloaded = self.service.object_for_download(obj["id"], "platform-operator")
        self.assertEqual(obj["id"], downloaded["id"])

    def test_personal_space_denies_other_users(self):
        obj = self.upload("notes.txt", b"safe")
        with self.assertRaises(ServiceError) as context:
            self.service.object_for_download(obj["id"], "reader")
        self.assertEqual(404, context.exception.status)

    def test_audit_is_append_only(self):
        self.store.audit(request_id="r1", actor="alice", action="test", 
                         object_id=None, outcome="success", source_zone="green",
                         remote_addr="127.0.0.1", details={})
        verification = self.store.verify_audit_chain()
        self.assertGreaterEqual(verification["events"], 1)
        self.assertEqual(64, len(verification["head"]))
        with self.assertRaises(Exception):
            self.store.execute("DELETE FROM audit_events")

    def test_offline_audit_tampering_is_detected_on_startup(self):
        self.store.audit(request_id="r1", actor="alice", action="test", 
                         object_id=None, outcome="success", source_zone="green",
                         remote_addr="127.0.0.1", details={})
        with self.store.connect() as db:
            db.execute("DROP TRIGGER audit_no_update")
            db.execute("UPDATE audit_events SET actor='mallory' WHERE request_id='r1'")
        with self.assertRaisesRegex(RuntimeError, "audit chain verification failed"):
            Store(self.store.path)

    def test_state_transition_events_are_audited(self):
        obj = self.upload("notes.txt", b"safe")
        events = self.store.all(
            "SELECT action,details FROM audit_events WHERE object_id=? ORDER BY id", (obj["id"],)
        )
        self.assertGreaterEqual(len(events), 3)
        self.assertTrue(all(event["action"] in {
            "object.upload", "object.state_changed", "scan.complete"} for event in events))
        released = next(event for event in events if event["action"] == "object.state_changed" and
                        json.loads(event["details"])["to"] == "released")
        self.assertTrue(json.loads(released["details"])["scan_detail"])

    def test_approval_comment_length_is_bounded_before_persistence(self):
        self.enable_outbound(); body = b"approval comment"
        transfer = self.service.upload_outbound(
            "comment.txt", io.BytesIO(body), len(body), "alice")
        with self.assertRaisesRegex(ServiceError, "comment is too long"):
            self.service.decide_outbound(
                transfer["id"], True, "x" * 1001, "approver")
        self.assertEqual("pending_approval", self.service.get_outbound(transfer["id"])["state"])

    def test_outbound_purpose_is_validated_and_persisted_to_the_transfer(self):
        self.enable_outbound()
        with self.assertRaisesRegex(ServiceError, "purpose is only accepted"):
            self.service.create_upload_session("inbound", "in.txt", 4, "alice", purpose="inbound has none")
        with self.assertRaisesRegex(ServiceError, "500"):
            self.service.create_upload_session("outbound", "big.txt", 4, "alice", purpose="x" * 501)
        with self.assertRaisesRegex(ServiceError, "control characters"):
            self.service.create_upload_session("outbound", "ctl.txt", 4, "alice", purpose="bad\x00purpose")
        digest = hashlib.sha256(b"deliver").hexdigest()
        session = self.service.create_upload_session(
            "outbound", "deliver.txt", 7, "alice", expected_sha256=digest,
            purpose="交付客户X的网表，工单#12345")
        self.assertEqual("交付客户X的网表，工单#12345", session["purpose"])
        self.service.put_upload_part(session["id"], 1, io.BytesIO(b"deliver"), 7,
                                     digest, "alice")
        transfer = self.service.complete_upload_session(session["id"], "alice")
        self.assertEqual("pending_approval", transfer["state"])
        self.assertEqual("交付客户X的网表，工单#12345", transfer["purpose"])
        event = self.store.one(
            "SELECT details FROM audit_events WHERE action='upload.session.create' "
            "AND object_id=? ORDER BY id DESC", (session["id"],))
        self.assertIn("工单#12345", event["details"])

    def test_outbound_preview_is_bounded_evidence_for_approvers(self):
        self.enable_outbound()
        body = b"netlist line one\nnetlist line two\n"
        transfer = self.service.upload_outbound("net.txt", io.BytesIO(body), len(body), "alice")
        self.assertEqual("pending_approval", transfer["state"])
        with self.assertRaisesRegex(ServiceError, "approver required"):
            self.service.outbound_preview(transfer["id"], "reader")
        preview = self.service.outbound_preview(transfer["id"], "approver")
        self.assertEqual("text", preview["kind"])
        self.assertIn("netlist line one", preview["preview"])
        self.assertEqual("not_declared", preview["hash_commitment"])
        self.assertEqual("", preview["purpose"])

        blob = b"\x00\x01\x02\x03" * 64
        binary = self.service.upload_outbound("blob.bin", io.BytesIO(blob), len(blob), "alice")
        self.assertEqual("quarantined", binary["state"])
        hex_preview = self.service.outbound_preview(binary["id"], "admin")
        self.assertEqual("hex", hex_preview["kind"])
        self.assertTrue(hex_preview["preview"].startswith("00000000"))

        gds = (b"\x00\x06\x00\x02\x00\x03" +
               b"\x00\x1c\x01\x02" + b"\x00\x00" * 12 +
               b"\x00\x0c\x02\x06LIBTEST\x00")
        layout = self.service.upload_outbound("layout.gds", io.BytesIO(gds), len(gds), "alice")
        gds_preview = self.service.outbound_preview(layout["id"], "approver")
        self.assertEqual("gds", gds_preview["kind"])
        self.assertIn("LIBTEST", gds_preview["preview"])

        fpga = (b"\x00\x09\x0f\xf0\x0f\xf0\x0f\xf0\x0f\xf0\x00\x00\x01" +
                b"a\x00\x06design" + b"b\x00\x04xc7z" + b"c\x00\x0a2026/01/01" + b"d\x00\x0810:00:00" +
                b"e\x00\x00\x00\x04" + b"\xff\xff\xfd\xfb")
        summary = SFSSService._fpga_summary(fpga)
        self.assertEqual("fpga", summary["kind"])
        self.assertIn("design", summary["preview"])

        self.service.decide_outbound(transfer["id"], True, "ok", "approver")
        with self.assertRaisesRegex(ServiceError, "awaiting approval"):
            self.service.outbound_preview(transfer["id"], "approver")

    def test_invalid_state_transition_is_rejected(self):
        obj = self.upload("notes.txt", b"safe")
        with self.assertRaises(RuntimeError):
            self.service.transition(obj["id"], "pending_scan")

    def test_state_change_rolls_back_when_chained_audit_cannot_commit(self):
        queue = HoldingQueue()
        service = SFSSService(self.settings, self.store, [MockScanner()], queue)
        obj = service.upload("atomic.txt", io.BytesIO(b"atomic audit"), 12, "alice")
        before_events = self.store.one("SELECT COUNT(*) AS value FROM audit_events")["value"]
        with patch.object(self.store, "_append_audit", side_effect=RuntimeError("audit unavailable")):
            with self.assertRaisesRegex(RuntimeError, "audit unavailable"):
                service.transition(obj["id"], "scanning")
        self.assertEqual("pending_scan", service.get_object(obj["id"])["state"])
        self.assertEqual(before_events,
                         self.store.one("SELECT COUNT(*) AS value FROM audit_events")["value"])

        self.enable_outbound()
        outbound_service = SFSSService(self.settings, self.store, [MockScanner()], HoldingQueue())
        body = b"outbound atomic"
        transfer = outbound_service.upload_outbound(
            "atomic.txt", io.BytesIO(body), len(body), "alice")
        with patch.object(self.store, "_append_audit", side_effect=RuntimeError("audit unavailable")):
            with self.assertRaisesRegex(RuntimeError, "audit unavailable"):
                outbound_service.outbound_transition(transfer["id"], "scanning")
        self.assertEqual("pending_scan", outbound_service.get_outbound(transfer["id"])["state"])

    def test_upload_creation_and_part_commit_roll_back_when_audit_fails(self):
        before = self.store.one("SELECT COUNT(*) AS value FROM objects")["value"]
        audit = {"request_id":"upload-failure", "actor":"alice", "action":"object.upload",
                 "object_id":None, "outcome":"accepted",
                 "source_zone":"green", "remote_addr":"127.0.0.1", "details":{}}
        with patch.object(self.store, "_append_audit", side_effect=RuntimeError("audit unavailable")):
            with self.assertRaisesRegex(RuntimeError, "audit unavailable"):
                self.service.upload("atomic.txt", io.BytesIO(b"atomic"), 6,
                                    "alice", audit=audit)
        self.assertEqual(before, self.store.one("SELECT COUNT(*) AS value FROM objects")["value"])

        session = self.service.create_upload_session(
            "inbound", "part.txt", 4, "alice")
        part_audit = {"request_id":"part-failure", "actor":"alice",
                      "action":"upload.part.complete",
                      "object_id":session["id"], "outcome":"success", "source_zone":"green",
                      "remote_addr":"127.0.0.1", "details":{"part_number":1}}
        with patch.object(self.store, "_append_audit", side_effect=RuntimeError("audit unavailable")):
            with self.assertRaisesRegex(RuntimeError, "audit unavailable"):
                self.service.put_upload_part(
                    session["id"], 1, io.BytesIO(b"part"), 4,
                    hashlib.sha256(b"part").hexdigest(), "alice", audit=part_audit)
        self.assertIsNone(self.store.one(
            "SELECT part_number FROM upload_parts WHERE upload_id=?", (session["id"],)))
        retry = self.service.put_upload_part(
            session["id"], 1, io.BytesIO(b"part"), 4,
            hashlib.sha256(b"part").hexdigest(), "alice")
        self.assertEqual(1, retry["part_number"])

    def test_platform_approver_role_can_be_granted_and_revoked(self):
        self.assertFalse(self.store.is_approver("alice"))
        self.store.execute("UPDATE users SET approver=1 WHERE username='alice'")
        self.assertTrue(self.store.is_approver("alice"))
        with self.assertRaises(ServiceError):
            self.service.decide_outbound("nonexistent", True, "comment", "reader")
        self.store.execute("UPDATE users SET approver=0 WHERE username='alice'")
        self.assertFalse(self.store.is_approver("alice"))

    def test_service_identity_disable_revokes_derived_tokens_atomically(self):
        self.store.execute(
            "INSERT INTO users(username,principal_type,enabled) VALUES('green-agent','service',1)")
        raw, _ = ServiceTokens(self.store).issue(
            label="atomic identity", username="green-agent",
            zone="green", permissions=["inbound_upload"], expires_at=2 ** 31,
            created_by="admin")
        self.assertEqual("green-agent", ServiceTokens(self.store).authenticate(raw).username)
        audit = {"request_id":"identity-failure", "actor":"admin",
                 "action":"admin.service_identity.update", "object_id":None,
                 "outcome":"success", "source_zone":"admin", "remote_addr":"127.0.0.1",
                 "details":{"username":"green-agent", "enabled":False}}
        with patch.object(self.store, "_append_audit", side_effect=RuntimeError("audit unavailable")):
            with self.assertRaisesRegex(RuntimeError, "audit unavailable"):
                self.store.execute_audited(
                    "UPDATE users SET enabled=0 WHERE username=?", ("green-agent",),
                    error="service identity disappeared", audit=audit)
        self.assertEqual(1, self.store.one(
            "SELECT enabled FROM users WHERE username='green-agent'")["enabled"])
        self.assertEqual("green-agent", ServiceTokens(self.store).authenticate(raw).username)

    def test_quarantined_object_can_be_rescanned_and_released_object_expired(self):
        unknown = self.upload("layout.gds", b"\x00\x01\x02")
        self.service.rescan(unknown["id"])
        self.assertEqual("quarantined", self.service.get_object(unknown["id"])["state"])
        released = self.upload("notes.txt", b"safe")
        self.service.expire_object(released["id"])
        self.assertEqual("expired", self.service.get_object(released["id"])["state"])

    def enable_outbound(self):
        self.service.set_outbound_policy({"enabled": True, "approval_provider": "local",
            "allowed_classifications": ["GDS", "FPGA_BITFILE", "GENERAL"],
            "approval_timeout_hours": 24, "download_ttl_hours": 24}, "admin")

    def test_red_outbound_local_approval_to_green_download(self):
        self.enable_outbound(); body = b"approved general handoff"
        transfer = self.service.upload_outbound("handoff.txt", io.BytesIO(body), len(body), "alice")
        self.assertEqual("pending_approval", transfer["state"])
        self.assertEqual("GENERAL", transfer["classification"])
        transfer = self.service.decide_outbound(transfer["id"], True, "approved", "approver")
        self.assertEqual("released_to_green", transfer["state"])
        downloaded = self.service.outbound_for_download(transfer["id"], "alice")
        self.assertEqual(body, Path(downloaded["storage_path"]).read_bytes())

    def test_unknown_outbound_is_quarantined_and_cannot_be_approved(self):
        self.enable_outbound(); body = b"\x00\x01\x02\x03"
        transfer = self.service.upload_outbound("layout.bin", io.BytesIO(body), len(body), "alice")
        self.assertEqual("quarantined", transfer["state"])
        with self.assertRaises(ServiceError):
            self.service.decide_outbound(transfer["id"], True, "", "approver")

    def test_outbound_rejection_never_releases(self):
        self.enable_outbound(); body = b"reject this handoff"
        transfer = self.service.upload_outbound("handoff.txt", io.BytesIO(body), len(body), "alice")
        transfer = self.service.decide_outbound(transfer["id"], False, "policy denied", "approver")
        self.assertEqual("approval_rejected", transfer["state"])
        with self.assertRaises(ServiceError):
            self.service.outbound_for_download(transfer["id"], "reader")

    def test_production_runtime_drift_blocks_approved_outbound_promotion(self):
        self.enable_outbound(); body = b"approved but runtime drifted"
        transfer = self.service.upload_outbound(
            "handoff.txt", io.BytesIO(body), len(body), "alice")
        self.store.execute("UPDATE outbound_transfers SET state='approved' WHERE id=?", (transfer["id"],))
        secret = self.settings.data_dir / "outbound-runtime-manifest.key"
        secret.write_text("m" * 32, encoding="utf-8"); secret.chmod(0o600)
        candidate = replace(self.settings, environment="production", manifest_hmac_key="m" * 32,
                            manifest_hmac_key_file=str(secret), expected_config_sha256="0" * 64)
        self.service.settings = replace(candidate, expected_config_sha256=candidate.configuration_fingerprint(
            self.store.all("SELECT key,value FROM system_config ORDER BY key")))
        self.store.set_config("retention_seconds", "7200", "test-drift")
        try:
            with self.assertRaisesRegex(ServiceError, "accepted state") as context:
                self.service.release_approved_outbound(transfer["id"])
            self.assertEqual(503, context.exception.status)
        finally:
            self.service.settings = self.settings
        current = self.service.get_outbound(transfer["id"])
        self.assertEqual("approved", current["state"])
        self.assertIn("outbound/isolation", current["storage_path"])

    def test_gds_is_classified_from_binary_records_not_extension(self):
        self.enable_outbound()
        body = (b"\x00\x06\x00\x02\x02\x58" + b"\x00\x1c\x01\x02" + (b"\x00" * 24) +
                b"\x00\x08\x02\x06LIB\x00")
        transfer = self.service.upload_outbound("layout.binary", io.BytesIO(body), len(body), "alice")
        self.assertEqual("pending_approval", transfer["state"])
        self.assertEqual("GDS", transfer["classification"])

    def test_weak_gds_and_fpga_markers_do_not_authorize_classification(self):
        self.enable_outbound()
        weak_gds = b"\x00\x06\x00\x02\x02\x58" + b"\x00\x1c\x01\x02" + (b"\x00" * 24)
        weak_fpga = b"\x00" + b"\xff\x00\xff\x00\xff\x00\xff" + b"\xaa\x99\x55\x66"
        for name, body in (("weak.gds", weak_gds), ("weak.bit", weak_fpga)):
            with self.subTest(name=name):
                transfer = self.service.upload_outbound(
                    name, io.BytesIO(body), len(body), "alice")
                self.assertEqual("quarantined", transfer["state"])
                self.assertIsNone(transfer["classification"])

    def test_structured_xilinx_bit_container_is_classified(self):
        self.enable_outbound()
        magic = b"\x00\x09\x0f\xf0\x0f\xf0\x0f\xf0\x0f\xf0\x00\x00\x01"
        fields = b"".join(bytes([tag]) + len(value).to_bytes(2, "big") + value for tag, value in (
            (ord("a"), b"design\x00"), (ord("b"), b"part\x00"),
            (ord("c"), b"2026/08/09\x00"), (ord("d"), b"12:00:00\x00")))
        payload = b"\xff\xff\xff\xff\xaa\x99\x55\x66"
        body = magic + fields + b"e" + len(payload).to_bytes(4, "big") + payload
        transfer = self.service.upload_outbound(
            "design.bin", io.BytesIO(body), len(body), "alice")
        self.assertEqual("pending_approval", transfer["state"])
        self.assertEqual("FPGA_BITFILE", transfer["classification"])

    def test_ip_allowlist_normalizes_individual_ipv4_and_ipv6_addresses(self):
        values = self.service.normalize_cidrs(["127.0.0.1", "::1", "10.0.1.7/24"])
        self.assertEqual(["127.0.0.1/32", "::1/128", "10.0.1.0/24"], values)

    def test_approval_move_failure_persists_recoverable_approved_state(self):
        self.enable_outbound(); body = b"safe handoff"
        transfer = self.service.upload_outbound("handoff.txt", io.BytesIO(body), len(body), "alice")
        with patch("sfss.service.os.replace", side_effect=OSError("disk unavailable")):
            with self.assertRaises(ServiceError):
                self.service.decide_outbound(transfer["id"], True, "ok", "approver")
        self.assertEqual("approved", self.service.get_outbound(transfer["id"])["state"])
        recovered = self.service.run_maintenance()
        self.assertEqual(1, recovered["approved_release_retried"])
        self.assertEqual("released_to_green", self.service.get_outbound(transfer["id"])["state"])

    def test_approved_release_recovers_crash_after_move_before_database_update(self):
        self.enable_outbound(); body = b"crash recovery handoff"
        transfer = self.service.upload_outbound("recover.txt", io.BytesIO(body), len(body), "alice")
        self.service.outbound_transition(transfer["id"], "approved", approval_actor="approver",
                                         approval_comment="durable decision")
        target_dir = self.service.outbound_released / transfer["id"]
        target_dir.mkdir(mode=0o700)
        target = target_dir / "payload"
        Path(transfer["storage_path"]).replace(target)
        recovered = self.service.release_approved_outbound(transfer["id"])
        self.assertEqual("released_to_green", recovered["state"])
        self.assertEqual(str(target), recovered["storage_path"])
        self.assertEqual(body, target.read_bytes())
        self.assertEqual("released_to_green", self.service.release_approved_outbound(transfer["id"])["state"])

    def test_maintenance_expires_approval_and_purges_payload(self):
        settings = replace(self.settings, purge_grace_seconds=0)
        service = SFSSService(settings, self.store, [MockScanner()], InlineJobQueue())
        self.enable_outbound(); body = b"approval timeout"
        transfer = service.upload_outbound("handoff.txt", io.BytesIO(body), len(body), "alice")
        self.store.execute("UPDATE outbound_transfers SET approval_expires_at=0 WHERE id=?", (transfer["id"],))
        stats = service.run_maintenance()
        expired = service.get_outbound(transfer["id"])
        self.assertEqual("expired", expired["state"])
        self.assertEqual(1, stats["outbound_expired"])
        # 过期与清除若跨过秒边界，记录的 updated_at 会晚于本次维护的截止时间，要到下一次维护才清除
        # （既有行为；生产默认宽限期为小时级，无实际影响）。最多再跑两次，使测试不依赖是否跨秒。
        for _ in range(2):
            if not expired["storage_path"]: break
            time.sleep(1.1)
            stats["payloads_purged"] += service.run_maintenance()["payloads_purged"]
            expired = service.get_outbound(transfer["id"])
        self.assertEqual("", expired["storage_path"])
        self.assertEqual(1, stats["payloads_purged"])
        self.assertIsNotNone(self.store.one(
            "SELECT id FROM audit_events WHERE action='outbound.payload_purged' AND object_id=?",
            (transfer["id"],)))

    def test_policy_disable_blocks_pending_approval_and_green_download(self):
        self.enable_outbound(); body = b"policy changes"
        transfer = self.service.upload_outbound("handoff.txt", io.BytesIO(body), len(body), "alice")
        self.service.set_outbound_policy({"enabled": False, "approval_provider": "local",
            "allowed_classifications":["GENERAL"], "approval_timeout_hours":24, "download_ttl_hours":24}, "admin")
        with self.assertRaises(ServiceError):
            self.service.decide_outbound(transfer["id"], True, "", "approver")

    def test_platform_policy_can_forbid_local_outbound_approval(self):
        locked = SFSSService(replace(self.settings, allow_local_approval=False), self.store,
                             [MockScanner()], InlineJobQueue())
        with self.assertRaisesRegex(ServiceError, "local outbound approval is disabled"):
            locked.set_outbound_policy({"enabled":True, "approval_provider":"local",
                "allowed_classifications":["GENERAL"], "approval_timeout_hours":24,
                "download_ttl_hours":24}, "admin")

    def test_wecom_policy_requires_relay_and_cannot_be_decided_locally(self):
        policy = {"enabled":True, "approval_provider":"wecom", "allowed_classifications":["GENERAL"],
                  "approval_timeout_hours":24, "download_ttl_hours":24}
        with self.assertRaisesRegex(ServiceError, "approval relay is not safely configured"):
            self.service.set_outbound_policy(policy, "admin")
        files = []
        for name in ("relay-ca.pem", "relay-client.pem", "relay-key.pem"):
            path = self.settings.data_dir / name; path.write_text("fixture", encoding="utf-8"); files.append(str(path))
        Path(files[2]).chmod(0o600)
        configured = replace(
            self.settings, approval_relay_url="https://approval-relay.internal/v1/requests",
            approval_relay_ca_file=files[0], approval_relay_client_cert=files[1],
            approval_relay_client_key=files[2], approval_relay_submit_hmac_key="s" * 32,
            approval_relay_callback_hmac_key="c" * 32,
        )
        service = SFSSService(configured, self.store, [MockScanner()], InlineJobQueue())
        service.set_outbound_policy(policy, "admin")
        captured = {}
        def transport(_provider, body, headers):
            captured.update(body=body, headers=headers)
            return b'{"approval_id":"relay-request-1"}'
        with patch("sfss.approvals.WeComApprovalProvider._post", transport):
            transfer = service.upload_outbound("relay.txt", io.BytesIO(b"relay payload"),
                                               len(b"relay payload"), "alice")
        self.assertEqual("pending_approval", transfer["state"])
        self.assertEqual("relay-request-1", transfer["approval_id"])
        submission = json.loads(captured["body"])
        self.assertNotIn("project_id", submission)
        self.assertEqual(transfer["id"], submission["transfer_id"])
        self.assertEqual(transfer["sha256"], submission["sha256"])
        self.assertEqual(transfer["uploader"], submission["uploader"])
        timestamp = captured["headers"]["X-SFSS-Approval-Timestamp"]
        nonce = captured["headers"]["X-SFSS-Approval-Nonce"]
        self.assertEqual(relay_signature("s" * 32, timestamp, nonce, captured["body"]),
                         captured["headers"]["X-SFSS-Approval-Signature"])
        with self.assertRaisesRegex(ServiceError, "cannot be decided locally"):
            service.decide_outbound(transfer["id"], True, "bypass", "approver")
        with patch("sfss.approvals.WeComApprovalProvider._post",
                   lambda _provider, _body, _headers: b'{"approval_id":"invalid id"}'):
            failed = service.upload_outbound("relay-failed.txt", io.BytesIO(b"relay unavailable"),
                                             len(b"relay unavailable"), "alice")
        self.assertEqual("quarantined", failed["state"])

    def test_download_integrity_failure_expires_tampered_payload(self):
        obj = self.upload("notes.txt", b"original")
        Path(obj["storage_path"]).chmod(0o600)
        Path(obj["storage_path"]).write_bytes(b"tampered")
        with self.assertRaises(ServiceError):
            self.service.object_for_download(obj["id"], "alice")
        self.assertEqual("expired", self.service.get_object(obj["id"])["state"])

    def test_full_integrity_reader_never_follows_symbolic_links(self):
        target = self.settings.data_dir / "integrity-target"
        target.write_bytes(b"trusted bytes")
        link = self.settings.data_dir / "integrity-link"; link.symlink_to(target)
        record = {"size":13, "sha256":hashlib.sha256(b"trusted bytes").hexdigest()}
        self.assertFalse(self.service._full_integrity(record, link))

    def test_isolation_tampering_before_scan_is_quarantined(self):
        queue = HoldingQueue()
        service = SFSSService(self.settings, self.store, [MockScanner()], queue)
        obj = service.upload("pending.txt", io.BytesIO(b"original"), 8, "alice")
        path = Path(obj["storage_path"]); path.write_bytes(b"tampered")
        job, args = queue.jobs.pop(); job(*args)
        current = service.get_object(obj["id"])
        self.assertEqual("quarantined", current["state"])
        self.assertIn("payload changed after upload", current["scan_detail"])

    def test_outbound_tampering_after_scan_blocks_approval(self):
        self.enable_outbound(); body = b"safe handoff"
        transfer = self.service.upload_outbound("handoff.txt", io.BytesIO(body), len(body), "alice")
        path = Path(transfer["storage_path"]); path.write_bytes(b"evil handoff")
        with self.assertRaisesRegex(ServiceError, "integrity"):
            self.service.decide_outbound(transfer["id"], True, "ok", "approver")
        self.assertEqual("expired", self.service.get_outbound(transfer["id"])["state"])

    def test_startup_permission_hardening_reseals_verified_legacy_payload(self):
        obj = self.upload("legacy.txt", b"legacy")
        path = Path(obj["storage_path"]); path.chmod(0o644)
        stats = self.service.harden_existing_storage_permissions()
        self.assertEqual(0, stats["invalid"])
        self.assertEqual(0o400, path.stat().st_mode & 0o777)

    def test_restart_requeues_pending_and_quarantines_interrupted_scan(self):
        queue = HoldingQueue()
        service = SFSSService(self.settings, self.store, [MockScanner()], queue)
        pending = service.upload("pending.txt", io.BytesIO(b"pending"), 7, "alice")
        self.assertEqual("pending_scan", pending["state"])
        self.store.execute("UPDATE objects SET state='scanning' WHERE id=?", (pending["id"],))

        stats = service.recover_interrupted_jobs()

        self.assertEqual("quarantined", service.get_object(pending["id"])["state"])
        self.assertEqual(1, stats["interrupted_quarantined"])
        self.assertEqual(0, stats["inbound_requeued"])

        another = service.upload("queued.txt", io.BytesIO(b"queued"), 6, "alice")
        queued_before = len(queue.jobs)
        stats = service.recover_interrupted_jobs()
        self.assertEqual(1, stats["inbound_requeued"])
        self.assertEqual(queued_before + 1, len(queue.jobs))
        self.assertEqual("pending_scan", service.get_object(another["id"])["state"])

    def test_interrupted_or_stale_classification_is_quarantined_not_stranded(self):
        self.enable_outbound()
        service = SFSSService(self.settings, self.store, [MockScanner()], HoldingQueue())
        body = b"classified crash"
        transfer = service.upload_outbound(
            "crash.txt", io.BytesIO(body), len(body), "alice")
        service.outbound_transition(transfer["id"], "scanning")
        service.outbound_transition(transfer["id"], "classified", classification="GENERAL")
        stats = service.recover_interrupted_jobs()
        recovered = service.get_outbound(transfer["id"])
        self.assertEqual("quarantined", recovered["state"])
        self.assertIn("approval submission interrupted", recovered["scan_detail"])
        self.assertEqual(1, stats["interrupted_quarantined"])

        second = service.upload_outbound(
            "stale.txt", io.BytesIO(body), len(body), "alice")
        service.outbound_transition(second["id"], "scanning")
        service.outbound_transition(second["id"], "classified", classification="GENERAL")
        self.store.execute("UPDATE outbound_transfers SET updated_at=? WHERE id=?",
                           (int(__import__("time").time()) - self.settings.scan_timeout_seconds - 1,
                            second["id"]))
        service.run_maintenance()
        self.assertEqual("quarantined", service.get_outbound(second["id"])["state"])

    def test_multipart_completion_recovers_both_database_filesystem_crash_windows(self):
        service = SFSSService(self.settings, self.store, [MockScanner()], HoldingQueue())
        session = service.create_upload_session(
            "inbound", "recover.txt", 7, "alice",
            hashlib.sha256(b"recover").hexdigest())
        service.put_upload_part(session["id"], 1, io.BytesIO(b"recover"), 7,
                                hashlib.sha256(b"recover").hexdigest(), "alice")
        with patch.object(service, "_finalize_upload_session",
                          side_effect=RuntimeError("crash after object registration")):
            with self.assertRaisesRegex(RuntimeError, "crash after object"):
                service.complete_upload_session(session["id"], "alice")
        interrupted = service.get_upload_session(session["id"], "alice")
        self.assertEqual("uploading", interrupted["state"])
        self.assertIsNotNone(service._registered_upload_record(interrupted))
        # A same-process retry can bind the original object without creating a duplicate.
        completed = service.complete_upload_session(session["id"], "alice")
        self.assertEqual(interrupted["object_id"], completed["id"])
        self.assertEqual(1, self.store.one("SELECT COUNT(*) AS value FROM objects WHERE filename='recover.txt'")["value"])

        second = service.create_upload_session("inbound", "retry.txt", 5, "alice")
        service.put_upload_part(second["id"], 1, io.BytesIO(b"retry"), 5,
                                hashlib.sha256(b"retry").hexdigest(), "alice")
        planned = "11111111-1111-1111-1111-111111111111"
        self.store.execute("UPDATE upload_sessions SET state='completing',object_id=? WHERE id=?",
                           (planned, second["id"]))
        orphan = service.isolation / planned; orphan.mkdir(mode=0o700); (orphan / "payload").write_bytes(b"orphan")
        stats = service.recover_interrupted_jobs()
        reset = service.get_upload_session(second["id"], "alice")
        self.assertEqual("uploading", reset["state"])
        self.assertEqual(1, stats["upload_completions_reset"])
        self.assertFalse(orphan.exists())
        self.assertEqual(1, len(reset["parts"]))
        retried = service.complete_upload_session(second["id"], "alice")
        self.assertEqual(planned, retried["id"])

    def test_duplicate_scan_delivery_does_not_change_released_object(self):
        obj = self.upload("notes.txt", b"safe")
        self.service.scan_object(obj["id"])
        self.assertEqual("released", self.service.get_object(obj["id"])["state"])
        event = self.store.one(
            "SELECT outcome FROM audit_events WHERE object_id=? AND action='scan.duplicate_ignored'",
            (obj["id"],),
        )
        self.assertEqual("ignored", event["outcome"])

    def test_sensitive_local_storage_permissions_are_restricted(self):
        self.assertEqual(0o700, self.settings.data_dir.stat().st_mode & 0o777)
        for directory in (self.settings.data_dir / "objects", self.service.isolation,
                          self.service.released, self.settings.data_dir / "outbound",
                          self.service.outbound_isolation, self.service.outbound_released,
                          self.service.upload_staging):
            self.assertEqual(0o700, directory.stat().st_mode & 0o777, str(directory))
        self.assertEqual(0o600, self.store.path.stat().st_mode & 0o777)
        connection = self.store.connect()
        try:
            for suffix in ("-wal", "-shm"):
                sidecar = Path(str(self.store.path) + suffix)
                if sidecar.exists(): self.assertEqual(0o600, sidecar.stat().st_mode & 0o777)
        finally:
            connection.close()
        unknown = self.upload("unknown.bin", b"\x00\x01\x02")
        self.assertEqual("quarantined", unknown["state"])
        self.assertEqual(0o600, Path(unknown["storage_path"]).stat().st_mode & 0o777)
        session = self.service.create_upload_session("inbound", "part.txt", 4, "alice")
        self.service.put_upload_part(session["id"], 1, io.BytesIO(b"data"), 4,
                                     hashlib.sha256(b"data").hexdigest(), "alice")
        part = self.store.one("SELECT storage_path FROM upload_parts WHERE upload_id=?", (session["id"],))
        self.assertEqual(0o600, Path(part["storage_path"]).stat().st_mode & 0o777)

    def test_unsafe_production_configuration_is_rejected(self):
        settings = replace(self.settings, environment="production")
        with self.assertRaises(ValueError): settings.validate()

    def test_environment_secret_file_is_private_and_exclusive_with_raw_value(self):
        secret = self.settings.data_dir / "environment-secret"
        secret.write_text("s" * 32, encoding="utf-8"); secret.chmod(0o600)
        with patch.dict(os.environ, {"SFSS_MANIFEST_HMAC_KEY":"",
                                    "SFSS_MANIFEST_HMAC_KEY_FILE":str(secret)}, clear=False):
            loaded = Settings.from_env()
        self.assertEqual("s" * 32, loaded.manifest_hmac_key)
        self.assertEqual(str(secret), loaded.manifest_hmac_key_file)
        with patch.dict(os.environ, {"SFSS_MANIFEST_HMAC_KEY":"r" * 32,
                                    "SFSS_MANIFEST_HMAC_KEY_FILE":str(secret)}, clear=False):
            with self.assertRaisesRegex(ValueError, "exactly one"):
                Settings.from_env()
        secret.chmod(0o644)
        with patch.dict(os.environ, {"SFSS_MANIFEST_HMAC_KEY":"",
                                    "SFSS_MANIFEST_HMAC_KEY_FILE":str(secret)}, clear=False):
            with self.assertRaisesRegex(ValueError, "private regular"):
                Settings.from_env()

    def test_production_core_requires_runtime_unix_socket(self):
        settings = self.secure_production_settings()
        validate_listener(settings, None, "/run/sfss-inbound/sfss.sock")
        for host in ("127.0.0.1", "::1", "0.0.0.0", "localhost"):
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, "unix-socket"):
                validate_listener(settings, host, None)
        for path in ("relative.sock", "/tmp/sfss.sock", "/run/other/sfss.sock",
                     "/run/sfss/sfss.sock", "/run/sfss-outbound/sfss.sock"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                validate_listener(settings, None, path)
        validate_bind_host(settings, "127.0.0.1")
        with self.assertRaisesRegex(ValueError, "trusted zone proxy CIDRs"):
            replace(settings, trusted_zone_proxy_cidrs="10.30.0.0/24").validate()

    def test_production_upload_limit_cannot_exceed_declared_clamav_stream_limit(self):
        settings = self.secure_production_settings()
        with self.assertRaisesRegex(ValueError, "ClamAV StreamMaxLength"):
            replace(settings, max_upload_bytes=settings.clamav_stream_max_bytes + 1).validate()

    def test_production_scanner_policy_requires_explicit_authorization_to_disable_clamav(self):
        from sfss.scanner_policy import required_scanner_errors

        settings = self.secure_production_settings()
        self.assertEqual([], required_scanner_errors(settings, "clamav"))
        self.assertTrue(any("must include clamav" in error
                            for error in required_scanner_errors(settings, "yara")))
        authorized = replace(settings, allow_clamav_disable=True)
        self.assertEqual([], required_scanner_errors(authorized, "yara"))
        self.assertTrue(any("exclude mock" in error
                            for error in required_scanner_errors(authorized, "yara,mock")))
        self.assertTrue(any("at least one scanner" in error
                            for error in required_scanner_errors(authorized, "")))

    def test_virus_scanning_state_reports_effective_scanner_and_deployment_permission(self):
        settings = replace(self.secure_production_settings(), allow_clamav_disable=True)
        service = SFSSService(settings, self.store, [MockScanner()], InlineJobQueue())
        self.assertEqual({"enabled": False, "may_disable": True}, service.virus_scanning_state())   # 链里没有 ClamAV
        service.scanners = [type("ScannerStub", (), {"name": "clamav"})()]
        self.assertEqual({"enabled": True, "may_disable": True}, service.virus_scanning_state())

    def test_production_runtime_rejects_configuration_fingerprint_drift(self):
        settings = replace(self.secure_production_settings(), expected_config_sha256="0" * 64)
        with patch("sfss.config.platform.python_version", return_value="3.12.12"):
            with self.assertRaisesRegex(ValueError, "fingerprint mismatch"):
                create_runtime(settings)

    def test_production_startup_refuses_uninitialized_or_permission_drifted_data(self):
        settings = self.secure_production_settings()
        missing = self.settings.data_dir.parent / "missing-production-data"
        with patch("sfss.config.platform.python_version", return_value="3.12.12"):
            with self.assertRaisesRegex(ValueError, "initialized offline"):
                create_runtime(replace(settings, data_dir=missing))
        parent = self.settings.data_dir / "objects"; parent.chmod(0o750)
        try:
            with patch("sfss.config.platform.python_version", return_value="3.12.12"):
                with self.assertRaisesRegex(ValueError, "permissions drifted"):
                    create_runtime(settings)
        finally:
            parent.chmod(0o700)

    def test_production_storage_permission_drift_is_not_silently_repaired(self):
        obj = self.upload("released.txt", b"released")
        path = Path(obj["storage_path"]); path.chmod(0o600)
        self.service.settings = replace(self.settings, environment="production")
        stats = self.service.harden_existing_storage_permissions()
        self.assertEqual(1, stats["invalid"])
        self.assertEqual(0o600, path.stat().st_mode & 0o777)

    def test_production_yara_rules_are_hash_locked_and_live_identity_bound(self):
        rules = self.settings.data_dir / "production.yar"
        rules.write_text('rule reviewed { condition: true }\n', encoding="utf-8"); rules.chmod(0o600)
        digest = hashlib.sha256(rules.read_bytes()).hexdigest()
        candidate = replace(self.secure_production_settings(), scanners="clamav,yara",
                            yara_rules=str(rules), yara_rules_sha256=digest)
        candidate = replace(candidate, expected_config_sha256=candidate.configuration_fingerprint(
            self.store.all("SELECT key,value FROM system_config ORDER BY key")))
        with patch("sfss.config.platform.python_version", return_value="3.12.12"):
            candidate.validate()
        service = SFSSService(candidate, self.store, [YaraScanner(str(rules))], InlineJobQueue())
        self.assertEqual([], service.runtime_acceptance_errors())
        rules.write_text('rule changed { condition: false }\n', encoding="utf-8")
        self.assertIn("artifact identity drifted", "; ".join(service.runtime_acceptance_errors()))
        with patch("sfss.config.platform.python_version", return_value="3.12.12"):
            with self.assertRaisesRegex(ValueError, "SHA-256 does not match"):
                candidate.validate()

    def test_production_rejects_end_of_life_python_branch(self):
        settings = replace(self.secure_production_settings(), expected_python_version="3.9.25")
        with patch("sfss.config.platform.python_version", return_value="3.9.25"):
            with self.assertRaisesRegex(ValueError, "3.12 or newer"):
                settings.validate()

    def test_production_rejects_overlong_or_excessive_human_sessions(self):
        settings = self.secure_production_settings()
        for changes, message in (
            ({"session_ttl_seconds":3601}, "lifetime"),
            ({"session_idle_seconds":901}, "idle timeout"),
            ({"max_sessions_per_user":4}, "concurrent human sessions"),
            ({"service_token_max_ttl_seconds":31 * 24 * 3600}, "service token lifetime"),
            ({"request_header_timeout_seconds":16}, "header timeout"),
            ({"request_io_timeout_seconds":3601}, "I/O timeout"),
            ({"max_request_workers":257}, "request worker limit"),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, message):
                replace(settings, **changes).validate()

    def test_production_rejects_raw_manifest_secret_even_when_long_enough(self):
        settings = replace(self.secure_production_settings(), manifest_hmac_key_file="")
        with self.assertRaisesRegex(ValueError, "secret file"):
            settings.validate()

    def test_production_rejects_local_approval_downgrade(self):
        settings = replace(self.settings, environment="production", allow_local_approval=True)
        with self.assertRaisesRegex(ValueError, "local outbound approval is forbidden"):
            settings.validate()

    def test_production_startup_rejects_persisted_enabled_local_approval(self):
        self.store.execute(
            "INSERT INTO outbound_policy(id,enabled,approval_provider,updated_at,updated_by) "
            "VALUES(1,1,'local',1,'admin')")
        with self.assertRaisesRegex(ValueError, "persisted production policy"):
            with patch("sfss.config.platform.python_version", return_value="3.12.12"):
                create_runtime(self.secure_production_settings("outbound"))

    def test_startup_rejects_enabled_wecom_policy_without_safe_relay(self):
        self.store.execute(
            "INSERT INTO outbound_policy(id,enabled,approval_provider,updated_at,updated_by) "
            "VALUES(1,1,'wecom',1,'admin')")
        with self.assertRaisesRegex(ValueError, "unsafe persisted approval relay configuration"):
            with patch("sfss.config.platform.python_version", return_value="3.12.12"):
                create_runtime(self.secure_production_settings("outbound"))

    def test_production_startup_rejects_persisted_overlong_service_token(self):
        self.store.execute(
            "INSERT INTO users(username,global_admin,principal_type,enabled) VALUES('legacy-agent',0,'service',1)")
        now = int(__import__("time").time())
        ServiceTokens(self.store).issue(
            label="unsafe legacy lifetime", username="legacy-agent", zone="green",
            permissions=["inbound_upload"], expires_at=now + 31 * 24 * 3600, created_by="admin")
        with self.assertRaisesRegex(ValueError, "service token lifetime exceeds policy"):
            with patch("sfss.config.platform.python_version", return_value="3.12.12"):
                create_runtime(self.secure_production_settings())

    def test_maintenance_expires_incomplete_upload_session(self):
        session = self.service.create_upload_session("inbound", "partial.txt", 4, "alice")
        self.service.put_upload_part(session["id"], 1, io.BytesIO(b"data"), 4,
                                     hashlib.sha256(b"data").hexdigest(), "alice")
        self.store.execute("UPDATE upload_sessions SET expires_at=0 WHERE id=?", (session["id"],))
        stats = self.service.run_maintenance()
        row = self.store.one("SELECT state FROM upload_sessions WHERE id=?", (session["id"],))
        self.assertEqual("expired", row["state"])
        self.assertEqual(1, stats["upload_sessions_expired"])
        self.assertFalse((self.settings.data_dir / "uploads" / session["id"]).exists())

    def test_maintenance_marks_expired_service_tokens_revoked(self):
        self.store.execute(
            "INSERT INTO users(username,principal_type,enabled) VALUES('maintenance-agent','service',1)")
        raw, record = ServiceTokens(self.store).issue(
            label="maintenance", username="maintenance-agent", zone="green",
            permissions=["inbound_upload"], expires_at=2 ** 31, created_by="admin",
        )
        self.store.execute("UPDATE service_tokens SET expires_at=0 WHERE id=?", (record["id"],))
        stats = self.service.run_maintenance()
        self.assertEqual(1, stats["service_tokens_expired"])
        self.assertEqual(1, self.store.one(
            "SELECT revoked FROM service_tokens WHERE id=?", (record["id"],))["revoked"])
        event = self.store.one(
            "SELECT details FROM audit_events WHERE action='service_token.expired' ORDER BY id DESC LIMIT 1")
        self.assertEqual(1, json.loads(event["details"])["revoked"])

    def test_maintenance_credential_cleanup_rolls_back_when_audit_fails(self):
        self.store.execute(
            "INSERT INTO users(username,principal_type,enabled) VALUES('expiry-agent','service',1)")
        _, record = ServiceTokens(self.store).issue(
            label="audit failure", username="expiry-agent", zone="green",
            permissions=["inbound_upload"], expires_at=2 ** 31, created_by="admin")
        self.store.execute("UPDATE service_tokens SET expires_at=0 WHERE id=?", (record["id"],))
        with patch.object(self.store, "_append_audit", side_effect=RuntimeError("audit unavailable")):
            with self.assertRaisesRegex(RuntimeError, "audit unavailable"):
                self.service.run_maintenance()
        self.assertEqual(0, self.store.one(
            "SELECT revoked FROM service_tokens WHERE id=?", (record["id"],))["revoked"])

    def test_late_part_cannot_reopen_or_dirty_a_completed_upload(self):
        session = self.service.create_upload_session("inbound", "race.txt", 4, "alice")
        digest = hashlib.sha256(b"data").hexdigest()
        self.service.put_upload_part(session["id"], 1, io.BytesIO(b"data"), 4, digest, "alice")
        started = threading.Event(); release = threading.Event(); errors = []

        class DelayedStream(io.BytesIO):
            def read(self, size=-1):
                started.set(); release.wait(5); return super().read(size)

        def late_part():
            try:
                self.service.put_upload_part(session["id"], 1, DelayedStream(b"data"), 4, digest, "alice")
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(target=late_part); worker.start()
        self.assertTrue(started.wait(2))
        record = self.service.complete_upload_session(session["id"], "alice")
        release.set(); worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual("released", record["state"])
        self.assertEqual(1, len(errors)); self.assertIsInstance(errors[0], ServiceError)
        self.assertEqual(409, errors[0].status)
        self.assertIsNone(self.store.one("SELECT upload_id FROM upload_parts WHERE upload_id=?", (session["id"],)))
        self.assertFalse((self.settings.data_dir / "uploads" / session["id"]).exists())

    def test_upload_session_concurrency_and_staging_reservations_are_bounded(self):
        self.store.set_config("max_active_uploads_per_user", "1", "admin")
        first = self.service.create_upload_session("inbound", "first.txt", 2, "alice")
        with self.assertRaisesRegex(ServiceError, "too many active"):
            self.service.create_upload_session("inbound", "second.txt", 2, "alice")
        self.service.cancel_upload_session(first["id"], "alice")
        self.store.set_config("max_active_uploads_per_user", "4", "admin")
        self.store.set_config("max_staged_bytes_per_user", "3", "admin")
        self.service.create_upload_session("inbound", "third.txt", 2, "alice")
        with self.assertRaisesRegex(ServiceError, "staging reservation"):
            self.service.create_upload_session("inbound", "fourth.txt", 2, "alice")

    def test_storage_safety_reserve_fails_closed_before_upload(self):
        self.store.set_config("min_free_bytes", "1000", "admin")
        constrained = SimpleNamespace(total=10_000, used=8_950, free=1_050)
        with patch("sfss.service.shutil.disk_usage", return_value=constrained):
            with self.assertRaisesRegex(ServiceError, "insufficient storage") as direct:
                self.service.upload("blocked.txt", io.BytesIO(b"x" * 100), 100, "alice")
            self.assertEqual(507, direct.exception.status)
            with self.assertRaisesRegex(ServiceError, "insufficient storage") as multipart:
                self.service.create_upload_session("inbound", "blocked.txt", 100, "alice")
            self.assertEqual(507, multipart.exception.status)
        self.assertEqual(0, self.store.one("SELECT COUNT(*) AS value FROM upload_sessions")["value"])

    def test_existing_upload_session_rechecks_disabled_account_and_policy(self):
        inbound = self.service.create_upload_session("inbound", "revoked.txt", 4, "alice")
        self.store.execute("UPDATE users SET enabled=0 WHERE username='alice'")
        with self.assertRaises(ServiceError):
            self.service.get_upload_session(inbound["id"], "alice")
        self.store.execute("UPDATE users SET enabled=1 WHERE username='alice'")

        self.enable_outbound()
        outbound = self.service.create_upload_session("outbound", "disabled.txt", 4, "alice")
        self.service.set_outbound_policy({"enabled":False, "approval_provider":"local",
            "allowed_classifications":["GENERAL"], "approval_timeout_hours":24,
            "download_ttl_hours":24}, "admin")
        with self.assertRaisesRegex(ServiceError, "disabled"):
            self.service.put_upload_part(outbound["id"], 1, io.BytesIO(b"data"), 4,
                                         hashlib.sha256(b"data").hexdigest(), "alice")


if __name__ == "__main__":
    unittest.main()
