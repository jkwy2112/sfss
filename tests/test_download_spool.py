"""S3 后端的下载暂存副本（2026-12-19）。

对象存储里的文件要下载（或预览）时，核心先把整份载荷落到数据目录的 uploads/s3-spool/ 下，再从那里发给浏览器。此前这份副本
下载完没有人删，只有核心重启时才清一次：生产上一个 114 MB 的安装包下载之后，暂存目录里就多了一个 114 MB 的文件，两次重启
之间每下载一次多一份。现在：维护任务每轮删掉超过闲置时间（1 小时）没人用的副本；副本被复用时刷新修改时间；写入先到临时
文件再原子换名（并发的请求不会读到写了一半的副本）；清理恰好撞上一次下载时，下载重新落盘重试一次。
"""
import hashlib
import io
import os
import tempfile
import threading
import time
import unittest
from email.message import Message
from pathlib import Path
from types import MethodType
from unittest.mock import patch

from sfss.auth import LocalAuthenticator
from sfss.config import Settings
from sfss.db import Store
from sfss.jobs import InlineJobQueue
from sfss.payload_store import S3PayloadStore
from sfss.scanners import MockScanner
from sfss.server import make_handler
from sfss.service import SFSSService, ServiceError

BODY = b"a package downloaded from object storage\n" * 1000


class FakeS3:
    """方法签名与 boto3 S3 client 的 kwargs 调用一致（与 tests/test_service 里的相同）。"""
    def __init__(self): self.objects = {}
    def upload_fileobj(self, stream, bucket, key): self.objects[(bucket, key)] = stream.read()
    def get_object(self, Bucket, Key): return {"Body": io.BytesIO(self.objects[(Bucket, Key)])}
    def copy_object(self, Bucket, Key, CopySource): self.objects[(Bucket, Key)] = self.objects[(CopySource["Bucket"], CopySource["Key"])]
    def delete_object(self, Bucket, Key): self.objects.pop((Bucket, Key), None)
    def head_object(self, Bucket, Key):
        data = self.objects[(Bucket, Key)]
        return {"ContentLength": len(data), "ETag": '"s3-fake-stable-etag"'}


class DownloadSpoolCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.settings = Settings(data_dir=Path(self.temp.name), retention_seconds=60, multipart_chunk_bytes=1024 * 1024)
        self.store = Store(self.settings.data_dir / "sfss.db")
        self.store.ensure_user("admin", True)
        self.store.ensure_user("alice")
        self.service = SFSSService(self.settings, self.store, [MockScanner()], InlineJobQueue())
        object.__setattr__(self.settings, "storage_backend", "s3")                # 建好服务之后换成 S3 后端（假的客户端）
        self.service.payload_store = S3PayloadStore(endpoint_url="http://s3.test", access_key_file="", secret_file="",
                                                    bucket_prefix="sfss", client=FakeS3())
        self.handler_type = make_handler(self.service, LocalAuthenticator({"a": "alice"}, {"admin": "admin123"}, self.store))
        self.obj = self.service.upload("package.rpm", io.BytesIO(BODY), len(BODY), "alice")     # InlineJobQueue：返回时已放行
        self.assertEqual("released", self.obj["state"])
        self.spool_dir = self.service.upload_staging / "s3-spool"
        self.spools = lambda: sorted(path for path in self.spool_dir.iterdir()) if self.spool_dir.exists() else []

    def tearDown(self):
        self.temp.cleanup()

    def download(self):
        handler = object.__new__(self.handler_type)
        handler.path = f"/v1/objects/{self.obj['id']}/download"
        handler.client_address = ("127.0.0.1", 12345)
        handler.rfile = io.BytesIO()
        handler.wfile = io.BytesIO()
        handler.headers = Message()
        handler.headers["Authorization"] = "Bearer a"
        handler.headers["X-SFSS-Zone"] = "red"
        captured = {"status": None}
        handler.send_response = MethodType(lambda this, status: captured.update(status=status), handler)
        handler.send_header = MethodType(lambda this, key, value: None, handler)
        handler.end_headers = MethodType(lambda this: None, handler)
        handler.handle_method("GET")
        return captured["status"], handler.wfile.getvalue()

    def age(self, path, seconds):
        old = time.time() - seconds
        os.utime(path, (old, old))


class DownloadSpoolTest(DownloadSpoolCase):
    def test_a_download_spools_the_payload_and_the_sweep_removes_it_once_it_has_been_idle(self):
        status, payload = self.download()
        self.assertEqual([status, payload], [200, BODY])
        self.assertEqual(len(self.spools()), 1)                                  # 下载用的暂存副本（此前没有人删）
        self.assertEqual(Path(self.spools()[0]).read_bytes(), BODY)
        self.assertEqual(self.service.sweep_spool(), 0)                          # 刚用过：留着，分段下载可以复用
        self.assertEqual(len(self.spools()), 1)
        self.age(self.spools()[0], self.service.SPOOL_IDLE_SECONDS + 60)
        self.assertIn("spool_removed", self.service.run_maintenance())           # 维护任务每轮清理
        self.assertEqual(self.spools(), [])
        self.assertEqual(self.service.sweep_spool(), 0)
        status, payload = self.download()                                        # 清掉之后照常下载：重新落盘
        self.assertEqual([status, payload, len(self.spools())], [200, BODY, 1])

    def test_a_spool_copy_that_would_eat_into_the_safety_reserve_is_refused(self):
        """整份载荷要先落到本地盘：扣掉安全余量之后放不下就不落（507），不让一次下载挤占余量（2026-12 的安全审计）。
        已有的暂存副本照常复用（不占新空间）。"""
        with self.assertRaises(ServiceError) as stopped:
            self.service.payload_file(self.obj["storage_path"], size=10 ** 15)
        self.assertEqual((507, []), (stopped.exception.status, self.spools()))
        self.service.payload_file(self.obj["storage_path"], size=len(BODY))
        self.service.payload_file(self.obj["storage_path"], size=10 ** 15)       # 副本已经在：不再检查
        self.assertEqual(1, len(self.spools()))

    def test_reusing_a_spool_counts_as_use(self):
        storage = self.obj["storage_path"]
        first = self.service.payload_file(storage)
        self.age(first, self.service.SPOOL_IDLE_SECONDS + 60)
        again = self.service.payload_file(storage)
        self.assertEqual(first, again)
        self.assertEqual(self.service.sweep_spool(), 0)                          # 刚被复用：修改时间已刷新，不删
        self.assertEqual(self.service.SPOOL_IDLE_SECONDS, 3600)

    def test_a_spool_is_visible_only_once_it_is_complete(self):
        import shutil
        storage, started, release = self.obj["storage_path"], threading.Event(), threading.Event()
        real_copy = shutil.copyfileobj
        def slow_copy(src, dst, *args, **kwargs):
            dst.write(src.read(len(BODY) // 2)); dst.flush(); started.set(); release.wait(5)   # 写到一半（已落盘）停住
            real_copy(src, dst, *args, **kwargs)
        spool = self.spool_dir / hashlib.sha256(storage.encode()).hexdigest()
        with patch("sfss.service.shutil.copyfileobj", slow_copy):
            worker = threading.Thread(target=lambda: self.service.payload_file(storage)); worker.start()
            self.assertTrue(started.wait(5))
            try:
                self.assertFalse(spool.exists(), "another request must not see the spool before it is complete")
                writing = self.spools()
                self.assertEqual([[path.name.split(".")[-1] for path in writing], [path.stat().st_size for path in writing]],
                                 [["tmp"], [len(BODY) // 2]])                                 # 只有临时文件，里面是写了一半的内容
            finally:
                release.set(); worker.join(5)
        self.assertEqual([spool.read_bytes(), self.spools()], [BODY, [spool]])   # 换名之后才有它，临时文件不在了

    def test_leftover_temporary_files_are_swept_too(self):
        self.service.payload_file(self.obj["storage_path"])
        leftover = self.spools()[0].with_name(self.spools()[0].name + ".abandoned.tmp")
        leftover.write_bytes(b"half written before the process was killed")
        self.assertEqual(self.service.sweep_spool(), 0)
        for path in self.spools(): self.age(path, self.service.SPOOL_IDLE_SECONDS + 60)
        self.assertEqual(self.service.sweep_spool(), 2)
        self.assertEqual(self.spools(), [])

    def test_download_recovers_when_the_sweep_takes_the_spool_right_before_it_is_opened(self):
        original, calls = self.service.payload_file, []
        def vanishing_once(storage, **_):
            path = original(storage)
            calls.append(storage)
            if len(calls) == 1:
                path.unlink()                             # 维护任务恰好在 payload_file() 与打开之间清掉了它
            return path
        self.service.payload_file = vanishing_once
        status, payload = self.download()
        self.assertEqual([status, payload, len(calls)], [200, BODY, 2])         # 重新落盘后重试成功

    def test_download_still_fails_closed_when_the_payload_really_cannot_be_opened(self):
        self.service.payload_file = lambda storage, **_: self.service.upload_staging / "s3-spool" / "missing"
        self.assertEqual(self.download()[0], 409)


if __name__ == "__main__":
    unittest.main()
