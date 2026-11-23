"""SFSS 载荷存储抽象：本地文件系统（默认）与 S3 兼容对象存储。

按功能分桶（F5）：
  inbound-isolation / inbound-released / outbound-isolation / outbound-released

S3 令牌只在本系统内管理：AccessKey/Secret 只从受控凭据文件读取
（SFSS_S3_ACCESS_KEY_FILE / SFSS_S3_SECRET_FILE，0600），不落库、不进
API 响应、不进前端。管理面只显示后端类型与桶名，永不回显凭据。

storage_path 格式：
  本地：绝对路径（与既有行为一致）
  S3：  s3://<bucket>/<key>
"""
from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path
from typing import BinaryIO, Dict, Optional, Protocol


class StorageError(Exception):
    """存储操作失败（上层映射为 503）。"""


class StorageIntegrityError(StorageError):
    """内容完整性校验失败（上层映射为 422）。"""


class PayloadStore(Protocol):
    """载荷存储接口：service/server 只通过此接口读写文件内容。"""

    def put(self, stream: BinaryIO, length: int, bucket_class: str, key: str) -> str:
        """写入载荷；返回 storage_path。"""

    def open_read(self, storage_path: str) -> BinaryIO:
        """打开只读流（用于扫描/下载/校验）。"""

    def copy(self, source_path: str, bucket_class: str, key: str) -> str:
        """在同一功能桶间复制；返回新 storage_path。"""

    def delete(self, storage_path: str) -> None:
        """删除载荷（过期/清理）。"""

    def stat(self, storage_path: str) -> Dict:
        """返回 {size, mtime_ns, ctime_ns}；S3 下 mtime/ctime 用 ETag 摘要代替。"""

    def inventory(self, bucket_class: str) -> Dict:
        """桶用量盘点：{"objects": n, "bytes": n}。"""

    def bucket_classes(self) -> tuple:
        """本实现支持的桶类清单。"""
        raise NotImplementedError

    def verify_hash(self, storage_path: str, expected_sha256: str) -> None:
        """流式校验 SHA-256；不匹配抛 StorageIntegrityError。"""


# ---------------------------------------------------------------------------
# 本地文件系统实现（默认；行为与既有直接文件操作一致）
# ---------------------------------------------------------------------------

class LocalPayloadStore:
    def __init__(self, roots: Dict[str, Path]):
        self.roots = {name: Path(path) for name, path in roots.items()}

    def _resolve(self, bucket_class: str, key: str) -> Path:
        root = self.roots[bucket_class]
        target = (root / key).resolve()
        if not str(target).startswith(str(root.resolve())):
            raise StorageError("key escapes bucket root")
        return target

    def put(self, stream: BinaryIO, length: int, bucket_class: str, key: str) -> str:
        target = self._resolve(bucket_class, key)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
        try:
            written = 0
            while True:
                block = stream.read(1024 * 1024)
                if not block:
                    break
                os.write(descriptor, block)
                written += len(block)
            if written != length:
                raise StorageError(f"short write: expected {length}, wrote {written}")
            os.fsync(descriptor)
        except Exception:
            os.close(descriptor)
            target.unlink(missing_ok=True)
            raise
        else:
            os.close(descriptor)
        return str(target)

    def open_read(self, storage_path: str) -> BinaryIO:
        path = Path(storage_path)
        if not path.is_file():
            raise StorageError(f"payload not found: {storage_path}")
        return open(path, "rb")

    def copy(self, source_path: str, bucket_class: str, key: str) -> str:
        source = Path(source_path)
        if not source.is_file():
            raise StorageError(f"source not found: {source_path}")
        target = self._resolve(bucket_class, key)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        shutil.copyfile(source, target)
        target.chmod(0o400)
        return str(target)

    def delete(self, storage_path: str) -> None:
        Path(storage_path).unlink(missing_ok=True)
        parent = Path(storage_path).parent
        if parent.is_dir() and not any(parent.iterdir()):
            parent.rmdir()

    def stat(self, storage_path: str) -> Dict:
        path = Path(storage_path)
        if not path.is_file():
            raise StorageError(f"payload not found: {storage_path}")
        metadata = path.stat()
        return {"size": metadata.st_size, "mtime_ns": metadata.st_mtime_ns,
                "ctime_ns": metadata.st_ctime_ns}

    def verify_hash(self, storage_path: str, expected_sha256: str) -> None:
        digest = hashlib.sha256()
        with self.open_read(storage_path) as stream:
            while True:
                block = stream.read(1024 * 1024)
                if not block:
                    break
                digest.update(block)
        if digest.hexdigest() != expected_sha256:
            raise StorageIntegrityError("hash mismatch")

    def bucket_classes(self) -> tuple:
        return tuple(self.roots)

    def inventory(self, bucket_class: str) -> Dict:
        root = self._resolve_root(bucket_class)
        count = 0; total = 0
        for path in root.rglob("*"):
            if path.is_file():
                count += 1; total += path.stat().st_size
        return {"objects": count, "bytes": total}

    def _resolve_root(self, bucket_class: str) -> Path:
        if bucket_class not in self.roots:
            raise StorageError(f"unknown bucket class {bucket_class!r}")
        return self.roots[bucket_class]


# ---------------------------------------------------------------------------
# S3 兼容实现（boto3 可选依赖；凭据只从受控文件读取）
# ---------------------------------------------------------------------------

S3_BUCKET_CLASSES = ("inbound-isolation", "inbound-released",
                     "outbound-isolation", "outbound-released", "archive")


class S3PayloadStore:
    """S3 兼容对象存储；按功能分桶。凭据只从受控文件读取，不在任何 API/前端输出。

    boto3 为可选依赖（pip install sfss[s3]）。生产必须配置 SFSS_S3_* 环境变量。
    """

    def __init__(self, endpoint_url: str, access_key_file: str, secret_file: str,
                 bucket_prefix: str = "sfss", region: str = "us-east-1",
                 addressing_style: str = "path", client=None):
        if client is not None:
            self.client = client  # 测试注入
        else:
            try:
                import boto3  # 延迟导入
                from botocore.config import Config
            except ImportError:
                raise StorageError("boto3 is required for S3 storage (install sfss[s3])") from None
            access_key = Path(access_key_file).read_text(encoding="utf-8").strip() \
                if access_key_file else ""
            secret_key = Path(secret_file).read_text(encoding="utf-8").strip() \
                if secret_file else ""
            if not access_key or not secret_key:
                raise StorageError("S3 access key and secret must come from controlled files")
            self.client = boto3.client(
                "s3", endpoint_url=endpoint_url, region_name=region,
                aws_access_key_id=access_key, aws_secret_access_key=secret_key,
                config=Config(s3={"addressing_style": addressing_style},
                              retries={"max_attempts": 3, "mode": "adaptive"}))
        self.bucket_prefix = bucket_prefix

    def bucket(self, bucket_class: str) -> str:
        if bucket_class not in S3_BUCKET_CLASSES:
            raise StorageError(f"unknown bucket class {bucket_class!r}")
        return f"{self.bucket_prefix}-{bucket_class}"

    def put(self, stream: BinaryIO, length: int, bucket_class: str, key: str) -> str:
        try:
            self.client.upload_fileobj(stream, self.bucket(bucket_class), key)
        except Exception as exc:
            raise StorageError(f"S3 upload failed: {type(exc).__name__}") from None
        return f"s3://{self.bucket(bucket_class)}/{key}"

    def open_read(self, storage_path: str) -> BinaryIO:
        bucket, key = self.parse(storage_path)
        try:
            response = self.client.get_object(Bucket=bucket, Key=key)
            return response["Body"]
        except Exception as exc:
            raise StorageError(f"S3 read failed: {type(exc).__name__}") from None

    def copy(self, source_path: str, bucket_class: str, key: str) -> str:
        source_bucket, source_key = self.parse(source_path)
        target_bucket = self.bucket(bucket_class)
        try:
            self.client.copy_object(Bucket=target_bucket, Key=key,
                                    CopySource={"Bucket": source_bucket, "Key": source_key})
        except Exception as exc:
            raise StorageError(f"S3 copy failed: {type(exc).__name__}") from None
        return f"s3://{target_bucket}/{key}"

    def delete(self, storage_path: str) -> None:
        bucket, key = self.parse(storage_path)
        try:
            self.client.delete_object(Bucket=bucket, Key=key)
        except Exception as exc:
            raise StorageError(f"S3 delete failed: {type(exc).__name__}") from None

    def stat(self, storage_path: str) -> Dict:
        bucket, key = self.parse(storage_path)
        try:
            response = self.client.head_object(Bucket=bucket, Key=key)
        except Exception as exc:
            raise StorageError(f"S3 stat failed: {type(exc).__name__}") from None
        etag = response.get("ETag", "").strip('"')
        return {"size": response["ContentLength"], "mtime_ns": etag, "ctime_ns": etag}

    def verify_hash(self, storage_path: str, expected_sha256: str) -> None:
        digest = hashlib.sha256()
        with self.open_read(storage_path) as stream:
            while True:
                block = stream.read(1024 * 1024)
                if not block:
                    break
                digest.update(block)
        if digest.hexdigest() != expected_sha256:
            raise StorageIntegrityError("hash mismatch")

    def bucket_classes(self) -> tuple:
        return S3_BUCKET_CLASSES

    def inventory(self, bucket_class: str) -> Dict:
        bucket = self.bucket(bucket_class)
        count = 0; total = 0
        paginator = self.client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                count += 1; total += obj["Size"]
        return {"objects": count, "bytes": total}

    @staticmethod
    def parse(storage_path: str) -> tuple:
        if not storage_path.startswith("s3://"):
            raise StorageError(f"not an S3 path: {storage_path}")
        rest = storage_path[5:]
        bucket, _, key = rest.partition("/")
        if not bucket or not key:
            raise StorageError(f"malformed S3 path: {storage_path}")
        return bucket, key


def build_payload_store(settings) -> PayloadStore:
    """按 Settings 构建载荷存储；本地为默认。"""
    if settings.storage_backend == "s3":
        return S3PayloadStore(
            endpoint_url=settings.s3_endpoint_url,
            access_key_file=settings.s3_access_key_file,
            secret_file=settings.s3_secret_file,
            bucket_prefix=settings.s3_bucket_prefix,
            region=settings.s3_region)
    roots = {
        "inbound-isolation": settings.data_dir / "objects" / "isolation",
        "inbound-released": settings.data_dir / "objects" / "released",
        "outbound-isolation": settings.data_dir / "outbound" / "isolation",
        "outbound-released": settings.data_dir / "outbound" / "released-green",
    }
    for root in roots.values():
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
    return LocalPayloadStore(roots)
