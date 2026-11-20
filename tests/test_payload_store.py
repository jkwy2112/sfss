"""载荷存储抽象层测试：本地实现 + S3 接口约定（不依赖 boto3）。"""
import io
import tempfile
import unittest
from pathlib import Path

from sfss.config import Settings
from sfss.payload_store import (LocalPayloadStore, S3PayloadStore,
                                StorageError, StorageIntegrityError,
                                build_payload_store)


class FakeS3Object:
    def __init__(self, data):
        self._data = data
        self._pos = 0

    def read(self, size=-1):
        if size < 0:
            result = self._data[self._pos:]
            self._pos = len(self._data)
        else:
            result = self._data[self._pos:self._pos + size]
            self._pos += len(result)
        return result

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


class FakeS3Client:
    """极简 S3 客户端（测试注入；生产用 boto3）。"""
    def __init__(self):
        self.objects = {}

    def upload_fileobj(self, stream, bucket, key):
        self.objects[(bucket, key)] = stream.read()

    def get_object(self, Bucket, Key):
        data = self.objects.get((Bucket, Key))
        if data is None:
            raise ClientError("NoSuchKey")
        return {"Body": FakeS3Object(data)}

    def copy_object(self, Bucket, Key, CopySource):
        source = (CopySource["Bucket"], CopySource["Key"])
        if source not in self.objects:
            raise ClientError("NoSuchKey")
        self.objects[(Bucket, Key)] = self.objects[source]

    def delete_object(self, Bucket, Key):
        self.objects.pop((Bucket, Key), None)

    def head_object(self, Bucket, Key):
        data = self.objects.get((Bucket, Key))
        if data is None:
            raise ClientError("NoSuchKey")
        return {"ContentLength": len(data), "ETag": '"fake-etag"'}


class ClientError(Exception):
    pass


class LocalPayloadStoreTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = LocalPayloadStore({
            "inbound-isolation": self.root / "iso",
            "inbound-released": self.root / "rel",
        })

    def tearDown(self):
        self.temp.cleanup()

    def test_put_open_read_roundtrip(self):
        payload = b"design data " * 100
        path = self.store.put(io.BytesIO(payload), len(payload), "inbound-isolation", "obj-1/payload")
        self.assertTrue(path.startswith(str(self.root)))
        with self.store.open_read(path) as stream:
            self.assertEqual(payload, stream.read())
        self.store.verify_hash(path, __import__("hashlib").sha256(payload).hexdigest())

    def test_copy_moves_between_buckets(self):
        payload = b"released data"
        source = self.store.put(io.BytesIO(payload), len(payload), "inbound-isolation", "obj-2/payload")
        target = self.store.copy(source, "inbound-released", "obj-2/payload")
        self.assertNotEqual(source, target)
        with self.store.open_read(target) as stream:
            self.assertEqual(payload, stream.read())

    def test_delete_and_missing_raises(self):
        path = self.store.put(io.BytesIO(b"x"), 1, "inbound-isolation", "obj-3/payload")
        self.store.delete(path)
        with self.assertRaises(StorageError):
            self.store.open_read(path)

    def test_key_escape_is_rejected(self):
        with self.assertRaises(StorageError):
            self.store.put(io.BytesIO(b"x"), 1, "inbound-isolation", "../../etc/passwd")

    def test_hash_mismatch_raises_integrity_error(self):
        path = self.store.put(io.BytesIO(b"data"), 4, "inbound-isolation", "obj-4/payload")
        with self.assertRaises(StorageIntegrityError):
            self.store.verify_hash(path, "0" * 64)


class S3PayloadStoreTest(unittest.TestCase):
    def setUp(self):
        self.client = FakeS3Client()
        self.store = S3PayloadStore(endpoint_url="http://minio:9000",
                                    access_key_file="", secret_file="",
                                    bucket_prefix="sfss", client=self.client)

    def test_put_writes_to_function_bucket(self):
        path = self.store.put(io.BytesIO(b"payload"), 7, "inbound-isolation", "obj-1")
        self.assertEqual("s3://sfss-inbound-isolation/obj-1", path)
        self.assertIn(("sfss-inbound-isolation", "obj-1"), self.client.objects)

    def test_copy_between_buckets(self):
        source = self.store.put(io.BytesIO(b"moved"), 5, "inbound-isolation", "obj-2")
        target = self.store.copy(source, "inbound-released", "obj-2")
        self.assertEqual("s3://sfss-inbound-released/obj-2", target)
        self.assertIn(("sfss-inbound-released", "obj-2"), self.client.objects)

    def test_stat_uses_etag_as_fingerprint(self):
        path = self.store.put(io.BytesIO(b"data"), 4, "outbound-isolation", "t-1")
        info = self.store.stat(path)
        self.assertEqual(4, info["size"])
        self.assertEqual(info["mtime_ns"], info["ctime_ns"])  # ETag 代替 mtime/ctime

    def test_credentials_come_from_files_not_parameters(self):
        """S3 构造函数只接受文件路径，不接受明文凭据。"""
        import inspect
        signature = inspect.signature(S3PayloadStore.__init__)
        param_names = list(signature.parameters)
        self.assertIn("access_key_file", param_names)
        self.assertIn("secret_file", param_names)
        for name in ("access_key", "secret_key", "aws_access_key_id"):
            self.assertNotIn(name, param_names, f"构造函数不得接受明文 {name}")

    def test_unknown_bucket_class_is_rejected(self):
        with self.assertRaises(StorageError):
            self.store.put(io.BytesIO(b"x"), 1, "unknown-class", "k")

    def test_parse_rejects_non_s3_paths(self):
        with self.assertRaises(StorageError):
            S3PayloadStore.parse("/local/path")


class BuildPayloadStoreTest(unittest.TestCase):
    def test_default_is_local(self):
        with tempfile.TemporaryDirectory() as temp:
            settings = Settings(data_dir=Path(temp))
            store = build_payload_store(settings)
            self.assertIsInstance(store, LocalPayloadStore)

    def test_s3_requires_valid_config(self):
        import tempfile as tf
        with tf.TemporaryDirectory() as temp:
            with self.assertRaises(ValueError):
                Settings(data_dir=Path(temp), storage_backend="s3").validate()
            with self.assertRaises(ValueError):
                Settings(data_dir=Path(temp), storage_backend="bad").validate()


if __name__ == "__main__":
    unittest.main()
