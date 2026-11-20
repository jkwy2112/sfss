import hashlib
import io
import os
import stat
import tempfile
import unittest
import uuid
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from unittest.mock import patch

from sfss.v2_storage import LocalBlobStore, StorageError, StorageIntegrityError, StoredBlob


def sha(data):
    return hashlib.sha256(data).hexdigest()


class LocalBlobStoreTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="v2-storage-", dir="/tmp/opencode")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "blobs"
        self.store = LocalBlobStore(self.root)
        self.addCleanup(self.store.close)

    def part(self, data=b"data"):
        return self.store.write_part(io.BytesIO(data), size_bytes=len(data),
                                     expected_sha256=sha(data))

    def assert_empty(self):
        for kind in ("parts", "quarantine", "staging"):
            self.assertEqual([], list((self.root / kind).iterdir()))

    def test_ordered_multipart_assembly_and_private_immutable_modes(self):
        parts = [self.part(b"hello "), self.part(b"world")]
        result = self.store.assemble(parts, total_size=11,
                                     expected_sha256=sha(b"hello world"))
        self.assertTrue(result.ref.startswith("quarantine/"))
        self.assertEqual(StoredBlob(result.ref, sha(b"hello world"), 11), result)
        with self.store.open_read(result.ref) as stream:
            self.assertEqual(b"hello world", stream.read())
        for directory in (self.root, *(self.root / name for name in
                                      ("parts", "quarantine", "staging"))):
            self.assertEqual(0o700, stat.S_IMODE(directory.stat().st_mode))
        for blob in [*parts, result]:
            self.assertEqual(0o400, stat.S_IMODE((self.root / blob.ref).stat().st_mode))
        with self.assertRaises(FrozenInstanceError):
            result.ref = "other"
        self.assertEqual([], list((self.root / "staging").iterdir()))

    def test_short_excess_and_bad_digest_do_not_publish(self):
        for body, size, digest in [(b"ab", 3, sha(b"abc")),
                                    (b"abcd", 3, sha(b"abc")),
                                    (b"abc", 3, sha(b"xyz"))]:
            with self.subTest(body=body), self.assertRaises(StorageIntegrityError):
                self.store.write_part(io.BytesIO(body), size_bytes=size,
                                      expected_sha256=digest)
            self.assert_empty()

    def test_invalid_sizes_and_digests(self):
        for size in (-1, True, False, 1.0, "1", None):
            with self.subTest(size=size), self.assertRaises(StorageError):
                self.store.write_part(io.BytesIO(), size_bytes=size,
                                      expected_sha256=sha(b""))
            with self.assertRaises(StorageError):
                self.store.assemble([], total_size=size, expected_sha256=sha(b""))
        for digest in ("A" * 64, "a" * 63, "g" * 64, "a" * 64 + "\n", None):
            with self.subTest(digest=digest), self.assertRaises(StorageError):
                self.store.write_part(io.BytesIO(), size_bytes=0, expected_sha256=digest)
        self.assert_empty()

    def test_zero_length_and_independent_calls(self):
        first, second = self.part(b""), self.part(b"")
        self.assertNotEqual(first.ref, second.ref)
        result = self.store.assemble([], total_size=0, expected_sha256=sha(b""))
        self.assertEqual(0, result.size_bytes)
        self.store.discard(first.ref)
        self.store.discard(first.ref)
        with self.store.open_read(second.ref) as stream:
            self.assertEqual(b"", stream.read())

    def test_reads_are_bounded_even_for_infinite_stream(self):
        calls = []

        class Infinite:
            def read(self, size):
                calls.append(size)
                return b"x" * size

        size = 2 * 1024 * 1024 + 7
        with self.assertRaises(StorageIntegrityError):
            self.store.write_part(Infinite(), size_bytes=size, expected_sha256=sha(b""))
        self.assertEqual([1024 * 1024, 1024 * 1024, 7, 1], calls)
        self.assert_empty()

    def test_exception_and_nonconforming_streams_are_sanitized(self):
        class Broken:
            def read(self, size):
                raise OSError("secret server path /private/storage")

        for stream, error_type in ((Broken(), StorageError),
                                   (io.StringIO("a"), StorageIntegrityError)):
            with self.assertRaises(error_type) as caught:
                self.store.write_part(stream, size_bytes=1, expected_sha256=sha(b"a"))
            self.assertIs(type(caught.exception), error_type)
            self.assertNotIn("/private", str(caught.exception))
            self.assert_empty()

        class Oversized:
            def read(self, size):
                return b"xx"

        with self.assertRaises(StorageIntegrityError):
            self.store.write_part(Oversized(), size_bytes=1, expected_sha256=sha(b"x"))
        self.assert_empty()

    def test_assembly_rejects_corrupt_metadata_sizes_and_full_digest(self):
        part = self.part()
        cases = [([replace(part, sha256=sha(b"xxxx"))], 4, sha(b"data")),
                 ([replace(part, size_bytes=3)], 3, sha(b"dat")),
                 ([part], 5, sha(b"data")),
                 ([part], 3, sha(b"data")),
                 ([part], 4, sha(b"xxxx")),
                 ([replace(part, size_bytes=True)], 1, sha(b"d"))]
        for parts, size, digest in cases:
            with self.subTest(parts=parts, size=size), self.assertRaises(StorageError):
                self.store.assemble(parts, total_size=size, expected_sha256=digest)
            self.assertEqual([], list((self.root / "quarantine").iterdir()))
            self.assertEqual([], list((self.root / "staging").iterdir()))

    def test_tampered_part_fails_without_changing_part(self):
        part = self.part()
        path = self.root / part.ref
        path.chmod(0o600)
        path.write_bytes(b"evil")
        with self.assertRaises(StorageIntegrityError):
            self.store.assemble([part], total_size=4, expected_sha256=sha(b"data"))
        self.assertEqual(b"evil", path.read_bytes())
        self.assertEqual([], list((self.root / "quarantine").iterdir()))

    def test_part_changes_during_read_are_detected(self):
        part = self.part()
        original_copy = self.store._copy

        def changing_copy(*args):
            original_copy(*args)
            path = self.root / part.ref
            path.chmod(0o600)
            path.write_bytes(b"data!")

        with patch.object(self.store, "_copy", side_effect=changing_copy):
            with self.assertRaises(StorageIntegrityError):
                self.store.assemble([part], total_size=4, expected_sha256=sha(b"data"))
        self.assertEqual([], list((self.root / "quarantine").iterdir()))

    def test_part_replacement_during_read_is_detected(self):
        part = self.part()
        original_copy = self.store._copy

        def replacing_copy(*args):
            original_copy(*args)
            path = self.root / part.ref
            path.unlink()
            path.write_bytes(b"data")

        with patch.object(self.store, "_copy", side_effect=replacing_copy):
            with self.assertRaises(StorageIntegrityError):
                self.store.assemble([part], total_size=4, expected_sha256=sha(b"data"))
        self.assertEqual([], list((self.root / "quarantine").iterdir()))

    def test_invalid_references_are_rejected_for_read_and_discard(self):
        name = str(uuid.uuid4())
        invalid = ["../parts/" + name, "/parts/" + name, "parts/../" + name,
                   "parts/" + name.replace("-", ""), "parts/" + name.upper(),
                   "parts/" + name + "/x", "parts/" + name + "\n",
                   "unknown/" + name, "staging/" + name, "parts/not-a-uuid", None]
        for ref in invalid:
            with self.subTest(ref=ref):
                with self.assertRaises(StorageError):
                    self.store.open_read(ref)
                with self.assertRaises(StorageError):
                    self.store.discard(ref)

    def test_file_symlink_fifo_and_directory_are_not_opened(self):
        target = Path(self.temp.name) / "target"
        target.write_bytes(b"private")
        for kind in ("link", "fifo", "directory"):
            name = str(uuid.uuid4())
            path = self.root / "parts" / name
            if kind == "link":
                path.symlink_to(target)
            elif kind == "fifo":
                os.mkfifo(path)
            else:
                path.mkdir()
            with self.subTest(kind=kind), self.assertRaises(StorageError):
                self.store.open_read("parts/" + name)
        self.assertEqual(b"private", target.read_bytes())

    def test_root_and_ancestor_symlinks_are_rejected(self):
        link = Path(self.temp.name) / "link"
        link.symlink_to(self.root, target_is_directory=True)
        for root in (link, link / "child"):
            with self.subTest(root=root), self.assertRaises(StorageError):
                LocalBlobStore(root)
        for root in (Path("relative"), self.root / ".." / "other", Path("/")):
            with self.subTest(root=root), self.assertRaises(StorageError):
                LocalBlobStore(root)

    def test_static_directory_symlinks_and_wide_modes_are_rejected(self):
        for kind in ("parts", "quarantine", "staging"):
            directory = self.root / kind
            directory.rmdir()
            directory.symlink_to(Path(self.temp.name), target_is_directory=True)
            with self.subTest(kind=kind), self.assertRaises(StorageError):
                LocalBlobStore(self.root)
            directory.unlink()
            directory.mkdir(mode=0o700)
            directory.chmod(0o750)
            with self.assertRaises(StorageError):
                LocalBlobStore(self.root)
            self.assertEqual(0o750, stat.S_IMODE(directory.stat().st_mode))
            directory.chmod(0o700)
        self.root.chmod(0o755)
        with self.assertRaises(StorageError):
            LocalBlobStore(self.root)
        self.assertEqual(0o755, stat.S_IMODE(self.root.stat().st_mode))

    def test_ownership_is_validated(self):
        with patch("sfss.v2_storage.os.getuid", return_value=os.getuid() + 1):
            with self.assertRaises(StorageError):
                LocalBlobStore(self.root)

    def test_pinned_directory_fds_survive_path_replacement(self):
        original = self.root / "parts"
        moved = self.root / "original-parts"
        original.rename(moved)
        original.symlink_to(Path(self.temp.name), target_is_directory=True)
        blob = self.part()
        self.assertTrue((moved / blob.ref.split("/")[1]).exists())
        with self.store.open_read(blob.ref) as stream:
            self.assertEqual(b"data", stream.read())
        self.store.discard(blob.ref)
        self.assertEqual([], list(moved.iterdir()))

    def test_publication_collision_cannot_overwrite_existing_blob(self):
        existing = self.part()
        existing_uuid = uuid.UUID(existing.ref.split("/")[1])
        temporary_uuid = uuid.uuid4()
        with patch("sfss.v2_storage.uuid.uuid4",
                   side_effect=[temporary_uuid] + [existing_uuid] * 16):
            with self.assertRaises(StorageError):
                self.part(b"evil")
        with self.store.open_read(existing.ref) as stream:
            self.assertEqual(b"data", stream.read())
        self.assertEqual([], list((self.root / "staging").iterdir()))

    def test_fsync_failure_removes_only_new_files(self):
        existing = self.part()
        real_fsync = os.fsync

        def fail_directory(descriptor):
            if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise OSError("fsync failure")
            return real_fsync(descriptor)

        with patch("sfss.v2_storage.os.fsync", side_effect=fail_directory):
            with self.assertRaises(StorageError) as caught:
                self.part(b"new")
        self.assertIs(type(caught.exception), StorageError)
        self.assertEqual([existing.ref.split("/")[1]],
                         [path.name for path in (self.root / "parts").iterdir()])
        self.assertEqual([], list((self.root / "staging").iterdir()))

    def test_missing_objects_and_invalid_internal_references_are_not_integrity_errors(self):
        part = self.part()
        (self.root / part.ref).unlink()
        for candidate in (part, replace(part, ref="invalid-internal-reference")):
            with self.subTest(candidate=candidate), self.assertRaises(StorageError) as caught:
                self.store.assemble([candidate], total_size=4, expected_sha256=sha(b"data"))
            self.assertIs(type(caught.exception), StorageError)
            self.assertNotIn(str(self.root), str(caught.exception))
        self.assert_empty()

    def test_integrity_classification_survives_publish_without_raw_message(self):
        with patch.object(self.store, "_copy", side_effect=StorageIntegrityError("secret /private")):
            with self.assertRaises(StorageIntegrityError) as caught:
                self.part()
        self.assertNotIn("secret", str(caught.exception))
        self.assert_empty()

    def test_closed_store_and_context_manager(self):
        other_root = Path(self.temp.name) / "other"
        with LocalBlobStore(other_root) as other:
            blob = other.write_part(io.BytesIO(), size_bytes=0, expected_sha256=sha(b""))
        other.close()
        with self.assertRaises(StorageError):
            other.open_read(blob.ref)
        with self.assertRaises(StorageError):
            other.write_part(io.BytesIO(), size_bytes=0, expected_sha256=sha(b""))

    def test_release_candidate_is_independent_verified_immutable_copy(self):
        source = self.store.assemble([self.part()], total_size=4, expected_sha256=sha(b"data"))
        candidate = self.store.prepare_release(source)
        self.assertTrue(candidate.ref.startswith("released/"))
        self.assertNotEqual((self.root / source.ref).stat().st_ino,
                            (self.root / candidate.ref).stat().st_ino)
        self.assertEqual(0o400, stat.S_IMODE((self.root / candidate.ref).stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE((self.root / 'released').stat().st_mode))
        self.store.verify_blob(candidate)
        self.assertEqual((self.root / candidate.ref).read_bytes(), b"data")
        second = self.store.prepare_release(source)
        self.assertNotEqual(candidate.ref, second.ref)

    def test_sealed_identity_rejects_later_same_content_replacement(self):
        source = self.store.assemble([self.part()], total_size=4, expected_sha256=sha(b"data"))
        candidate = self.store.prepare_release(source)
        identity = self.store.verify_blob(candidate)
        self.store.check_identity(candidate, identity)
        path = self.root / candidate.ref
        replacement = path.with_name('replacement')
        replacement.write_bytes(b"data")
        replacement.chmod(0o400)
        os.replace(replacement, path)
        with self.assertRaises(StorageIntegrityError):
            self.store.check_identity(candidate, identity)
        self.store.verify_blob(candidate)

    def test_release_requires_quarantine_and_matching_content(self):
        part = self.part()
        with self.assertRaises(StorageError):
            self.store.prepare_release(part)
        source = self.store.assemble([part], total_size=4, expected_sha256=sha(b"data"))
        for modified in (replace(source, sha256=sha(b"evil")), replace(source, size_bytes=3)):
            with self.assertRaises(StorageIntegrityError):
                self.store.prepare_release(modified)
        self.assertEqual([], list((self.root / "released").iterdir()))

    def test_release_source_mutation_during_copy_is_rejected(self):
        source = self.store.assemble([self.part()], total_size=4, expected_sha256=sha(b"data"))
        original = self.store._copy
        def mutate(stream, output, *args):
            original(stream, output, *args)
            path = self.root / source.ref
            path.chmod(0o600)
            path.write_bytes(b"evil")
            path.chmod(0o400)
        with patch.object(self.store, '_copy', side_effect=mutate):
            with self.assertRaises(StorageIntegrityError):
                self.store.prepare_release(source)
        self.assertEqual([], list((self.root / "released").iterdir()))

    def test_verify_rejects_candidate_tampering_and_symlinks(self):
        source = self.store.assemble([self.part()], total_size=4, expected_sha256=sha(b"data"))
        candidate = self.store.prepare_release(source)
        path = self.root / candidate.ref
        path.chmod(0o600)
        path.write_bytes(b"evil")
        path.chmod(0o400)
        with self.assertRaises(StorageIntegrityError):
            self.store.verify_blob(candidate)
        path.unlink()
        path.symlink_to(self.root / source.ref)
        with self.assertRaises(StorageError):
            self.store.verify_blob(candidate)

    def test_release_publication_io_failure_is_sanitized(self):
        source = self.store.assemble([self.part()], total_size=4, expected_sha256=sha(b"data"))
        with patch('sfss.v2_storage.os.link', side_effect=OSError('secret /private/path')):
            with self.assertRaises(StorageError) as error:
                self.store.prepare_release(source)
        self.assertNotIn('secret', str(error.exception))
        self.assertEqual([], list((self.root / "released").iterdir()))


if __name__ == "__main__":
    unittest.main()
