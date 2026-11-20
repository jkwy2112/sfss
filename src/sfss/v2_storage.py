"""Private, local-only immutable upload and release candidates; no DB publication.

References are opaque server-generated names, not filesystem paths. Directory
descriptors pin the validated directories even if an ancestor is later renamed.
Read-only modes are defense in depth, not protection against the service UID:
callers must still check integrity before and after scanning an open blob.
"""

import hashlib
import os
import re
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Sequence


_CHUNK = 1024 * 1024
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_REF = re.compile(r"(parts|quarantine|released)/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class StoredBlob:
    ref: str
    sha256: str
    size_bytes: int


class StorageError(Exception):
    """Unavailable storage, inaccessible objects, or invalid internal metadata."""


class StorageIntegrityError(StorageError):
    """Stream length, digest, or assembled content failed verification."""


def _size(value):
    if type(value) is not int or value < 0:
        raise StorageError("invalid blob size")


def _digest(value):
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise StorageError("invalid SHA-256")


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_nlink)


class LocalBlobStore:
    def __init__(self, root: Path):
        self._fds = {}
        parent = None
        try:
            root = Path(root)
            if (not root.is_absolute() or root.anchor != "/" or
                    ".." in root.parts or len(root.parts) < 2):
                raise StorageError("storage root must be absolute and normalized")
            self.root = root
            parent = os.open("/", _DIRECTORY)
            for component in root.parts[1:]:
                try:
                    os.mkdir(component, 0o700, dir_fd=parent)
                    os.fsync(parent)
                except FileExistsError:
                    pass
                child = os.open(component, _DIRECTORY, dir_fd=parent)
                os.close(parent)
                parent = child
            self._private_directory(parent)
            self._fds["root"] = parent
            parent = None
            for kind in ("parts", "quarantine", "released", "staging"):
                try:
                    os.mkdir(kind, 0o700, dir_fd=self._fds["root"])
                    os.fsync(self._fds["root"])
                except FileExistsError:
                    pass
                descriptor = os.open(kind, _DIRECTORY, dir_fd=self._fds["root"])
                self._fds[kind] = descriptor
                self._private_directory(descriptor)
        except Exception:
            self.close()
            raise StorageError("storage root unavailable or unsafe") from None
        finally:
            if parent is not None:
                os.close(parent)

    @staticmethod
    def _private_directory(descriptor):
        info = os.fstat(descriptor)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or
                stat.S_IMODE(info.st_mode) != 0o700):
            raise StorageError("storage directory is not private")

    def close(self):
        for descriptor in self._fds.values():
            os.close(descriptor)
        self._fds.clear()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def _reference(self, ref):
        match = _REF.fullmatch(ref) if isinstance(ref, str) else None
        if match is None:
            raise StorageError("invalid blob reference")
        kind, name = match.groups()
        if str(uuid.UUID(name)) != name:
            raise StorageError("invalid blob reference")
        if kind not in self._fds:
            raise StorageError("storage is closed")
        return self._fds[kind], name

    def open_read(self, ref: str) -> BinaryIO:
        """Open a regular file without following links; does not verify its hash."""
        directory, name = self._reference(ref)
        descriptor = None
        try:
            descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW |
                                 os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise StorageError("blob is not a regular file")
            stream = os.fdopen(descriptor, "rb")
            descriptor = None
            return stream
        except Exception:
            raise StorageError("blob unavailable or unsafe") from None
        finally:
            if descriptor is not None:
                os.close(descriptor)

    def discard(self, ref: str) -> None:
        directory, name = self._reference(ref)
        try:
            # Unlinking never follows the final component, even if replaced.
            os.unlink(name, dir_fd=directory)
            os.fsync(directory)
        except FileNotFoundError:
            pass
        except Exception:
            raise StorageError("could not discard blob") from None

    @staticmethod
    def _copy(stream, output, size, expected, full_digest=None):
        digest = hashlib.sha256()
        remaining = size
        while remaining:
            requested = min(_CHUNK, remaining)
            block = stream.read(requested)
            if not isinstance(block, bytes) or not block or len(block) > requested:
                raise StorageIntegrityError("blob length mismatch or invalid stream")
            output.write(block)
            digest.update(block)
            if full_digest is not None:
                full_digest.update(block)
            remaining -= len(block)
        extra = stream.read(1)
        if not isinstance(extra, bytes) or extra:
            raise StorageIntegrityError("blob length mismatch or invalid stream")
        if digest.hexdigest() != expected:
            raise StorageIntegrityError("blob SHA-256 mismatch")

    def _publish(self, kind, size, expected, write):
        temporary = None
        published = None
        try:
            staging = self._fds["staging"]
            destination = self._fds[kind]
            # O_EXCL and link() both reject collisions, including symbolic links.
            for _ in range(16):
                candidate = str(uuid.uuid4())
                try:
                    descriptor = os.open(candidate, os.O_WRONLY | os.O_CREAT |
                                         os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                         0o600, dir_fd=staging)
                    temporary = candidate
                    break
                except FileExistsError:
                    continue
            else:
                raise StorageError("could not allocate blob")
            with os.fdopen(descriptor, "wb") as output:
                write(output)
                output.flush()
                os.fsync(output.fileno())
                os.fchmod(output.fileno(), 0o400)
                os.fsync(output.fileno())
            for _ in range(16):
                name = str(uuid.uuid4())
                try:
                    os.link(temporary, name, src_dir_fd=staging,
                            dst_dir_fd=destination, follow_symlinks=False)
                    published = name
                    break
                except FileExistsError:
                    continue
            else:
                raise StorageError("could not allocate blob")
            os.unlink(temporary, dir_fd=staging)
            temporary = None
            os.fsync(staging)
            os.fsync(destination)
            return StoredBlob(kind + "/" + published, expected, size)
        except Exception as error:
            if published is not None:
                try:
                    os.unlink(published, dir_fd=destination)
                    os.fsync(destination)
                except OSError:
                    pass
            if isinstance(error, StorageIntegrityError):
                # Preserve classification, not arbitrary exception text/context.
                raise StorageIntegrityError("blob integrity verification failed") from None
            raise StorageError("blob write unavailable") from None
        finally:
            if temporary is not None:
                try:
                    os.unlink(temporary, dir_fd=staging)
                except OSError:
                    pass

    def write_part(self, stream: BinaryIO, *, size_bytes: int,
                   expected_sha256: str) -> StoredBlob:
        _size(size_bytes)
        _digest(expected_sha256)
        return self._publish("parts", size_bytes, expected_sha256,
                             lambda output: self._copy(stream, output, size_bytes,
                                                       expected_sha256))

    def assemble(self, parts: Sequence[StoredBlob], *, total_size: int,
                 expected_sha256: str) -> StoredBlob:
        _size(total_size)
        _digest(expected_sha256)

        def write(output):
            digest = hashlib.sha256()
            written = 0
            for part in parts:
                if not isinstance(part, StoredBlob):
                    raise StorageError("invalid part metadata")
                _size(part.size_bytes)
                _digest(part.sha256)
                directory, name = self._reference(part.ref)
                if not part.ref.startswith("parts/"):
                    raise StorageError("invalid part reference")
                written += part.size_bytes
                if written > total_size:
                    raise StorageIntegrityError("assembled size mismatch")
                with self.open_read(part.ref) as stream:
                    before = os.fstat(stream.fileno())
                    if before.st_size != part.size_bytes:
                        raise StorageIntegrityError("part size mismatch")
                    self._copy(stream, output, part.size_bytes, part.sha256, digest)
                    after = os.fstat(stream.fileno())
                    named = os.stat(name, dir_fd=directory, follow_symlinks=False)
                    if (_identity(before) != _identity(after) or
                            _identity(after) != _identity(named)):
                        raise StorageIntegrityError("part changed during assembly")
            if written != total_size or digest.hexdigest() != expected_sha256:
                raise StorageIntegrityError("assembled integrity mismatch")

        return self._publish("quarantine", total_size, expected_sha256, write)

    def verify_blob(self, blob: StoredBlob) -> tuple:
        """Verify full content and return its sealed identity for later checks."""
        if not isinstance(blob, StoredBlob):
            raise StorageError("invalid blob metadata")
        _size(blob.size_bytes)
        _digest(blob.sha256)
        directory, name = self._reference(blob.ref)
        try:
            with self.open_read(blob.ref) as stream:
                before = os.fstat(stream.fileno())
                digest, count = hashlib.sha256(), 0
                while True:
                    block = stream.read(_CHUNK)
                    if not block:
                        break
                    count += len(block)
                    if count > blob.size_bytes:
                        raise StorageIntegrityError("blob size mismatch")
                    digest.update(block)
                after = os.fstat(stream.fileno())
                named = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if (count != blob.size_bytes or digest.hexdigest() != blob.sha256
                        or _identity(before) != _identity(after)
                        or _identity(after) != _identity(named)):
                    raise StorageIntegrityError("blob integrity mismatch")
                return _identity(after)
        except StorageIntegrityError:
            raise
        except Exception:
            raise StorageError("blob verification unavailable") from None

    def check_identity(self, blob: StoredBlob, expected: tuple) -> None:
        """Reopen a verified object and compare fd and named-file identities.

        This bounded metadata check can run after final DB authorization locks.
        It complements verify_blob; it does not replace the full content hash.
        """
        if not isinstance(blob, StoredBlob):
            raise StorageError("invalid blob metadata")
        directory, name = self._reference(blob.ref)
        try:
            with self.open_read(blob.ref) as stream:
                actual = _identity(os.fstat(stream.fileno()))
                named = _identity(os.stat(name, dir_fd=directory, follow_symlinks=False))
                if actual != expected or named != expected:
                    raise StorageIntegrityError("verified blob changed")
        except StorageIntegrityError:
            raise
        except Exception:
            raise StorageError("blob identity unavailable") from None

    def prepare_release(self, source: StoredBlob) -> StoredBlob:
        """Create an independent immutable candidate; never publish a DB reference.

        After return, callers must retain the candidate on transaction failures or
        unknown commit outcomes. Reference-aware cleanup is a separate operation.
        """
        if (not isinstance(source, StoredBlob) or not isinstance(source.ref, str)
                or not source.ref.startswith("quarantine/")):
            raise StorageError("invalid isolation metadata")
        _size(source.size_bytes)
        _digest(source.sha256)
        directory, name = self._reference(source.ref)

        def write(output):
            with self.open_read(source.ref) as stream:
                before = os.fstat(stream.fileno())
                self._copy(stream, output, source.size_bytes, source.sha256)
                after = os.fstat(stream.fileno())
                named = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if (_identity(before) != _identity(after)
                        or _identity(after) != _identity(named)):
                    raise StorageIntegrityError("isolation object changed")

        candidate = self._publish("released", source.size_bytes, source.sha256, write)
        # Never delete a returned/published candidate here. Even failed verification
        # leaves it inaccessible until an independently authorized DB publication.
        self.verify_blob(candidate)
        return candidate
