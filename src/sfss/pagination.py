"""Strict, opaque keyset cursors for descending (created_at, id) lists."""

import base64
import binascii
import json


class CursorError(ValueError):
    pass


def encode_cursor(created_at: int, record_id: str) -> str:
    payload = json.dumps(
        {"created_at": created_at, "id": record_id},
        separators=(",", ":"), sort_keys=True,
    ).encode("utf-8")
    return base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")


def decode_cursor(cursor: str) -> tuple[int, str]:
    if not isinstance(cursor, str) or not 1 <= len(cursor) <= 512:
        raise CursorError("invalid cursor")
    if any(char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for char in cursor):
        raise CursorError("invalid cursor")
    try:
        raw = base64.b64decode(cursor + "=" * (-len(cursor) % 4), altchars=b"-_", validate=True)
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, binascii.Error) as exc:
        raise CursorError("invalid cursor") from exc
    if (not isinstance(value, dict) or set(value) != {"created_at", "id"} or
            type(value["created_at"]) is not int or not 0 <= value["created_at"] <= (2**63 - 1) or
            not isinstance(value["id"], str) or not value["id"] or len(value["id"]) > 128):
        raise CursorError("invalid cursor")
    try:
        value["id"].encode("utf-8", "strict")
    except UnicodeEncodeError as exc:
        raise CursorError("invalid cursor") from exc
    # Reject alternate encodings and non-canonical JSON representations.
    if encode_cursor(value["created_at"], value["id"]) != cursor:
        raise CursorError("invalid cursor")
    return value["created_at"], value["id"]
