import codecs
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple


@dataclass(frozen=True)
class DetectedType:
    media_type: str
    extension: str
    known: bool
    encoding: str = ""            # 文本的编码（utf-8 / gb18030）；非文本为空。不落库，读正文时按文件开头重新判断


SIGNATURES = (
    (b"%PDF-", "application/pdf", ".pdf"),
    (b"PK\x03\x04", "application/zip", ".zip"),
    (b"\x1f\x8b", "application/gzip", ".gz"),
    (b"\x89PNG\r\n\x1a\n", "image/png", ".png"),
    (b"\xff\xd8\xff", "image/jpeg", ".jpg"),
    (b"\x7fELF", "application/x-elf", ""),
)

EXTENSIONS = {
    ".pdf": "application/pdf", ".zip": "application/zip", ".gz": "application/gzip",
    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
    ".txt": "text/plain", ".csv": "text/plain", ".json": "text/plain",
}


BUILTIN_MEDIA_TYPES = frozenset(media for _, media, _ in SIGNATURES) | {"text/plain", "application/octet-stream"}
MEDIA_TYPE_RE = re.compile(r"[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}\Z")
EXTENSION_RE = re.compile(r"\.[a-z0-9]{1,15}\Z")
MAX_CUSTOM_TYPES = 50


class CustomTypeError(ValueError):
    """自定义内容类型清单不合规。"""


def parse_custom_types(raw: str) -> List[dict]:
    """解析并校验管理员追加的自定义内容类型。

    格式（JSON 数组，元素 {magic_hex, media_type, extension, label}）：
      [{"magic_hex":"3082","media_type":"application/x-x509-ca-cert","extension":"","label":"DER 证书"}]
    extension 一般留空：填写后该扩展名即“声明”为此类型，同扩展名的其他格式会被判为类型冲突
    （如把 .crt 绑定到 DER 证书后，PEM 文本格式的 .crt 会被隔离）。
    magic_hex 为文件头魔数的十六进制（1-32 字节）。detect_content 始终先匹配内置签名，
    自定义类型只能识别内置类型覆盖不到的内容；条目之间长魔数优先，与存储顺序无关。
    """
    if not raw or not raw.strip():
        return []
    try:
        entries = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise CustomTypeError("自定义内容类型必须是 JSON 数组") from exc
    if not isinstance(entries, list) or len(entries) > MAX_CUSTOM_TYPES:
        raise CustomTypeError(f"自定义内容类型条目须为不超过 {MAX_CUSTOM_TYPES} 项的数组")
    result = []
    seen_media, seen_ext = set(), set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise CustomTypeError("每个自定义类型必须是对象")
        magic_hex = str(entry.get("magic_hex", "")).strip().lower().replace(" ", "")
        if not re.fullmatch(r"(?:[0-9a-f]{2}){1,32}", magic_hex):
            raise CustomTypeError(f"magic_hex 须为 1-32 字节的十六进制: {magic_hex!r}")
        # 以内置签名开头的魔数永远轮不到匹配（内置优先），属于无效条目，保存时即拒绝
        if any(bytes.fromhex(magic_hex).startswith(builtin) for builtin, _, _ in SIGNATURES):
            raise CustomTypeError(
                f"magic_hex {magic_hex!r} 以内置签名开头：内置类型始终优先匹配，该条目永远不会生效")
        media_type = str(entry.get("media_type", "")).strip().lower()
        if not MEDIA_TYPE_RE.fullmatch(media_type):
            raise CustomTypeError(f"media_type 格式无效: {media_type!r}")
        if media_type in BUILTIN_MEDIA_TYPES:
            raise CustomTypeError(f"media_type {media_type} 已由内置类型覆盖，不可重复定义")
        if media_type in seen_media:
            raise CustomTypeError(f"media_type {media_type} 重复")
        extension = str(entry.get("extension", "")).strip().lower()
        if extension:
            if not EXTENSION_RE.fullmatch(extension):
                raise CustomTypeError(f"extension 格式无效（.ext）: {extension!r}")
            if extension in EXTENSIONS or extension in seen_ext:
                raise CustomTypeError(f"extension {extension} 与已有类型冲突")
            seen_ext.add(extension)
        label = str(entry.get("label", "")).strip()[:64]
        if not label:
            raise CustomTypeError("label 不能为空")
        seen_media.add(media_type)
        result.append({"magic_hex": magic_hex, "media_type": media_type,
                      "extension": extension, "label": label})
    return result


def custom_signatures(entries: List[dict]) -> List[Tuple[bytes, str, str]]:
    return [(bytes.fromhex(entry["magic_hex"]), entry["media_type"], entry["extension"])
            for entry in entries]


# 文本编码的名称（给结构摘要等说明文字用）
ENCODING_LABELS = {"utf-8": "UTF-8", "gb18030": "GBK / GB18030"}


def _is_text(encoding: str, prefix: bytes) -> bool:
    """按指定编码严格地增量解码这段字节（结尾一个不完整的多字节字符不算错）。"""
    try:
        codecs.getincrementaldecoder(encoding)(errors="strict").decode(prefix, final=False)
        return True
    except UnicodeDecodeError:
        return False


def text_encoding(prefix: bytes) -> Optional[str]:
    """这段字节是不是文本、是什么编码："utf-8"、"gb18030"（兼容 GBK、GB2312），或者不是文本（None）。

    先按 UTF-8：增量解码，结尾一个被截断的多字节字符不算二进制——超过 8 KB 的中文文本常在取样处截断，
    整段严格解码曾让这样的文本被当成 application/octet-stream、再因扩展名冲突被隔离。
    不是 UTF-8 再按 GB18030 严格解码，并且解出来的字符要像正常文字：专用区与控制字符这类“怪字符”不超过 1%，
    且汉字与全角符号不少于 2%，或者 ASCII 不少于 90%。这一关是给二进制数据准备的：类型未知的文件默认隔离，
    把二进制误认成文本就等于放行。实测（2026-12-17）GBK 中文、多数 ASCII 的日志、中英混排文档的怪字符都是 0%；
    随机字节与以四字节序列为主的数据直接解码失败。
    """
    if not prefix or b"\x00" in prefix:
        return None
    if _is_text("utf-8", prefix):
        return "utf-8"
    if not _is_text("gb18030", prefix):
        return None
    text = codecs.getincrementaldecoder("gb18030")(errors="strict").decode(prefix, final=False)
    strange = sum(1 for character in text
                  if 0xE000 <= ord(character) <= 0xF8FF or ord(character) == 0x7F
                  or (ord(character) < 32 and character not in "\t\n\r\f\b\x1b\x07"))
    cjk = sum(1 for character in text
              if 0x3400 <= ord(character) <= 0x9FFF or 0x3000 <= ord(character) <= 0x303F or 0xFF00 <= ord(character) <= 0xFFEF)
    ascii_only = sum(1 for character in text if character.isascii())
    if strange * 100 > len(text):
        return None
    if cjk * 50 < len(text) and ascii_only * 10 < len(text) * 9:
        return None
    return "gb18030"


def text_decoder(head: bytes) -> Tuple[codecs.IncrementalDecoder, str]:
    """读正文用的解码器：按文件开头这段判断编码（utf-8 或 gb18030）。判断不出时按 UTF-8，解不了的字节换成替换字符。
    解码器是增量的：分块读取时跨块的多字节字符不会被打断。"""
    encoding = text_encoding(head) or "utf-8"
    return codecs.getincrementaldecoder(encoding)(errors="replace"), encoding


def detect_content(prefix: bytes, extra_signatures=()) -> DetectedType:
    """内置签名 → 自定义类型 → 纯文本（UTF-8，其次 GBK / GB18030）→ 未知。

    内置签名是安全底线，永远先匹配：管理员追加的类型无法改变内置类型的判定
    （否则一个短魔数就能让真实 PDF 被标成别的类型并判为扩展名冲突）。
    自定义条目按魔数长度降序匹配，更具体的条目优先，结果与清单的存储顺序无关
    （否则 3082 会抢在 30820f 之前命中）。
    """
    signatures = SIGNATURES + tuple(sorted(extra_signatures, key=lambda item: len(item[0]), reverse=True))
    for signature, media_type, extension in signatures:
        if prefix.startswith(signature):
            return DetectedType(media_type, extension, True)
    encoding = text_encoding(prefix)
    if encoding:
        return DetectedType("text/plain", ".txt", True, encoding)
    return DetectedType("application/octet-stream", "", False)


def extension_conflicts(filename: str, detected: DetectedType, extra_extensions=None) -> bool:
    suffix = Path(filename.rstrip(".")).suffix.lower()      # 结尾的圆点不算文件名的一部分
    extensions = dict(EXTENSIONS)
    if extra_extensions:
        extensions.update(extra_extensions)
    claimed = extensions.get(suffix)
    return bool(claimed and claimed != detected.media_type)

