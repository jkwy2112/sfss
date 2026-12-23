"""文件结构摘要：只读文件的“形状”，不读出内容。

审批人要在看不到文件的情况下判断一份外发申请——通知发到邮件、企业微信、飞书，文件本身留在隔离区，
预览也不外发。这里按类型解析文件的结构元数据：格式与版本、页数/条目数/行列数/尺寸、是否加密、
是否夹带宏或可执行文件等，让审批人看得出“这到底是个什么东西”。

约定：
- 任何情况下都不返回文件里的正文、单元格内容、十六进制转储；解析不了就只报类型。
- 读取有上限（头部、尾部、定长片段；整文件统计只对不超过上限的文件做），超限会在摘要里写明。
- 解析代码面对恶意构造的输入必须稳健：任何异常都退回到“只报类型”，绝不让通知因此失败。
- 结构里出现的名字（库名、顶层目录名等）去掉控制字符并截断，免得有人借它们在通知里伪造行。

`outbound_preview`（管理台的证据预览）与这里共用 GDSII / FPGA 位流的头部解析：同一份解析，两种呈现。
"""
from __future__ import annotations

import codecs
import csv
import io
import json
import re
import struct
import zlib
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

from . import labels
from .types import ENCODING_LABELS, detect_content, text_decoder

HEAD_BYTES = 1024 * 1024                    # 头部读取上限
TAIL_BYTES = 64 * 1024                      # 尾部读取上限（ZIP 的中央目录在文件末尾）
TEXT_SCAN_BYTES = 16 * 1024 * 1024          # 文本类整文件统计的上限
BINARY_SCAN_BYTES = 64 * 1024 * 1024        # 需要在全文里找标记的类型（PDF）的上限
CENTRAL_DIR_BYTES = 8 * 1024 * 1024         # ZIP 中央目录的读取上限
CHUNK_BYTES = 1024 * 1024
MAX_FACTS = 12                              # 一份摘要最多列这么多条，免得通知被撑爆
MAX_NAME = 40                               # 结构里的名字（库名、目录名等）单个最长这么多字符

CLASSIFICATION_LABELS = {"GDS": "GDSII 版图", "FPGA_BITFILE": "FPGA 位流"}
EXECUTABLE_SUFFIXES = {".exe", ".dll", ".scr", ".com", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
                       ".wsf", ".sh", ".so", ".dylib", ".class", ".hta", ".cpl", ".lnk", ".reg", ".msp", ".gadget"}
ARCHIVE_SUFFIXES = {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".tgz", ".iso", ".cab"}
# 先认具体的（Word / Excel / PowerPoint / Visio），都认不出再按 [Content_Types].xml 认成笼统的 Office 文档
OFFICE_TOP_LEVEL = (("word", "Word 文档"), ("xl", "Excel 工作簿"), ("ppt", "PowerPoint 演示文稿"),
                   ("visio", "Visio 绘图"), ("[Content_Types].xml", "Office 文档"))
CJ_K = re.compile(r"[\u3040-\u30ff\u3400-\u9fff\uf900-\ufaff\uac00-\ud7af]")
PDF_PAGE = re.compile(rb"/Type\s*/Page(?![A-Za-z])")
PDF_MARKS = (("encrypted", b"/Encrypt"), ("embedded", b"/EmbeddedFile"), ("javascript", b"/JavaScript"),
             ("form", b"/AcroForm"), ("launch", b"/Launch"))
PDF_LABELS = {"encrypted": "已加密", "javascript": "含 JavaScript 脚本", "form": "含交互表单",
              "launch": "含 Launch 动作（可启动外部程序）"}
PNG_COLOR_TYPES = {0: "灰度", 2: "RGB 彩色", 3: "索引色", 4: "灰度加透明通道", 6: "RGBA 彩色"}
PNG_TEXT_CHUNKS = (b"tEXt", b"zTXt", b"iTXt")
JPEG_SOF = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
JPEG_PROGRESSIVE = {0xC2, 0xC6, 0xCA}
ELF_TYPES = {1: "可重定位目标文件", 2: "可执行文件", 3: "共享库（或位置无关可执行文件）", 4: "核心转储"}
ELF_MACHINES = {2: "SPARC", 3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM", 50: "IA-64",
                62: "x86-64", 183: "AArch64", 243: "RISC-V"}
CONTROL = {character: None for character in range(32)}
CONTROL[127] = None


class PayloadSource:
    """对隔离区里一个文件的只读、有界访问：只打开一次，按需读头部、尾部或定长片段（pread，不动文件偏移）。"""

    def __init__(self, path, size: Optional[int] = None):
        import os
        self._os = os
        self.path = Path(path)
        self._fd = os.open(str(self.path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        self.size = int(size if size is not None else os.fstat(self._fd).st_size)

    def read_at(self, offset: int, count: int) -> bytes:
        if offset < 0 or count <= 0 or offset >= self.size:
            return b""
        return self._os.pread(self._fd, min(count, self.size - offset), offset)

    def read_head(self, count: int) -> bytes:
        return self.read_at(0, count)

    def read_tail(self, count: int) -> bytes:
        return self.read_at(max(0, self.size - count), count)

    def stream(self, limit: int) -> Iterator[bytes]:
        remaining = min(limit, self.size)
        offset = 0
        while remaining > 0:
            chunk = self.read_at(offset, min(CHUNK_BYTES, remaining))
            if not chunk:
                break
            yield chunk
            offset += len(chunk)
            remaining -= len(chunk)

    def close(self) -> None:
        if getattr(self, "_fd", None) is not None:
            self._os.close(self._fd)
            self._fd = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class BytesSource(PayloadSource):
    """内存里的数据源（测试用）：接口与 PayloadSource 相同。"""

    def __init__(self, data: bytes):
        self.data = bytes(data)
        self.size = len(self.data)
        self._fd = None

    def read_at(self, offset: int, count: int) -> bytes:
        if offset < 0 or count <= 0 or offset >= self.size:
            return b""
        return self.data[offset:offset + count]

    def close(self) -> None:
        pass


def human_size(number) -> str:
    """字节数写成便于人读的形式：不到 1 KiB 写字节数，之后保留一位小数。"""
    value = float(number)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{int(value)} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TiB"


def clip(name, limit: int = MAX_NAME) -> str:
    """结构里的名字：去掉控制字符（免得在通知里伪造出新的行），再按需截断。"""
    text = str(name or "").translate(CONTROL)
    return text if len(text) <= limit else text[:limit - 1] + "…"


def file_type(transfer: Dict) -> str:
    """文件类型一行：分类或类型的中文名、检测到的内容类型、扩展名；扩展名与内容不符时写明。"""
    media = str(transfer.get("media_type") or "")
    classification = str(transfer.get("classification") or "")
    label = (CLASSIFICATION_LABELS.get(classification) or labels.FILE_TYPES.get(media)
             or ("自定义类型" if transfer.get("type_known") else "未知二进制"))
    notes = [media or "未识别内容类型"]
    suffix = Path(str(transfer.get("filename") or "")).suffix.lower()
    if suffix:
        notes.append(suffix)
    if transfer.get("type_conflict"):
        notes.append("扩展名与内容不符")
    return f"{label}（{'，'.join(notes)}）"


# ---- GDSII / FPGA 位流：与 outbound_preview 共用的头部解析 --------------------------------------

def parse_gds(head: bytes) -> Optional[Dict]:
    """顺序走 GDSII 记录，收集结构元数据；头部不是合法的记录序列时返回 None。"""
    offset = 0
    result = {"version": None, "libname": None, "units": False, "structures": 0, "truncated": False, "names": []}
    while offset + 4 <= len(head):
        length = int.from_bytes(head[offset:offset + 2], "big")
        if length < 4:
            return None
        record_type = head[offset + 2]; data_type = head[offset + 3]
        data = head[offset + 4:offset + length]
        if offset + length > len(head):
            result["truncated"] = True
            break
        if record_type == 0x00 and data_type == 0x02:
            result["version"] = int.from_bytes(data[:2], "big") if len(data) >= 2 else None
        elif record_type == 0x02 and data_type == 0x06:
            result["libname"] = data.rstrip(b"\x00").decode("ascii", errors="replace") or None
        elif record_type == 0x03 and data_type == 0x05 and len(data) == 16:
            result["units"] = True
        elif record_type == 0x05 and data_type == 0x02:
            result["structures"] += 1
        elif record_type == 0x06 and data_type == 0x06 and len(result["names"]) < 10:
            result["names"].append(data.rstrip(b"\x00").decode("ascii", errors="replace"))
        offset += length
    if result["version"] is None and result["libname"] is None and not result["units"]:
        return None
    return result


def parse_fpga(head: bytes) -> Optional[Dict]:
    """Xilinx .bit 容器：固定魔数后依次是设计名、器件、日期、时间，再是位流长度；结构不符时返回 None。"""
    magic = b"\x00\x09\x0f\xf0\x0f\xf0\x0f\xf0\x0f\xf0\x00\x00\x01"
    if not head.startswith(magic):
        return None
    offset = len(magic); fields: List[Tuple[str, str]] = []
    for tag, label in ((b"a", "设计名"), (b"b", "器件"), (b"c", "日期"), (b"d", "时间")):
        if offset + 3 > len(head) or head[offset:offset + 1] != tag:
            return None
        length = int.from_bytes(head[offset + 1:offset + 3], "big")
        fields.append((label, head[offset + 3:offset + 3 + length].decode("ascii", errors="replace")))
        offset += 3 + length
    bit_length = None
    if head[offset:offset + 1] == b"e" and offset + 5 <= len(head):
        bit_length = int.from_bytes(head[offset + 1:offset + 5], "big")
    return {"fields": fields, "bit_length": bit_length}


# ---- 有界读取的辅助 ------------------------------------------------------------------------------

def count_pattern(source: PayloadSource, pattern: re.Pattern, limit: int) -> int:
    """在文件前 limit 字节里数正则的命中次数：分块读，块之间留一段重叠，跨块的命中只算一次。"""
    total = 0; carry = b""; offset = 0; remaining = min(limit, source.size)
    while remaining > 0:
        chunk = source.read_at(offset, min(CHUNK_BYTES, remaining))
        if not chunk:
            break
        data = carry + chunk
        total += sum(1 for match in pattern.finditer(data) if match.end() > len(carry))
        carry = data[-256:]
        offset += len(chunk); remaining -= len(chunk)
    return total


def count_literal(source: PayloadSource, marker: bytes, limit: int) -> int:
    return count_pattern(source, re.compile(re.escape(marker)), limit)


def trailing_bytes(source: PayloadSource, end_marker: bytes, after: int) -> Optional[int]:
    """文件尾部找到结束标记后，标记之后还剩多少字节（None 表示尾部找不到标记，不作判断）。"""
    tail = source.read_tail(min(source.size, TAIL_BYTES))
    position = tail.rfind(end_marker)
    if position < 0:
        return None
    return source.size - (source.size - len(tail) + position + after)


# ---- 各类型的结构事实 -----------------------------------------------------------------------------

def _gds(source: PayloadSource) -> List[str]:
    parsed = parse_gds(source.read_head(HEAD_BYTES))
    if parsed is None:
        return ["GDSII 二进制文件（头部无法解析）"]
    facts = []
    if parsed["version"] is not None:
        facts.append(f"GDSII 版本 {parsed['version']}")
    if parsed["libname"]:
        facts.append(f"库名 {clip(parsed['libname'])}")
    facts.append(f"单元数 {parsed['structures']}{'+' if parsed['truncated'] else ''}"
                 + ("（只统计了前 1 MiB）" if parsed["truncated"] else ""))
    if parsed["names"]:
        facts.append("首批单元：" + "、".join(clip(name) for name in parsed["names"][:8]))
    return facts


def _fpga(source: PayloadSource) -> List[str]:
    parsed = parse_fpga(source.read_head(4096))
    if parsed is None:
        return ["FPGA 位流（头部无法解析）"]
    facts = [f"{label} {clip(value)}" for label, value in parsed["fields"] if value]
    if parsed["bit_length"] is not None:
        facts.append(f"位流长度 {parsed['bit_length']} 字节")
    return facts or ["FPGA 位流文件"]


def _pdf(source: PayloadSource) -> List[str]:
    match = re.match(rb"%PDF-(\d\.\d)", source.read_head(16))
    facts = [f"PDF {match.group(1).decode('ascii')}"] if match else []
    limit = min(source.size, BINARY_SCAN_BYTES)
    pages = count_pattern(source, PDF_PAGE, limit)
    facts.append(f"约 {pages} 页" if pages else "页数未知（页面对象已被压缩）")
    for name, marker in PDF_MARKS:
        count = count_literal(source, marker, limit)
        if count:
            facts.append(PDF_LABELS.get(name, f"含嵌入文件 {count} 处"))
    if source.size > limit:
        facts.append(f"只检查了前 {human_size(limit)}")
    return facts


def _zip_entry(name: str, flags: int, uncompressed: int, compressed: int, state: Dict) -> None:
    """把中央目录里的一个条目归入统计。只累计数量与扩展名，不记录条目名以外的任何内容。"""
    if name.endswith("/"):
        state["directories"] += 1
    else:
        state["files"] += 1
        state["uncompressed"] += uncompressed
        state["compressed"] += compressed
    if flags & 0x1:
        state["encrypted"] += 1
    suffix = Path(name.rstrip("/")).suffix.lower()
    if name.lower().endswith("vbaproject.bin"):
        state["macros"] += 1
    if suffix in EXECUTABLE_SUFFIXES:
        state["executables"].add(suffix)
    if suffix in ARCHIVE_SUFFIXES:
        state["archives"] += 1
    top = name.split("/", 1)[0]
    if top and top not in state["top_level"] and len(state["top_level"]) < 12:
        state["top_level"].append(top)


def _zip64_sizes(extra: bytes, uncompressed: int, compressed: int) -> Tuple[int, int]:
    """ZIP64 扩展字段里保存了 32 位放不下的尺寸，顺序固定：未压缩、已压缩（只有取最大值的那个才出现）。"""
    offset = 0
    while offset + 4 <= len(extra):
        header, size = struct.unpack_from("<HH", extra, offset)
        if header == 0x0001:
            data = extra[offset + 4:offset + 4 + size]; cursor = 0
            if uncompressed == 0xFFFFFFFF and cursor + 8 <= len(data):
                uncompressed = struct.unpack_from("<Q", data, cursor)[0]; cursor += 8
            if compressed == 0xFFFFFFFF and cursor + 8 <= len(data):
                compressed = struct.unpack_from("<Q", data, cursor)[0]
            break
        offset += 4 + size
    return uncompressed, compressed


def zip_directory(source: PayloadSource) -> Optional[Dict]:
    """读 ZIP 的中央目录（在文件末尾），返回统计结果；不是能识别的 ZIP 结构时返回 None。"""
    tail = source.read_tail(min(source.size, TAIL_BYTES))
    position = tail.rfind(b"PK\x05\x06")
    if position < 0 or position + 22 > len(tail):
        return None
    end = source.size - len(tail) + position
    entries, directory_size, directory_offset = (struct.unpack_from("<H", tail, position + 10)[0],
                                                 struct.unpack_from("<I", tail, position + 12)[0],
                                                 struct.unpack_from("<I", tail, position + 16)[0])
    if 0xFFFF in (entries,) or 0xFFFFFFFF in (directory_size, directory_offset):
        # ZIP64：真正的条目数、目录长度和位置在 ZIP64 的末尾记录里，定位它在 EOCD 前面的 20 字节里
        locator = source.read_at(end - 20, 20)
        if len(locator) < 20 or locator[:4] != b"PK\x06\x07":
            return None
        record = source.read_at(struct.unpack_from("<Q", locator, 8)[0], 56)
        if len(record) < 56 or record[:4] != b"PK\x06\x06":
            return None
        entries = struct.unpack_from("<Q", record, 40)[0]
        directory_size = struct.unpack_from("<Q", record, 48)[0]
        directory_offset = struct.unpack_from("<Q", record, 56)[0]
    # 自解压等“前面垫了东西”的归档：按 EOCD 的实际位置反推目录的起点
    start = end - directory_size if directory_size <= end else directory_offset
    if start < 0 or start >= source.size:
        return None
    data = source.read_at(start, min(directory_size, CENTRAL_DIR_BYTES))
    state = {"files": 0, "directories": 0, "uncompressed": 0, "compressed": 0, "encrypted": 0, "macros": 0,
             "archives": 0, "executables": set(), "top_level": [], "listed": entries, "parsed": 0, "complete": True}
    offset = 0
    while offset + 46 <= len(data) and data[offset:offset + 4] == b"PK\x01\x02":
        flags = struct.unpack_from("<H", data, offset + 8)[0]
        compressed, uncompressed = struct.unpack_from("<II", data, offset + 20)
        name_length, extra_length, comment_length = struct.unpack_from("<HHH", data, offset + 28)
        raw_name = data[offset + 46:offset + 46 + name_length]
        extra = data[offset + 46 + name_length:offset + 46 + name_length + extra_length]
        if offset + 46 + name_length + extra_length + comment_length > len(data):
            state["complete"] = False
            break
        name = raw_name.decode("utf-8" if flags & 0x800 else "cp437", errors="replace")
        uncompressed, compressed = _zip64_sizes(extra, uncompressed, compressed)
        _zip_entry(name, flags, uncompressed, compressed, state)
        state["parsed"] += 1
        offset += 46 + name_length + extra_length + comment_length
    if not state["parsed"]:
        return None
    state["complete"] = state["complete"] and state["parsed"] >= entries
    return state


def _zip(source: PayloadSource) -> List[str]:
    state = zip_directory(source)
    if state is None:
        return ["ZIP 归档（中央目录无法解析）"]
    facts = [f"{state['files']} 个文件、{state['directories']} 个目录，解压后共 {human_size(state['uncompressed'])}"]
    if state["uncompressed"] and state["compressed"]:
        ratio = state["uncompressed"] / state["compressed"]
        if ratio >= 50:
            facts.append(f"压缩比异常高（约 {ratio:.0f} 倍）")
    for top, label in OFFICE_TOP_LEVEL:
        if top in state["top_level"]:
            facts.append(label)
            break
    else:
        names = "、".join(clip(name, 24) for name in state["top_level"][:6])
        if names:
            facts.append(f"顶层：{names}" + ("等" if len(state["top_level"]) > 6 else ""))
    if state["macros"]:
        facts.append("含 VBA 宏")
    if state["encrypted"]:
        facts.append(f"{state['encrypted']} 个条目加了密")
    if state["executables"]:
        facts.append("含可执行或脚本文件（" + " ".join(sorted(state["executables"])) + "）")
    if state["archives"]:
        facts.append(f"含嵌套压缩包 {state['archives']} 个")
    if not state["complete"]:
        facts.append(f"目录过大，只统计了前 {state['parsed']} 个条目")
    return facts


def _gzip(source: PayloadSource) -> List[str]:
    head = source.read_head(min(source.size, 1024))
    if len(head) < 10 or head[:2] != b"\x1f\x8b":
        return ["gzip 压缩数据"]
    offset = 10; facts = []
    if head[3] & 0x04:                                     # FEXTRA
        extra = struct.unpack_from("<H", head, offset)[0] if offset + 2 <= len(head) else 0
        offset += 2 + extra
    if head[3] & 0x08 and offset < len(head):              # FNAME：压缩前的文件名
        stop = head.find(b"\x00", offset)
        if stop >= 0:
            facts.append(f"原始文件名 {clip(head[offset:stop].decode('latin-1'))}")
            offset = stop + 1
    uncompressed = int.from_bytes(source.read_tail(4), "little")
    facts.append(f"解压后约 {human_size(uncompressed)}")
    # 解压开头一小段，只为认出里面装的是什么类型（tar 归档、文本……）；解出来的内容不保留、不输出。
    # 从头部结束处开始是裸 deflate 流（gzip 容器头已经解析过），所以用负的 wbits。
    try:
        inflated = zlib.decompressobj(-zlib.MAX_WBITS).decompress(source.read_at(offset, 64 * 1024), 4096)
    except zlib.error:
        inflated = b""
    if len(inflated) > 262 and inflated[257:262] == b"ustar":
        facts.append("内容是 tar 归档")
    elif inflated:
        detected = detect_content(inflated)
        facts.append(f"内容是 {labels.FILE_TYPES.get(detected.media_type, detected.media_type)}")
    return facts


def _png(source: PayloadSource) -> List[str]:
    head = source.read_head(min(source.size, HEAD_BYTES))
    facts = []
    if len(head) >= 26 and head[:8] == b"\x89PNG\r\n\x1a\n":
        width, height, depth, color = struct.unpack(">IIBB", head[16:26])
        facts.append(f"{width} × {height} 像素，{PNG_COLOR_TYPES.get(color, '未知色彩类型')}，位深 {depth}")
    offset = 8; frames = 0; texts = 0
    while offset + 12 <= len(head):
        length = int.from_bytes(head[offset:offset + 4], "big"); kind = head[offset + 4:offset + 8]
        if kind == b"acTL":
            frames = struct.unpack(">I", head[offset + 8:offset + 12])[0]
        if kind in PNG_TEXT_CHUNKS:
            texts += 1
        if kind == b"IEND":
            break
        offset += 12 + length
    if frames > 1:
        facts.append(f"动态图，{frames} 帧")
    if texts:
        facts.append(f"含 {texts} 个文本元数据块")
    extra = trailing_bytes(source, b"IEND", 8)
    if extra:
        facts.append(f"图像结束标记之后另有约 {human_size(extra)} 数据")
    return facts or ["PNG 图像"]


def _jpeg(source: PayloadSource) -> List[str]:
    head = source.read_head(min(source.size, HEAD_BYTES))
    if len(head) < 4 or head[:2] != b"\xff\xd8":
        return ["JPEG 图像"]
    offset = 2; width = height = components = None; progressive = False; exif = False; segments = 0
    while offset + 4 <= len(head):
        if head[offset] != 0xFF:
            break
        marker = head[offset + 1]
        if marker == 0xFF:
            offset += 1; continue
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            offset += 2; continue
        if marker == 0xD9:
            break
        length = int.from_bytes(head[offset + 2:offset + 4], "big")
        if length < 2:
            break
        if marker in JPEG_SOF and offset + 9 <= len(head):
            height, width = struct.unpack(">HH", head[offset + 5:offset + 9])
            components = head[offset + 9] if offset + 10 <= len(head) else None
            progressive = marker in JPEG_PROGRESSIVE
        elif marker == 0xE1 and head[offset + 4:offset + 8] == b"Exif":
            exif = True
        if 0xE0 <= marker <= 0xEF:
            segments += 1
        offset += 2 + length
    facts = []
    if width is not None:
        facts.append(f"{width} × {height} 像素，{components or '?'} 个颜色分量" + ("，渐进式" if progressive else ""))
    if exif:
        facts.append("含 EXIF 拍摄元数据")
    if segments:
        facts.append(f"含 {segments} 个应用数据段")
    extra = trailing_bytes(source, b"\xff\xd9", 2)
    if extra:
        facts.append(f"图像结束标记之后另有约 {human_size(extra)} 数据")
    return facts or ["JPEG 图像"]


def _elf(source: PayloadSource) -> List[str]:
    head = source.read_head(64)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return ["未知二进制"]
    order = "little" if head[5] == 1 else "big"
    kind = int.from_bytes(head[16:18], order); machine = int.from_bytes(head[18:20], order)
    bits = {1: "32 位", 2: "64 位"}.get(head[4], "未知字长")
    return [f"ELF {bits} {'小端' if order == 'little' else '大端'}，{ELF_TYPES.get(kind, f'类型 {kind}')}，"
            f"{ELF_MACHINES.get(machine, '未知架构')}"]


SAMPLE_LINES = 20000                     # 判断文本的性质、算重复率只看开头这么多行（内存有界）
PROBE_CHARS = 1024                        # 判断一行像不像日志、像不像代码只看行首这么多字符
BLOB_CHARS = "A-Za-z0-9+/="                # 很长的一串编码字符（base64 之类）：可能是编码过的数据或嵌入的文件
LOG_LINE = re.compile(r"\s*\[?\d{4}[-/.]\d{1,2}[-/.]\d{1,2}[ T]\d{1,2}:\d{2}")     # 行首是日期时间：像日志
CODE_LINE = re.compile(r"\s*(?:def|class|function|import|from|package|#\s*include|module|entity|library|use|fn|pub|sub|proc|"
                       r"return|var|let|const|type|struct|interface|switch|case|end\b|if|for|while)\b")
# 按扩展名能看出的源码、文件与日志类型（这些扩展名的内容类型都是纯文本）
SOURCE_SUFFIXES = {".py": "Python", ".c": "C", ".h": "C/C++ 头文件", ".cpp": "C++", ".cc": "C++", ".cxx": "C++", ".hpp": "C++ 头文件",
                   ".v": "Verilog", ".sv": "SystemVerilog", ".vhd": "VHDL", ".vhdl": "VHDL", ".js": "JavaScript", ".mjs": "JavaScript",
                   ".ts": "TypeScript", ".java": "Java", ".go": "Go", ".rs": "Rust", ".rb": "Ruby", ".php": "PHP", ".cs": "C#",
                   ".sh": "Shell", ".bash": "Shell", ".sql": "SQL", ".r": "R", ".m": "Objective-C 或 MATLAB", ".scala": "Scala",
                   ".kt": "Kotlin", ".swift": "Swift", ".lua": "Lua", ".pl": "Perl"}
DOCUMENT_SUFFIXES = {".html": "HTML", ".htm": "HTML", ".xml": "XML", ".yaml": "YAML", ".yml": "YAML", ".toml": "TOML", ".ini": "INI",
                     ".cfg": "配置", ".conf": "配置", ".properties": "Java 属性配置"}
LOG_SUFFIXES = {".log"}


def _text(source: PayloadSource, filename: str) -> List[str]:
    """文本类：行数、最长一行、字符集，文件是什么性质（哪种源码、像日志还是像文档）、重复行占比、有没有超长编码串，
    以及按扩展名能看出的格式（JSON 的顶层形状、CSV 的行列数）。不输出任何一行内容。"""
    limit = min(source.size, TEXT_SCAN_BYTES)
    if source.size == 0:
        return ["空文件"]
    decoder, encoding = text_decoder(source.read_head(8192))     # UTF-8，或者 GBK / GB18030（Windows 工具导出的文件常见）
    lines = 0; longest = 0; ascii_only = True; cjk = False; first_line = None; carry = ""
    seen = set(); distinct = 0; nonempty = 0; log_like = 0; code_like = 0; blobs = 0; undecodable = 0

    def account(part: str) -> None:
        nonlocal longest, first_line, distinct, nonempty, log_like, code_like, blobs
        longest = max(longest, len(part))
        if first_line is None:
            first_line = part
        if part.strip():
            nonempty += 1
        if lines <= SAMPLE_LINES:                              # 性质与重复率只统计开头的一部分
            digest = hash(part)
            if digest not in seen:
                seen.add(digest); distinct += 1
            stripped = part.strip()
            # 两个探测都只看行首：此前拿整行去匹配，行首的 \s* 遇到一行 16 MiB 的空格会逐字符回溯，
            # 占住核心几十秒（2026-12 的安全审计）。
            head = part[:PROBE_CHARS]
            if LOG_LINE.match(head):
                log_like += 1
            if CODE_LINE.match(head) or stripped.endswith((";", "{", "}")):
                code_like += 1
            if len(stripped) >= 200 and not stripped.strip(BLOB_CHARS):   # 按字符集判断，不用正则回溯
                blobs += 1

    for chunk in source.stream(limit):
        text = carry + decoder.decode(chunk)
        if not text:
            continue
        undecodable += text.count("\ufffd")
        parts = text.split("\n"); carry = parts.pop()
        for part in parts:
            lines += 1; account(part)
        ascii_only = ascii_only and text.isascii()
        cjk = cjk or bool(CJ_K.search(text))
    tail = carry + decoder.decode(b"", final=True)
    if tail:
        lines += 1; account(tail)
        ascii_only = ascii_only and tail.isascii()
        cjk = cjk or bool(CJ_K.search(tail))
        undecodable += tail.count("\ufffd")
    facts = []
    suffix = Path(filename or "").suffix.lower()
    if suffix == ".json" and source.size <= TEXT_SCAN_BYTES:
        facts.append(_json_shape(b"".join(source.stream(limit)).decode(encoding, errors="replace")))
    elif suffix == ".csv" and first_line is not None:
        delimiter = max((",", "\t", ";", "|"), key=lambda item: first_line.count(item))
        try:
            columns = len(next(csv.reader(io.StringIO(first_line), delimiter=delimiter)))
        except (StopIteration, csv.Error):
            columns = 0
        facts.append(f"CSV，{columns} 列，约 {max(0, lines - 1)} 行数据")
    facts.append(f"{lines}{'+' if source.size > limit else ''} 行文本，最长一行 {longest} 个字符")
    facts.append("仅 ASCII 字符" if ascii_only else "含中文或日韩文字" if cjk else "非 ASCII 的 Unicode 文本")
    if encoding != "utf-8":
        facts.append(f"{ENCODING_LABELS.get(encoding, encoding)} 编码")       # 不是 UTF-8：看正文的人要知道
    sampled = min(lines, SAMPLE_LINES)                       # 实际参与了性质判断与重复率统计的行数
    # 文件的性质：扩展名说明问题就按扩展名；.txt 和认不出的扩展名按开头的行像什么判断
    if suffix in SOURCE_SUFFIXES:
        facts.append(f"按扩展名是 {SOURCE_SUFFIXES[suffix]} 源码")
    elif suffix in DOCUMENT_SUFFIXES:
        facts.append(f"按扩展名是 {DOCUMENT_SUFFIXES[suffix]} 文件")
    elif suffix in LOG_SUFFIXES:
        facts.append("日志文件")
    elif nonempty >= 20 and suffix not in (".json", ".csv"):
        if log_like >= 0.4 * nonempty:
            facts.append("像日志（多数行以时间开头）")
        elif code_like >= 0.15 * nonempty:
            facts.append("像程序源码或配置文本")
        else:
            facts.append("像文档或说明文字")
    if sampled >= 50 and sampled - distinct >= 0.5 * sampled:
        facts.append(f"约 {round(100 * (sampled - distinct) / sampled)}% 的行与前面的行重复")
    if blobs:
        facts.append(f"含 {blobs if blobs < 1000 else '999+'} 行超长编码串（可能是编码过的数据或嵌入的文件）")
    if undecodable:
        facts.append(f"含无法按 {ENCODING_LABELS.get(encoding, encoding)} 解码的内容（可能是别的编码，或夹带二进制数据）")
    if suffix == ".json" and source.size > TEXT_SCAN_BYTES:
        facts.append(f"超过 {human_size(TEXT_SCAN_BYTES)}，未解析结构")
    return facts


def _json_shape(text: str) -> str:
    """JSON 的顶层形状：对象有几个键、数组有几项；键名和取值都不输出。"""
    try:
        document = json.loads(text)
    except ValueError:
        return "JSON（整体无法解析）"
    if isinstance(document, dict):
        return f"JSON 对象，顶层 {len(document)} 个键"
    if isinstance(document, list):
        return f"JSON 数组，{len(document)} 项"
    return "JSON 标量"


def _other(transfer: Dict) -> List[str]:
    return []                       # 自定义类型或未知二进制：除类型外说不出更多，不硬凑


# ---- 对外入口 ------------------------------------------------------------------------------------

def facts(transfer: Dict, source: PayloadSource) -> List[str]:
    """这份文件的结构事实（短句列表）。解析过程出任何意外都只报类型，不抛出。"""
    media = str(transfer.get("media_type") or "")
    classification = str(transfer.get("classification") or "")
    try:
        if classification == "GDS":
            found = _gds(source)
        elif classification == "FPGA_BITFILE":
            found = _fpga(source)
        elif media == "application/pdf":
            found = _pdf(source)
        elif media == "application/zip":
            found = _zip(source)
        elif media == "application/gzip":
            found = _gzip(source)
        elif media == "image/png":
            found = _png(source)
        elif media == "image/jpeg":
            found = _jpeg(source)
        elif media == "application/x-elf":
            found = _elf(source)
        elif media == "text/plain":
            found = _text(source, str(transfer.get("filename") or ""))
        else:
            found = _other(transfer)
    except Exception:
        found = ["（结构无法解析）"]
    return found[:MAX_FACTS]


def summarize(transfer: Dict, source: PayloadSource) -> str:
    """一行结构摘要：文件类型 + 结构事实。"""
    return "；".join([file_type(transfer), *facts(transfer, source)])
