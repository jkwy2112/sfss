"""文件结构摘要：审批人在看不到文件的情况下看到的东西。

只读“形状”——格式、版本、页数/条目数/行列数/尺寸、是否加密、是否夹带宏或可执行文件；
任何情况下不输出正文、单元格内容或十六进制转储。读取有上限，解析失败只报类型。
"""
import gzip
import io
import json
import struct
import time
import unittest
import zipfile
import zlib

from sfss import structure


def transfer(**overrides):
    base = {"id": "3aa37aec-470d-4995-acba-63edd87b6ac7", "filename": "layout.gds", "size": 0, "media_type": "application/octet-stream",
            "classification": "GDS", "type_known": 0, "type_conflict": 0}
    base.update(overrides)
    return base


def summarize(data: bytes, **overrides):
    return structure.summarize(transfer(size=len(data), **overrides), structure.BytesSource(data))


def png(width=3, height=2, frames=1, texts=0, trailing=b""):
    def chunk(kind, payload):
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload) & 0xffffffff)
    body = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    if frames > 1:
        body += chunk(b"acTL", struct.pack(">II", frames, 0))
    body += b"".join(chunk(b"tEXt", b"Comment\x00secret note") for _ in range(texts))
    body += chunk(b"IDAT", zlib.compress(b"\x00" * 10)) + chunk(b"IEND", b"")
    return body + trailing


def jpeg(width=640, height=480, exif=True, trailing=b""):
    body = b"\xff\xd8"
    if exif:
        body += b"\xff\xe1" + struct.pack(">H", 10) + b"Exif\x00\x00" + b"\x00\x00"
    body += b"\xff\xc0" + struct.pack(">HBHHB", 17, 8, height, width, 3) + b"\x01\x11\x00\x02\x11\x01\x03\x11\x01"
    body += b"\xff\xda" + struct.pack(">H", 8) + b"\x01\x00\x00\x3f\x00" + b"\x12\x34" + b"\xff\xd9"
    return body + trailing


def gds(*cells, version=600, library=b"LIBTEST"):
    def record(kind, data):
        return struct.pack(">HBB", len(data) + 4, kind[0], kind[1]) + data
    out = record((0x00, 0x02), struct.pack(">H", version)) + record((0x01, 0x02), b"\x00" * 24)
    out += record((0x02, 0x06), library + b"\x00") + record((0x03, 0x05), b"\x00" * 16)
    for cell in cells:
        out += record((0x05, 0x02), b"\x00" * 4) + record((0x06, 0x06), cell + b"\x00") + record((0x07, 0x00), b"")
    return out + record((0x04, 0x00), b"")


def zip_bytes(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


class StructureTests(unittest.TestCase):
    def test_gds_and_fpga_report_structure_not_bytes(self):
        text = summarize(gds(b"TOP", b"INV", b"NAND2"))
        self.assertEqual("GDSII 版图（application/octet-stream，.gds）", structure.file_type(transfer()))
        for expected in ("GDSII 版本 600", "库名 LIBTEST", "单元数 3", "首批单元：TOP、INV、NAND2"):
            self.assertIn(expected, text)
        self.assertNotIn("\\x00", text)
        many = summarize(gds(*[b"CELL%d" % index for index in range(12)]))
        self.assertIn("单元数 12", many)
        self.assertIn("首批单元：CELL0、CELL1", many)
        self.assertNotIn("CELL8", many)
        fpga = (b"\x00\x09\x0f\xf0\x0f\xf0\x0f\xf0\x0f\xf0\x00\x00\x01" + b"a\x00\x06design" + b"b\x00\x04xc7z"
                + b"c\x00\x0a2026/01/01" + b"d\x00\x0810:00:00" + b"e\x00\x00\x00\x04" + b"\xff\xff\xfd\xfb")
        text = summarize(fpga, classification="FPGA_BITFILE", filename="top.bit")
        self.assertIn("FPGA 位流（application/octet-stream，.bit）；设计名 design；器件 xc7z；日期 2026/01/01；时间 10:00:00；位流长度 4 字节", text)

    def test_pdf_counts_pages_and_flags_dangerous_features(self):
        pages = b"".join(b"%d 0 obj\n<< /Type /Page /Parent 1 0 R >>\nendobj\n" % index for index in range(2, 40))
        text = summarize(b"%PDF-1.7\n1 0 obj\n<< /Type /Pages /Kids [] >>\nendobj\n" + pages
                         + b"42 0 obj\n<< /Type /EmbeddedFile >>\nendobj\n/Encrypt 43 0 R", filename="spec.pdf", media_type="application/pdf", classification="GENERAL", type_known=1)
        self.assertIn("PDF 文档（application/pdf，.pdf）；PDF 1.7", text)
        self.assertIn("约 38 页", text)                        # /Type /Pages 不算页
        self.assertIn("已加密", text)
        self.assertIn("含嵌入文件 1 处", text)
        self.assertNotIn("JavaScript", text)
        # 只检查有上限：超过上限的文件在摘要里写明
        source = structure.BytesSource(b"%PDF-1.4" + b" " * 100)
        source.size = structure.BINARY_SCAN_BYTES + 10          # 假装是个巨大的文件
        summary = structure.summarize(transfer(media_type="application/pdf", classification="GENERAL", type_known=1), source)
        self.assertIn("只检查了前 64.0 MiB", summary)

    def test_zip_lists_counts_and_risky_contents_without_entry_bodies(self):
        data = zip_bytes({"[Content_Types].xml": "<Types/>", "word/document.xml": "<w:document>机密正文</w:document>",
                          "word/vbaProject.bin": b"\x00\x01", "word/media/run.exe": "MZ", "docs/inner.zip": "PK\x03\x04",
                          "docs/notes.txt": "secret line"})
        text = summarize(data, filename="report.docx", media_type="application/zip", classification="GENERAL", type_known=1)
        self.assertIn("6 个文件、0 个目录，解压后共", text)
        self.assertIn("Word 文档", text)                      # 认得出是 Office 的哪一种
        self.assertIn("含 VBA 宏", text)
        self.assertIn("含可执行或脚本文件（.exe）", text)
        self.assertIn("含嵌套压缩包 1 个", text)
        for secret in ("机密正文", "secret line", "document.xml", "notes.txt"):
            self.assertNotIn(secret, text)                     # 文件内容与具体文件名都不出现
        plain = summarize(zip_bytes({"alpha/a.txt": "x", "beta/b.txt": "y", "readme.md": "z"}),
                          filename="pack.zip", media_type="application/zip", classification="GENERAL", type_known=1)
        self.assertIn("顶层：alpha、beta、readme.md", plain)

    def test_zip_flags_encryption_and_strips_control_characters_from_names(self):
        data = bytearray(zip_bytes({"dir/evil\ninjected.txt": "x", "other.txt": "y"}))
        position = data.index(b"PK\x01\x02")
        struct.pack_into("<H", data, position + 8, struct.unpack_from("<H", data, position + 8)[0] | 0x1)   # 第一个条目加了密
        text = summarize(bytes(data), filename="a.zip", media_type="application/zip", classification="GENERAL", type_known=1)
        self.assertIn("1 个条目加了密", text)
        self.assertNotIn("\n", text)
        self.assertIn("dir", text)
        self.assertEqual("ZIP 压缩包（application/zip，.zip）；ZIP 归档（中央目录无法解析）",
                         summarize(b"PK\x03\x04garbage", filename="a.zip", media_type="application/zip", classification="GENERAL", type_known=1))

    def test_images_report_dimensions_and_trailing_data(self):
        text = summarize(png(frames=7, texts=2), filename="anim.png", media_type="image/png", classification="GENERAL", type_known=1)
        self.assertIn("3 × 2 像素，RGB 彩色，位深 8", text)
        self.assertIn("动态图，7 帧", text)
        self.assertIn("含 2 个文本元数据块", text)
        self.assertNotIn("secret note", text)                  # 文本块里的内容不出现
        trailing = summarize(jpeg(trailing=b"HIDDEN" * 3), filename="photo.jpg", media_type="image/jpeg", classification="GENERAL", type_known=1)
        self.assertIn("640 × 480 像素，3 个颜色分量", trailing)
        self.assertIn("含 EXIF 拍摄元数据", trailing)
        self.assertIn("图像结束标记之后另有约 18 B 数据", trailing)
        self.assertNotIn("HIDDEN", trailing)
        plain = summarize(png(), filename="a.png", media_type="image/png", classification="GENERAL", type_known=1)
        self.assertNotIn("结束标记", plain)

    def test_gzip_elf_and_unknown_types(self):
        buffer = io.BytesIO()
        with gzip.GzipFile(filename="netlist.csv", mode="wb", fileobj=buffer) as stream:
            stream.write(b"a,b,c\n1,2,3\n")
        text = summarize(buffer.getvalue(), filename="netlist.csv.gz", media_type="application/gzip", classification="GENERAL", type_known=1)
        self.assertIn("gzip 压缩文件（application/gzip，.gz）；原始文件名 netlist.csv；解压后约 12 B；内容是 纯文本", text)
        elf = bytearray(64)
        elf[:4] = b"\x7fELF"; elf[4] = 2; elf[5] = 1
        struct.pack_into("<HH", elf, 16, 3, 62)
        self.assertEqual("ELF 目标或可执行文件（application/x-elf，.so）；ELF 64 位 小端，共享库（或位置无关可执行文件），x86-64",
                         summarize(bytes(elf), filename="lib.so", media_type="application/x-elf", classification="GENERAL", type_known=1))
        self.assertEqual("自定义类型（application/x-x509-ca-cert，.cer）",
                         summarize(b"0\x82\x01", filename="ca.cer", media_type="application/x-x509-ca-cert", classification="GENERAL", type_known=1))
        self.assertEqual([], structure.facts(transfer(media_type="application/x-x509-ca-cert", classification="GENERAL", type_known=1), structure.BytesSource(b"0\x82")))
        self.assertEqual("未知二进制（application/octet-stream，.bin）",
                         summarize(b"\x00\x01", filename="blob.bin", media_type="application/octet-stream", classification=None, type_known=0))

    def test_text_reports_shape_and_format_but_never_a_line(self):
        document = {"customer": "客户甲（机密）", "rows": 120, "owner": "zhangsan"}
        text = summarize(json.dumps(document, ensure_ascii=False, indent=2).encode(), filename="data.json", media_type="text/plain", classification="GENERAL", type_known=1)
        self.assertIn("JSON 对象，顶层 3 个键", text)
        self.assertIn("含中文或日韩文字", text)
        for secret in ("客户甲", "机密", "zhangsan", "customer"):
            self.assertNotIn(secret, text)
        broken = summarize(b'{"a": ', filename="bad.json", media_type="text/plain", classification="GENERAL", type_known=1)
        self.assertIn("JSON（整体无法解析）", broken)
        csv_text = summarize("名称,数量\n甲,1\n乙,2\n".encode(), filename="list.csv", media_type="text/plain", classification="GENERAL", type_known=1)
        self.assertIn("CSV，2 列，约 2 行数据", csv_text)
        self.assertNotIn("名称", csv_text)
        plain = summarize(b"alpha beta\n" + b"x" * 500 + b"\nASCII only\n", filename="notes.txt", media_type="text/plain", classification="GENERAL", type_known=1)
        self.assertIn("3 行文本，最长一行 500 个字符；仅 ASCII 字符", plain)
        self.assertNotIn("alpha", plain)
        empty = summarize(b"", filename="empty.txt", media_type="text/plain", classification="GENERAL", type_known=1)
        self.assertEqual("纯文本（text/plain，.txt）；空文件", empty)

    def test_text_says_what_kind_of_text_it_is_without_quoting_a_line(self):
        """文本的性质（按扩展名是哪种源码、像日志还是像文档）、重复行占比、超长编码串、解码问题。
        审批人据此判断“这是什么东西”，但看不到任何一行内容。"""
        def facts(data, name):
            return structure.facts(transfer(filename=name, size=len(data), media_type="text/plain", classification="GENERAL", type_known=1),
                                   structure.BytesSource(data))
        nature = lambda data, name: [fact for fact in facts(data, name) if "按扩展名" in fact or fact.startswith("像") or fact == "日志文件"]
        self.assertEqual(["按扩展名是 Verilog 源码"], nature(b"module top(input clk);\nendmodule\n", "top.v"))
        self.assertEqual(["日志文件"], nature(b"2026-12-17 info\n", "app.log"))
        self.assertEqual(["按扩展名是 YAML 文件"], nature(b"a: 1\nb: 2\n", "conf.yaml"))
        logs = b"".join(b"2026-12-17 10:00:%02d info ok\n" % index for index in range(30))
        self.assertEqual(["像日志（多数行以时间开头）"], nature(logs, "notes.txt"))
        code = b"".join(b"def f%d():\n    return %d\n" % (index, index) for index in range(30))
        self.assertEqual(["像程序源码或配置文本"], nature(code, "notes.txt"))
        prose = "这是一份说明。\n我们下周开始评审。\n请各位提前阅读材料。\n".encode() * 8
        self.assertEqual(["像文档或说明文字"], nature(prose, "notes.txt"))
        self.assertEqual([], nature(b"too short to tell\n", "notes.txt"))                        # 行数太少，不判断
        self.assertEqual([], nature(b'{"a": 1, "b": 2}\n', "d.json"))                           # JSON、CSV 自己有形状说明
        repeated = facts(b"same line again\n" * 100, "data.txt")
        self.assertIn("约 99% 的行与前面的行重复", repeated)
        self.assertIn("含 3 行超长编码串（可能是编码过的数据或嵌入的文件）", facts((b"A" * 300 + b"\n") * 3 + b"short\n", "blob.txt"))
        gbk = facts("项目说明：下一版发布时间待定。\n".encode("gbk") * 30, "gbk.txt")
        self.assertIn("GBK / GB18030 编码", gbk)                                      # 按 GBK 解码后读：说明编码，汉字数得对
        self.assertTrue(any(fact.startswith("30 行文本") for fact in gbk))
        self.assertFalse(any("无法" in fact for fact in gbk))
        self.assertIn("含无法按 UTF-8 解码的内容（可能是别的编码，或夹带二进制数据）",
                      facts(b"x" * 9000 + b"\n\xff\xfe\xfd\n", "mixed.txt"))        # 开头是 UTF-8、后面夹着别的：如实写明
        self.assertNotIn("与前面的行重复", repeated[:3] + [""] and facts(b"first\nsecond\nthird\n", "x.txt"))   # 行数不够或重复少就不提
        for secret in ("def f0", "return 0", "same line", "info ok", "这是一份说明", "module top", "AAAA"):
            for fact in repeated + facts(code, "notes.txt") + facts(logs, "notes.txt") + facts(prose, "notes.txt") + facts(b"module top(input clk);\nendmodule\n", "top.v"):
                self.assertNotIn(secret, fact)


        text = structure.file_type(transfer(filename="report.pdf", media_type="text/plain", classification="GENERAL", type_known=1, type_conflict=1))
        self.assertEqual("纯文本（text/plain，.pdf，扩展名与内容不符）", text)
        self.assertEqual(structure.file_type(transfer(filename="x.gds")), "GDSII 版图（application/octet-stream，.gds）")
        self.assertLessEqual(len(structure.facts(transfer(media_type="application/zip", classification="GENERAL", type_known=1),
                                                 structure.BytesSource(zip_bytes({f"d{index}/f.txt": "x" for index in range(30)})))), structure.MAX_FACTS)
        self.assertEqual("1.5 KiB", structure.human_size(1536))
        self.assertEqual("512 B", structure.human_size(512))
        self.assertEqual("abcd", structure.clip("ab\ncd"))

    def test_broken_inputs_fall_back_to_the_type_only(self):
        class Exploding(structure.BytesSource):
            def read_at(self, offset, count):
                raise OSError("storage is gone")
        self.assertEqual(["（结构无法解析）"],
                         structure.facts(transfer(media_type="application/pdf"), Exploding(b"%PDF-1.4")))   # 读不了就只报类型
        class Rubbish(structure.BytesSource):
            def read_tail(self, count):
                return b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 65535, 65535, 4294967295, 4294967295, 0)
        facts = structure.facts(transfer(media_type="application/zip", classification="GENERAL", type_known=1), Rubbish(b"PK\x03\x04"))
        self.assertTrue(all("压缩包" in fact or "归档" in fact for fact in facts), facts)


if __name__ == "__main__":
    unittest.main()


class LongLineTests(unittest.TestCase):
    def test_the_nature_of_a_text_with_one_very_long_line_is_judged_quickly(self):
        """像日志、像代码的探测只看行首，编码串按字符集判断：此前拿整行去匹配，一行 16 MiB 的空格要 1.5 秒，
        而且这一步在敏感内容扫描之前（2026-12 的安全审计）。判断结果与之前相同。"""
        def facts(data, name):
            return structure.facts(transfer(filename=name, size=len(data), media_type="text/plain",
                                            classification="GENERAL", type_known=1), structure.BytesSource(data))
        logs = b"".join(b"2026-12-17 10:00:%02d info ok\n" % index for index in range(30))
        started = time.monotonic()
        nature = facts(b" " * (4 * 1024 * 1024) + b"\n" + logs, "notes.txt")      # 结构摘要只读开头 16 MiB：后面的行要落在范围内
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertIn("像日志（多数行以时间开头）", nature)
        self.assertIn("含 3 行超长编码串", "".join(facts((b"/" + b"A" * 199 + b"\n") * 3, "notes.txt")))   # 200 个 base64 字符的行
        self.assertNotIn("超长编码串", "".join(facts((b"A" * 199 + b"!\n") * 3, "notes.txt")))     # 含字符集以外的字符就不算
