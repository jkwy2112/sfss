"""内容类型判定：按文件开头的字节判断是签名格式、文本，还是未知的二进制。

文本先按 UTF-8 判断，其次按 GBK / GB18030（Windows 工具导出的文件常见）。后一条路是给二进制数据设了关卡的：
类型未知的文件默认隔离，把二进制误认成文本就等于放行。
"""
import random
import unittest

from sfss import types


def gbk(text):
    return text.encode("gbk")


class TextEncodingTests(unittest.TestCase):
    def test_utf8_comes_first_and_a_character_cut_at_the_end_is_not_binary(self):
        self.assertEqual("utf-8", types.text_encoding("报表：已放行。\n".encode()))
        self.assertEqual("utf-8", types.text_encoding(b"plain ascii"))
        emoji = "报表 🙂 请查收\n".encode()
        for cut in (1, 2, 3):
            self.assertEqual("utf-8", types.text_encoding(emoji * 10 + emoji[:len(emoji) - cut]), cut)
        self.assertEqual("utf-8", types.detect_content("说明\n".encode()).encoding)

    def test_gbk_text_is_recognized_in_its_own_encoding(self):
        samples = {
            "纯中文": gbk("项目说明：下一版发布时间待定，请尽快评审。\n") * 60,
            "中英混排": b"".join(gbk(f"设计说明 design note 第{index}章：时序约束需要复核，请确认后回复。\n") for index in range(80)),
            "多数 ASCII 的日志": b"".join(b"x" * 500 + gbk("错误：连接超时") + b"\n" for _ in range(40)),
            "全角符号": gbk("，。、；：？！（）《》【】") * 50,
        }
        for name, data in samples.items():
            with self.subTest(sample=name):
                self.assertEqual("gb18030", types.text_encoding(data[:8192]))
                detected = types.detect_content(data[:8192])
                self.assertEqual(("text/plain", ".txt", True, "gb18030"),
                                 (detected.media_type, detected.extension, detected.known, detected.encoding))
        self.assertEqual("gb18030", types.text_encoding(gbk("中")))                              # 只有一个汉字
        cut = gbk("项目说明：下一版发布时间待定。")[:19]                                             # 结尾截断了半个字
        self.assertEqual("gb18030", types.text_encoding(cut))
        self.assertEqual("gb18030", types.text_encoding(b"\xb0\xa1"))                            # GB2312 的“啊”：不是合法的 UTF-8

    def test_binary_is_not_mistaken_for_gbk_text(self):
        generator = random.Random(7)
        without_forbidden_bytes = bytes(byte for byte in generator.randbytes(40000) if byte not in (0x00, 0x80, 0xFF))[:8192]
        crafted = b"".join(bytes([lead, 0x40 + lead % 60]) for lead in range(0x81, 0xF0)) * 20     # 合法的双字节序列，落在专用区
        four_byte = b"".join(bytes([0x81 + index % 100, 0x30 + index % 10, 0x81 + index % 90, 0x30 + (index + 3) % 10])
                             for index in range(3000))
        for name, data in {"空": b"", "含空字节": b"text\x00with nul", "非法字节": b"abc\xff\xfe",
                           "随机字节": without_forbidden_bytes, "专用区为主": crafted, "四字节序列为主": four_byte,
                           "带 BOM 的 UTF-16": "说明\n".encode("utf-16")}.items():
            with self.subTest(sample=name):
                self.assertIsNone(types.text_encoding(data), name)
        detected = types.detect_content(without_forbidden_bytes)
        self.assertEqual(("application/octet-stream", False, ""), (detected.media_type, detected.known, detected.encoding))

    def test_signatures_still_win_over_text_detection(self):
        self.assertEqual(("application/zip", ""), (types.detect_content(b"PK\x03\x04" + b"x" * 9000).media_type,
                                                 types.detect_content(b"PK\x03\x04" + b"x" * 9000).encoding))

    def test_the_decoder_for_reading_follows_the_detected_encoding(self):
        decoder, encoding = types.text_decoder(gbk("项目说明\n"))
        self.assertEqual(("gb18030", "项目说明\n"), (encoding, decoder.decode(gbk("项目说明\n"))))
        first = decoder.decode(gbk("中")[:1])                                                      # 一个字符被分块切开
        self.assertEqual(("", "中"), (first, decoder.decode(gbk("中")[1:])))
        fallback, encoding = types.text_decoder(b"\xff\xfe\xfd")                                  # 判断不出：按 UTF-8，解不了的换成替换字符
        self.assertEqual(("utf-8", "\ufffd"), (encoding, fallback.decode(b"\xff")))
        self.assertEqual(("UTF-8", "GBK / GB18030"), (types.ENCODING_LABELS["utf-8"], types.ENCODING_LABELS["gb18030"]))


if __name__ == "__main__":
    unittest.main()
