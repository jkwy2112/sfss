"""敏感内容检查：审批人在通知里看到的“敏感内容”一行——命中了哪一类、几处、在第几行。

守住的是边界：
- 只报类别、次数、行号；命中的那段文字任何情况下不出现在结果里；
- 内置规则该命中的命中，常见的不该命中的不误报（os.environ.get、路径、secretary）；
- 管理员的关键词只按字面匹配，英文不分大小写；不合法的关键词整体拒绝并说明原因；
- 结果要让人知道检查了多大范围，没命中时也不能读成“内容安全”。
"""
import time
import unittest
from unittest.mock import patch

from sfss import sensitive
from sfss.structure import BytesSource


def scan(text, keywords=()):
    """text 是 UTF-8 字符串，也可以直接给字节（其它编码的样本）。"""
    return sensitive.scan(BytesSource(text if isinstance(text, bytes) else text.encode("utf-8")), list(keywords))


def facts(text, keywords=()):
    return sensitive.facts(scan(text, keywords))


class BuiltinRuleTests(unittest.TestCase):
    def test_each_rule_reports_count_and_lines_without_the_matched_text(self):
        samples = {
            "private_key": ("-----BEGIN RSA PRIVATE KEY-----", "私钥或证书"),
            "cloud_key": ("aws: AKIAIOSFODNN7EXAMPLE", "云端访问密钥"),
            "token": ('db_password = "Xk9!mQ2vP7zL4wR8"', "口令或令牌"),
            "jwt": ("auth=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop", "网络令牌"),
            "id_card": ("证件 11010119900307777X 后补位", "身份证号"),
            "phone": ("联系 13812345678 请回电", "手机号"),
            "email": ("写信到 someone@example.com", "电子邮箱地址"),
            "intranet": ("跳到 192.168.5.20:8443", "内网地址"),
            "classification": ("本页标注为绝密，不得扩散", "密级或保密标识"),
        }
        for key, (line, label) in samples.items():
            with self.subTest(rule=key):
                result = scan("第一行是普通文字\n" + line + "\n")
                self.assertEqual([(label, 1, [2])], [(hit["label"], hit["count"], hit["lines"]) for hit in result["hits"]])
                rendered = str(result) + "".join(sensitive.facts(result))
                for secret in ("AKIAIOSFODNN7EXAMPLE", "Xk9!mQ2vP7zL4wR8", "eyJhbGci", "11010119900307777X",
                               "13812345678", "someone@example.com", "192.168.5.20"):
                    self.assertNotIn(secret, rendered)

    def test_common_lookalikes_do_not_raise_false_alarms(self):
        text = "\n".join([
            "token = os.environ.get(\"TOKEN\")",            # 取值的表达式，不是令牌本身
            'password_file = "/etc/sfss/credentials"',     # 指向口令文件的路径
            "secretary = 张三",                             # 以 secret 开头的普通单词
            "api_keys: see docs",                           # 没有值
            "release 2026-12-17 10:00:00 id 1797439081023",  # 毫秒时间戳不是手机号
            "version 1.2.3 build 138",                      # 太短
            "internal review scheduled",                    # 单词 internal 不是密级标识
            "这是一次秘密会晤",                              # 普通词“秘密”不算密级（秘密级才算）
            "call 0138123456789 please",                    # 前面还有数字，不是独立的 11 位
        ]) + "\n"
        self.assertEqual([], scan(text)["hits"])
        self.assertEqual(["未命中内置规则（只说明没撞上规则，不等于内容安全）"], facts(text))

    def test_counts_lines_and_marks_where_more_occurrences_exist(self):
        text = "手机号 13812345678，再一个 13912345678\n\n13812345678\n13912345678\n13712345678\n13812345678\n"
        hit = scan(text)["hits"][0]
        self.assertEqual(("手机号", 6, [1, 3, 4]), (hit["label"], hit["count"], hit["lines"]))    # 最多报前三个行号
        self.assertEqual("手机号 6 处（第 1、3、4 行等）", facts(text)[0])
        together = "机密 机密\n机密\n"
        self.assertEqual("密级或保密标识 3 处（第 1、2 行）", facts(together)[0])                 # 每一处都在报出的行上：不加“等”

    def test_secret_marks_on_one_line_count_each_occurrence(self):
        self.assertEqual("密级或保密标识 2 处（第 1 行）", facts("绝密，不得外传\n")[0])

    def test_only_the_head_of_a_large_file_is_checked_and_the_result_says_so(self):
        text = ("x" * 40 + "\n") * 4 + "13812345678\n"                                          # 命中在 64 字节之外
        with patch.object(sensitive, "SCAN_BYTES", 64):
            result = scan(text)
        self.assertEqual(([], True), (result["hits"], result["truncated"]))
        self.assertEqual(["未命中内置规则（只说明没撞上规则，不等于内容安全）", "只检查了文件开头的 64 B"], sensitive.facts(result))
        only = scan("13812345678\n")["hits"][0]
        self.assertEqual(("手机号", 1, [1], False), (only["label"], only["count"], only["lines"], only["elsewhere"]))
        self.assertNotIn("只检查了", "".join(sensitive.facts(scan("13812345678\n"))))             # 整个文件都查过了就不提范围

    def test_builtin_rules_are_listed_for_the_console(self):
        rules = sensitive.builtin_rules()
        self.assertEqual([key for key, _label, _pattern in sensitive.BUILTIN], [rule["key"] for rule in rules])
        self.assertTrue(all(rule["label"] for rule in rules))


class KeywordTests(unittest.TestCase):
    def test_keywords_match_literally_ignoring_case_for_latin_letters(self):
        text = "Project ORION-7 review\n客户甲的订单\nfile a.b(c).txt\norion-70 is different\n"
        result = scan(text, ["orion-7", "客户甲", "a.b(c)"])
        self.assertEqual([("关键词“orion-7”", 1, [1]), ("关键词“客户甲”", 1, [2]), ("关键词“a.b(c)”", 1, [3])],
                         [(hit["label"], hit["count"], hit["lines"]) for hit in result["hits"]])
        self.assertNotIn("ORION", str(result["hits"]))
        self.assertNotIn("orion-70", "".join(sensitive.facts(result)))                           # 字面匹配：orion-7 不会命中 orion-70

    def test_keywords_come_after_the_builtin_rules_and_no_hit_names_them(self):
        self.assertEqual("未命中内置规则和 2 个管理员关键词（只说明没撞上规则，不等于内容安全）", facts("nothing here\n", ["alpha", "beta"])[0])
        self.assertEqual(["手机号 1 处（第 1 行）", "关键词“或问” 1 处（第 1 行）"],
                         facts("或问 13812345678\n", ["或问"])[:2])

    def test_latin_keywords_match_only_as_whole_words_but_chinese_anywhere(self):
        text = "notice the ic design\nIC-12 流片\n客户甲确认过设计\n未经客户甲方确认\n"
        hits = {hit["label"]: (hit["count"], hit["lines"]) for hit in scan(text, ["ic", "IC-12", "客户甲"])["hits"]}
        self.assertEqual((2, [1, 2]), hits["关键词“ic”"])                  # 只算独立的单词 ic：notice、design 里的不算
        self.assertEqual((1, [2]), hits["关键词“IC-12”"])
        self.assertEqual((2, [3, 4]), hits["关键词“客户甲”"])            # 汉字结尾的关键词可以出现在更长的词里

    def test_the_ellipsis_mark_means_there_really_are_more_lines(self):
        scattered = scan("13812345678\n13812345678\n13812345678\n13812345678\n")["hits"][0]
        self.assertEqual((4, [1, 2, 3], True), (scattered["count"], scattered["lines"], scattered["elsewhere"]))
        same_lines = scan("13812345678 13812345678\n13812345678\n")["hits"][0]
        self.assertEqual((3, [1, 2], False), (same_lines["count"], same_lines["lines"], same_lines["elsewhere"]))

    def test_invalid_keyword_lists_are_rejected_as_a_whole_with_the_reason(self):
        for words, reason in ((["a"], "太短"), (["x" * 65], "太长"), (["ab\x00cd"], "不能有控制字符"), ("abc", "列表"),
                              ([123], "必须是文字"), ([f"k{i}" for i in range(201)], "最多 200 个"), (["   "], None)):
            with self.subTest(words=words if not isinstance(words, str) else words):
                if reason is None:
                    self.assertEqual([], sensitive.normalize_keywords(words))                # 全是空白：得到空表
                    continue
                with self.assertRaisesRegex(sensitive.KeywordError, reason):
                    sensitive.normalize_keywords(words)

    def test_keyword_list_is_trimmed_and_deduplicated(self):
        self.assertEqual(["项目 代号", "alpha", "beta"], sensitive.normalize_keywords(["  项目   代号 ", "alpha", "beta", "alpha"]))
        self.assertEqual(["Alpha"], sensitive.normalize_keywords(["Alpha", "ALPHA"]))              # 去重不分大小写，留先出现的写法
        self.assertEqual(["ab cd"], sensitive.normalize_keywords(["ab\n cd"]))                     # 中间的换行、制表符压成一个空格


class OtherEncodingsTests(unittest.TestCase):
    def test_gbk_encoded_text_is_decoded_before_scanning(self):
        """Windows 工具导出的文本常是 GBK：按它的编码解码后再检查，与结构摘要用的是同一个判断。"""
        text = "联系人：张工，手机 13812345678\n项目代号 Orion-7\n".encode("gbk")
        self.assertEqual(["手机号 1 处（第 1 行）", "关键词“orion-7” 1 处（第 2 行）"],
                         sensitive.facts(scan(text, ["orion-7"])))
        self.assertNotIn("13812345678", "".join(sensitive.facts(scan(text))))


class ContentNeverLeavesTests(unittest.TestCase):
    def test_nothing_from_the_file_reaches_the_result_even_when_it_matches_a_keyword(self):
        secret = "Zebra-Constant-9931"
        result = scan(f"codename {secret}\npassword = 'Ab12CD34EF56'\n", [secret])
        rendered = str(result) + "".join(sensitive.facts(result))
        self.assertIn("关键词“Zebra-Constant-9931”", rendered)          # 管理员自己填的词可以出现
        self.assertNotIn("Ab12CD34EF56", rendered)                       # 文件里的内容不行


if __name__ == "__main__":
    unittest.main()


class LongLineTests(unittest.TestCase):
    def test_long_lines_cost_bounded_time_and_the_result_says_so(self):
        """一行很长的连续字符曾让匹配按平方级耗时：实测修复前一行 100 KB 要 3 到 6 秒（单行 8 MiB 是小时级），
        审批人每打开一次申请就丢一个核心线程（2026-12 的安全审计）。现在每行只把开头 4 KiB 交给规则、量词都有上限，
        并在结果里如实说明；规则该命中的照旧命中。"""
        crafted = {"连续字符": b"A" * 100_000, "等号里夹关键字": (b"password=" + b"=" * 20) * 4500,
                   "eyJ 重复": b"eyJ" * 33_000, "关键字后面的长串": b"password=" + b"A" * 100_000}
        for label, line in crafted.items():
            with self.subTest(line=label):
                started = time.monotonic()
                result = scan(line + b"\npassword=abcdefghijklmnop1234\nuser@example.com\n")
                self.assertLess(time.monotonic() - started, 0.5)
                self.assertEqual(1, result["long_lines"])
                self.assertEqual(["口令或令牌", "电子邮箱地址"], [hit["label"] for hit in result["hits"]])
                self.assertIn("有 1 行超过 4.0 KiB，这些行只检查了开头部分", "".join(sensitive.facts(result)))
        self.assertEqual((0, 1), (scan(b"A" * 4096)["long_lines"], scan(b"A" * 4097)["long_lines"]))
        # 邮箱的本地部分只从一段连续字符的开头起匹配：能匹配到的与之前一样
        self.assertEqual(3, scan("a.b+c@example.com x=y@z.io <john@sub.example.org>\n")["hits"][0]["count"])
