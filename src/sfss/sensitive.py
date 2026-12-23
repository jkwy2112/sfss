"""敏感内容检查：在隔离区里对文本类文件跑一遍内置规则和管理员维护的关键词，只把**结果**告诉审批人。

审批人在飞书 / 企业微信的卡片上判断一份外发申请，看到的是“里面有什么、在第几行”——比如“疑似口令或令牌 2 处
（第 12、40 行）；手机号 37 处；关键词‘某项目代号’ 1 处（第 3 行）”。命中的那段文字任何情况下不出现在通知、
卡片或待办里（与 structure.py 同一条约定）。

为什么不是给审批人看一小段内容：通知经即时通讯平台发到我们控制不了的系统里，内容一发出去就已经在外面，
之后驳回也收不回来；而违规的东西（密钥、个人信息、涉密段落）可能在文件的任何位置，看开头几行判断不了。

内置规则只报“像什么”，不做定论：手机号、邮箱、内网地址这些在正常文件里也常见，是否违规由审批人结合
外发用途判断。管理员的关键词表（项目代号、客户名称这类只有本单位知道的词）在管理台「审批流程」页维护，
保存即生效、不计入配置指纹。
"""
from __future__ import annotations

import codecs
import re
import time
from typing import Dict, Iterable, List, Pattern, Tuple

from .structure import human_size
from .types import text_decoder

MAX_REPORT_LINES = 3                          # 每条规则最多报前几个行号
MAX_KEYWORDS = 200
MIN_KEYWORD_LENGTH = 2                        # 单个字符的关键词几乎处处命中，没有意义
MAX_KEYWORD_LENGTH = 64
SCAN_BYTES = 8 * 1024 * 1024                  # 只检查文件开头的这么多字节；超过时如实说明
MAX_SCAN_LINE = 4096                         # 每一行只把开头这么多字符交给规则；更长的行只检查开头，并如实说明
SCAN_SECONDS = 5.0                           # 一次扫描的时间上限：超了就停并如实说明（规则本身都是线性时间的，这是兜底）

# 未加引号的值：至少含一个数字，排除 os.environ.get 这类路径和普通单词。
# 各个量词都有上限：一个 100 KB 的“值”和一个 12 个字符的值一样只算一次命中，而正则的回溯是有界的——
# 此前不设上限，一行很长的连续字符就能让匹配按平方级耗时，审批人每打开一次申请就丢一个核心线程（2026-12 的安全审计）。
_UNQUOTED_VALUE = r"(?=[A-Za-z0-9+/_\-=]{0,63}?[0-9])[A-Za-z0-9+/_\-=]{12,256}"
BUILTIN: Tuple[Tuple[str, str, Pattern], ...] = (
    ("private_key", "私钥或证书",
     re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*?(?:PRIVATE KEY|CERTIFICATE)-----")),
    ("cloud_key", "云端访问密钥",
     re.compile(r"(?<![A-Za-z0-9])(?:(?:AKIA|ASIA)[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|"
                r"xox[baprs]-[A-Za-z0-9-]{10,})")),
    ("token", "口令或令牌",
     re.compile(r"(?i)(?<![A-Za-z0-9])(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key|"
                r"private[_-]?key|client[_-]?secret)\b\s*[:=]\s*(?:['\"][A-Za-z0-9+/_\-=!@#$%^&*]{8,4096}+['\"]|" + _UNQUOTED_VALUE + r")")),
    ("jwt", "网络令牌",
     re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,4096}+\.[A-Za-z0-9_-]{8,4096}+\.[A-Za-z0-9_-]{8,4096}")),
    ("id_card", "身份证号",
     re.compile(r"(?<![0-9A-Za-z])[1-9][0-9]{5}(?:18|19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx](?![0-9A-Za-z])")),
    ("phone", "手机号",
     re.compile(r"(?<![0-9A-Za-z])1[3-9][0-9]{9}(?![0-9A-Za-z])")),
    ("email", "电子邮箱地址",
     # 本地部分只能从一段连续字符的开头起匹配（前面的回头看）：否则每个位置都要把后面整段重新扫一遍，
     # 一行没有 @ 的长字符就是平方级耗时；能匹配到的内容与不限制时完全一样。
     re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])+)+")),
    ("intranet", "内网地址",
     re.compile(r"(?<![0-9.])(?:10(?:\.[0-9]{1,3}){3}|172\.(?:1[6-9]|2[0-9]|3[01])(?:\.[0-9]{1,3}){2}|"
                r"192\.168(?:\.[0-9]{1,3}){2})(?![0-9.])")),
    ("classification", "密级或保密标识",
     re.compile(r"绝密|机密|商密|秘密级|内部资料|仅供内部|不得外传|Confidential|Top[\s\-]?Secret|Classified|Proprietary|"
                r"Internal\s+use\s+only", re.IGNORECASE)),
)

KEY = "sensitive_keywords"


class KeywordError(ValueError):
    """关键词表不合法；message 里带上是哪一项、为什么。"""


def builtin_rules() -> List[Dict[str, str]]:
    """内置规则的标识与名称，给管理台显示用（说明卡片上的“敏感内容”是按什么查的）。"""
    return [{"key": key, "label": label} for key, label, _pattern in BUILTIN]


def normalize_keywords(words) -> List[str]:
    """校验并规范化管理员提交的关键词表：去空白、去重；任何一项不合法都整体拒绝并说明原因。"""
    if words is None:
        return []
    if isinstance(words, (str, bytes)) or not isinstance(words, (list, tuple)):
        raise KeywordError("关键词表必须是一个列表")
    if len(words) > MAX_KEYWORDS:
        raise KeywordError(f"关键词最多 {MAX_KEYWORDS} 个")
    result: List[str] = []
    seen = set()
    for word in words:
        if not isinstance(word, str):
            raise KeywordError("每个关键词都必须是文字")
        term = " ".join(word.split())                 # 内部的连续空白压成一个空格；换行、制表符随之消失
        if not term:
            continue
        if len(term) < MIN_KEYWORD_LENGTH:
            raise KeywordError(f"关键词“{term}”太短：至少 {MIN_KEYWORD_LENGTH} 个字符，单个字符几乎处处命中")
        if len(term) > MAX_KEYWORD_LENGTH:
            raise KeywordError(f"关键词太长：最多 {MAX_KEYWORD_LENGTH} 个字符")
        if any(ord(character) < 32 or ord(character) == 127 for character in term):
            raise KeywordError("关键词里不能有控制字符")
        if term.lower() not in seen:                  # 去重不分大小写（匹配时本来就不分），留先出现的写法
            seen.add(term.lower())
            result.append(term)
    return result


def compile_keywords(words: Iterable[str]) -> List[Tuple[str, Pattern]]:
    """关键词 → (显示名, 匹配器)。只按字面匹配，不是正则；拉丁字母不分大小写，中日韩文字按原样匹配。

    关键词的两端如果是英文字母或数字，那一侧要求是个完整的词：orion-7 不会命中 orion-70，短一些的英文词
    （比如 ic）也不会在 notice、specific 这样的单词里处处命中。两端是汉字或符号时没有这个限制，“客户甲”可以出现在句子中间。
    """
    compiled = []
    for term in normalize_keywords(list(words or [])):
        edge = lambda character: character.isascii() and character.isalnum()
        pattern = (r"(?<![A-Za-z0-9])" if edge(term[0]) else "") + re.escape(term) + (r"(?![A-Za-z0-9])" if edge(term[-1]) else "")
        compiled.append((f"关键词“{term}”", re.compile(pattern, re.IGNORECASE)))
    return compiled


def scan(source, keywords=()) -> Dict:
    """对文本类文件的开头（SCAN_BYTES 以内）逐行检查。

    返回 {"hits": [{"label", "count", "lines": [行号…]}], "truncated": bool, "keywords": 关键词个数}，按规则顺序排列，
    没命中的规则不出现。结果里只有规则的名称、次数和行号——没有命中处的文字。
    """
    # 先内置规则、后管理员关键词，各自按定义顺序；facts() 也按这个顺序报
    rules: List[Tuple[str, Pattern]] = [(label, pattern) for _key, label, pattern in BUILTIN] + compile_keywords(keywords)
    hits: Dict[str, Dict] = {}

    def check(line: str, number: int) -> None:
        for label, pattern in rules:
            found = len(pattern.findall(line))
            if not found:
                continue
            hit = hits.setdefault(label, {"label": label, "count": 0, "lines": [], "elsewhere": False})
            hit["count"] += found
            if number in hit["lines"]:
                continue                                 # 同一行里再命中：行号已经报过了
            if len(hit["lines"]) < MAX_REPORT_LINES:
                hit["lines"].append(number)
            else:
                hit["elsewhere"] = True                  # 前几个行号之外的行也有：报“等”

    size = int(getattr(source, "size", 0) or 0)
    limit = min(size, SCAN_BYTES)
    decoder, _encoding = text_decoder(source.read_head(8192))      # 与结构摘要同一个判断：UTF-8，或者 GBK / GB18030
    carry, number = "", 0
    long_lines, stopped = 0, ""
    deadline = time.monotonic() + SCAN_SECONDS

    def feed(part: str, index: int) -> None:
        nonlocal long_lines
        if len(part) > MAX_SCAN_LINE:                # 异常地长的行：只查开头，记下来如实说明
            long_lines += 1; part = part[:MAX_SCAN_LINE]
        check(part, index)

    for chunk in source.stream(limit):
        parts = (carry + decoder.decode(chunk)).split("\n")
        carry = parts.pop()
        for part in parts:
            number += 1
            feed(part, number)
        if time.monotonic() > deadline:              # 兜底：规则已经是线性时间的，正常文件用不到
            stopped = "time"; carry = ""; break
    tail = carry + decoder.decode(b"", final=True)
    if tail:
        feed(tail, number + 1)
    return {"hits": [hits[label] for label, _pattern in rules if label in hits],
            "truncated": size > SCAN_BYTES, "limit": human_size(limit),      # 检查了多大范围：说明里如实写
            "long_lines": long_lines, "stopped": stopped,
            "keywords": len(rules) - len(BUILTIN)}


def facts(result: Dict) -> List[str]:
    """把检查结果写成给审批人看的短句。没有命中时也写一句，说明检查过、未命中——这只说明没撞上规则，不等于内容安全。"""
    lines = []
    for hit in result.get("hits") or []:
        where = ""
        if hit["lines"]:
            where = "（第 " + "、".join(str(number) for number in hit["lines"]) + " 行" + ("等" if hit.get("elsewhere") else "") + "）"
        lines.append(f"{hit['label']} {hit['count']} 处{where}")
    if not lines:
        checked = "内置规则" + (f"和 {result['keywords']} 个管理员关键词" if result.get("keywords") else "")
        lines.append(f"未命中{checked}（只说明没撞上规则，不等于内容安全）")
    if result.get("truncated"):
        lines.append(f"只检查了文件开头的 {result.get('limit')}")
    if result.get("long_lines"):
        lines.append(f"有 {result['long_lines']} 行超过 {human_size(MAX_SCAN_LINE)}，这些行只检查了开头部分")
    if result.get("stopped") == "time":
        lines.append("敏感内容检查没有做完（文件行数极多或行极长）")
    return lines
