"""一份审批通知的内容：与渠道无关，邮件、企业微信、飞书和处理页都用同一份。

通知里只有审批人判断申请要看的证据——申请编号、文件名、申请人、大小、SHA-256、文件类型、结构摘要（structure.py 的
“形状”）、敏感内容检查的结果（sensitive.py）、外发用途、级别、时限——以及处理人的决定与意见。文件的正文、单元格、十六进制转储永远不在这里。
"""
from __future__ import annotations

import re
import time
from typing import Dict, List

from . import approval_workflow, structure

SHA256 = re.compile(r"[0-9a-f]{64}")       # 文件的摘要：64 位十六进制，别的样子不写进通知

SUBJECTS = {
    "pending": "待你审批的外发申请",
    "reminder": "提醒：外发申请仍在等你审批",
    "next_level": "外发申请进入下一级审批",
    "approved": "你的外发申请已批准并放行",
    "rejected": "你的外发申请被驳回",
    "expired": "你的外发申请已过期",
}
DEFAULT_SUBJECT = "外发审批通知"
MAX_LINES = 40            # 一份通知最多这么多行：结构摘要再长也不能把卡片撑爆


def clock(timestamp) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(timestamp))) + " (UTC)" if timestamp else "—"


def build(kind: str, transfer: Dict, detail: Dict) -> Dict:
    """transfer 至少要有 id、filename、uploader、size、created_at；detail 是级别、结构摘要、处理结果等附加信息。"""
    reference = approval_workflow.reference_code(transfer.get("id", ""), transfer.get("created_at") or 0)
    lines: List[str] = []
    if reference:
        lines.append(f"申请编号：{reference}")
    lines += [f"文件名称：{transfer.get('filename', '')}",
              f"申请人：{transfer.get('uploader', '')}",
              f"文件大小：{structure.human_size(transfer.get('size') or 0)}（{transfer.get('size', 0)} 字节）"]
    digest = SHA256.fullmatch(str(transfer.get("sha256") or "").strip().lower())
    if digest:                                  # 审批人据此核对批准的到底是哪一个文件；放行后下载方可逐位比对
        lines.append(f"SHA-256：{digest.group(0)}")
    lines.append(f"文件类型：{detail.get('file_type') or structure.file_type(transfer)}")
    if detail.get("facts"):
        lines.append("文件结构：" + "；".join(detail["facts"]))
    if detail.get("sensitive"):
        # 敏感内容检查的结果：命中了哪类、几处、在第几行（sensitive.py）。命中的文字不在这里。
        lines.append("敏感内容：" + "；".join(detail["sensitive"]))
    lines.append(f"申请时间：{clock(transfer.get('created_at'))}")
    if transfer.get("purpose"):
        lines.append(f"申请说明：{transfer['purpose']}")
    if detail.get("level_name"):
        lines.append(f"当前级别：{detail['level_name']}"
                     + (f"（第 {detail['current_level']}/{detail['level_count']} 级）" if detail.get("level_count") else ""))
    if detail.get("approvers"):
        lines.append("待处理的审批人：" + "、".join(detail["approvers"]))
    if detail.get("comment"):
        lines.append("处理意见：" + str(detail["comment"]))
    if detail.get("actor"):
        lines.append("处理人：" + str(detail["actor"]))
    if detail.get("expires_at"):
        lines.append(f"审批时限：{clock(detail['expires_at'])}，逾期未处理将自动过期")
    return {"kind": kind, "reference": reference, "title": f"{SUBJECTS.get(kind, DEFAULT_SUBJECT)}：{transfer.get('filename', '')}",
            "lines": lines[:MAX_LINES], "decides": kind in approval_workflow.DECISION_KINDS}
