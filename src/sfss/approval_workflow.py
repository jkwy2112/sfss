"""平台内多级审批：独立于企业微信，只用于外发（红区 → 绿区）。

- 流程定义存在数据库里，由管理台配置：有序的级别，每级指定审批人，逐级审批；同级有多人时任一人处理即通过。
- 每次外发申请在发起时保存一份流程快照，之后修改流程不影响进行中的申请。
- 审批历史逐条留痕；驳回后申请人可以修改文件重新提交，新旧申请的关联记在 outbound_links。
- 通知有两种：页面待办（按当前级别的审批人查询），以及邮件（approval_notifications 排队，由维护任务发送）。

这里只有数据与规则；外发状态机的推进（放行、过期等）仍由 service.Outbound… 完成。
"""
from __future__ import annotations

import json
import re
import secrets
import time
from typing import Dict, List, Optional, Tuple

from .auth import valid_username

PROVIDER = "workflow"
MAX_LEVELS = 10
MAX_APPROVERS_PER_LEVEL = 20
MAX_LEVEL_NAMES = 50                # 可自定义的级别名称的上限
MAX_LEVEL_NAME_LENGTH = 32
MAX_MINUTES = 60 * 24 * 30
# 邮件重试的退避：失败后按 1、2、4… 分钟延后，最多六次；之后不再尝试，错误留在记录里供管理员查看。
MAX_DELIVERY_ATTEMPTS = 6
NEVER = 2147483647

EMAIL_DEFAULTS = {"notify": False, "host": "", "port": 587, "security": "starttls",
                  "username": "", "sender": "", "portal_url": ""}
# 审批通知的渠道。邮件由核心自己经企业邮件服务器发；企业微信与飞书经审批连接器转发（连接器只外连 IM 平台，
# 不监听公网端口，见 docs/APPROVAL_CONNECTOR.md）。decision_url 是连接器“处理页”的公网地址：邮件里的处理链接
# 指向它，审批人在浏览器里点开就能批准或驳回，不必进得了门户。
CHANNELS = ("wecom", "feishu", "email")
CHANNEL_DEFAULTS = {"wecom": False, "feishu": False, "decision_url": ""}
AUTO_CHANNEL_ORDER = ("wecom", "feishu", "email")      # 账号没有指定方式时，按这个顺序挑第一个用得上的渠道
BINDING_TTL_SECONDS = 600                              # IM 账号绑定码的有效期
BINDING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # 去掉了 0/O、1/I 这些容易看错的字符
HTTPS_URL = re.compile(r"https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?")
IM_ADDRESS = re.compile(r"[A-Za-z0-9_@.-]{1,128}")      # 企业微信 userid / 飞书 open_id 的字符集
DECISION_KINDS = ("pending", "reminder")               # 这两类通知带一次性决定令牌，收到的人可以直接批准或驳回

# 审批入口：哪些区域门户可以处理审批（“待我审批”、证据与审批决定）。参照网闸“批定网审核”的做法——审批在指定的
# 一侧做，不在每个门户都开着（2026-12-17 定）：只有外发文件放行后落地的那一侧（具备 outbound_download 的数据区，
# 默认注册表里是绿区）可以作为入口，默认开着；提交外发的一侧（默认红区）永远不是入口，管理台里没有打开它的开关——
# 在不可信的一侧做审批，等于把放行权交到申请方手里。入口随区域注册表走（zones.py），不写死名单。即时通讯（企业微信 /
# 飞书）与处理页不在这里管，它们随通知渠道开启。设置存在 system_config 的一个不封存的键里（Settings.UNSEALED_KEYS）：
# 管理台关掉或重新打开落地侧的门户，立即生效、不需要停机，对进行中的申请也生效——它管的是谁能进来处理，不是申请
# 本身的规则。判定只在 portal_allowed() 一处：待办列表、证据、审批决定和 /v1/me 的审批人标志都经过它。
PORTALS_KEY = "approval_portals"
# 靠一次性绑定码对上人的 IM 渠道：只有企业微信——它的智能机器人只能按 userid 发消息，没有按邮箱找人的接口。
# 飞书按账号邮箱定位（approval_notify.channel_for），不签发绑定码。
BINDING_CHANNELS = ("wecom",)


def reference_code(transfer_id: str, created_at: int = 0) -> str:
    """申请的短编号，如 SFSS-20261214-A1B2C3D4E5F6：日期取申请创建日（UTC），后 12 位取申请 UUID 的前 12 个十六进制位。

    不新增存储：每次上传的申请都有新的 UUID，所以编号也随之唯一；通知、审批意见和审计里用它指代一份申请，
    比完整的 UUID 好读、好引用。
    """
    if not transfer_id:
        return ""
    clean = re.sub(r"[^A-Fa-f0-9]", "", str(transfer_id))[:12].upper() or "0" * 12
    stamp = time.strftime("%Y%m%d", time.gmtime(int(created_at))) if created_at else "00000000"
    return f"SFSS-{stamp}-{clean}"


def level_names(store) -> List[str]:
    """可自定义的级别名称，按添加顺序。管理台配置流程时各级别从这里选，不再手写。"""
    return [row["name"] for row in store.all("SELECT name FROM approval_level_names ORDER BY rowid")]


def definition(store, registry) -> Dict:
    """当前配置的流程（给管理台显示与校验用）。没有配置过时返回一份停用的空流程。

    registry 是区域注册表：审批入口（portals）按它里面的数据区列出，显示名称由调用方按区域目录补。"""
    row = store.one("SELECT * FROM approval_workflows WHERE id=1")
    levels = []
    for level in store.all("SELECT id, level_order, name FROM approval_levels WHERE workflow_id=1 ORDER BY level_order"):
        approvers = [item["username"] for item in store.all(
            "SELECT username FROM approval_level_approvers WHERE level_id=? ORDER BY username", (level["id"],))]
        levels.append({"order": level["level_order"], "name": level["name"], "approvers": approvers})
    result = {"enabled": False, "name": "", "remind_after_minutes": 0, "remind_repeat_minutes": 0,
              "levels": levels, "level_names": level_names(store),
              "email": dict(EMAIL_DEFAULTS), "channels": dict(CHANNEL_DEFAULTS),
              "portals": portals(store, registry),
              "portals_closed": closed_portal_ids(registry),
              "updated_at": 0, "updated_by": "system"}
    if row:
        result.update({"enabled": bool(row["enabled"]), "name": row["name"],
                       "remind_after_minutes": row["remind_after_minutes"],
                       "remind_repeat_minutes": row["remind_repeat_minutes"],
                       "email": {"notify": bool(row["email_notify"]), "host": row["smtp_host"], "port": row["smtp_port"],
                                 "security": row["smtp_security"], "username": row["smtp_username"],
                                 "sender": row["smtp_sender"], "portal_url": row["portal_url"]},
                       "channels": {"wecom": bool(row["wecom_notify"]), "feishu": bool(row["feishu_notify"]),
                                    "decision_url": row["decision_url"]},
                       "updated_at": row["updated_at"], "updated_by": row["updated_by"]})
    return result


def portal_ids(registry) -> List[str]:
    """可以作为审批入口的区域门户：外发文件放行后落地的那一侧（具备 outbound_download 的数据区），按声明顺序。
    提交外发的一侧不在其中——它永远不是入口；管理面也不是门户（它只读申请，另有关口）。"""
    return [zone.id for zone in registry.zones if zone.is_data and "outbound_download" in zone.capabilities]


def closed_portal_ids(registry) -> List[str]:
    """永远不能处理审批的区域门户：其余的数据区，也就是提交外发的那一侧。管理台把它们显示为“不允许”，没有开关。"""
    return [zone.id for zone in registry.zones if zone.is_data and "outbound_download" not in zone.capabilities]


def default_portals(registry) -> Dict[str, bool]:
    """没设置过时的审批入口：落地的那一侧开着。"""
    return {zone_id: True for zone_id in portal_ids(registry)}


def portals(store, registry) -> Dict[str, bool]:
    """哪些区域门户可以处理审批。没有设置过、存的内容坏了、或注册表后来加了区域时，缺的那几项用默认值。"""
    result = default_portals(registry)
    try:
        raw = json.loads(store.get_config(PORTALS_KEY, ""))
    except ValueError:
        raw = None
    if isinstance(raw, dict):
        for zone_id in result:
            if isinstance(raw.get(zone_id), bool):
                result[zone_id] = raw[zone_id]
    return result


def portal_allowed(store, zone_id: str, registry) -> bool:
    """这个请求所在的区域能不能处理审批。区域门户里只有落地的那一侧可以是入口（按设置开关，默认开）；提交外发的一侧
    永远不可以。其它来路——管理面、审批连接器的回传、不经网关的开发模式——不是区域门户，不受这项设置限制（它们各自
    另有关口）。"""
    if not registry.is_data(zone_id):
        return True
    return zone_id in portal_ids(registry) and portals(store, registry)[zone_id]


def portal_statement(switches: Dict[str, bool], now: int, actor: str) -> Tuple:
    """审批入口随流程定义在同一次带审计的事务里写入：要么整个定义连同入口一起保存，要么都不保存。"""
    return ("INSERT INTO system_config(key,value,updated_at,updated_by) VALUES(?,?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at,updated_by=excluded.updated_by",
            (PORTALS_KEY, json.dumps({zone_id: bool(switches[zone_id]) for zone_id in switches}, sort_keys=True), now, actor))


def validate_portals(raw, registry) -> Dict[str, bool]:
    """管理台提交的审批入口：给出了就必须为每个可以作为入口的门户给出一个布尔开关；提交外发的一侧不在其中，给了就拒绝。"""
    ids = portal_ids(registry)
    unknown = sorted(str(zone_id) for zone_id in set(raw) - set(ids)) if isinstance(raw, dict) else []
    if unknown:                                    # 先说最具体的原因：提交了不允许处理审批的那一侧
        refused = [zone_id for zone_id in unknown if zone_id in closed_portal_ids(registry)]
        if refused:
            raise WorkflowError([f"提交外发的一侧不允许处理审批：{'、'.join(refused)}"])
        raise WorkflowError([f"审批入口里有不是区域门户的项：{'、'.join(unknown)}"])
    if not isinstance(raw, dict) or any(not isinstance(raw.get(zone_id), bool) for zone_id in ids):
        raise WorkflowError([f"审批入口必须为每个可以处理审批的门户给出开关：{'、'.join(ids)}"])
    return {zone_id: raw[zone_id] for zone_id in ids}


class WorkflowError(ValueError):
    def __init__(self, errors: List[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


def _text(value, label, limit, errors, *, required=False, default=""):
    text = str(value if value is not None else "").strip()
    if any(ord(character) < 32 or ord(character) == 127 for character in text):
        errors.append(f"{label}不能包含控制字符")
        return default
    if len(text) > limit:
        errors.append(f"{label}最多 {limit} 个字符")
        return default
    if required and not text:
        errors.append(f"必须填写{label}")
    return text or default


def _integer(value, label, low, high, errors, *, default=0):
    if value is None or value == "":
        return default
    try:
        number = int(value)
    except (TypeError, ValueError):
        errors.append(f"{label}必须是整数")
        return default
    if not low <= number <= high:
        errors.append(f"{label}必须在 {low} 到 {high} 之间")
        return default
    return number


def validate(data: Dict, registry) -> Dict:
    """校验并规范化管理台提交的流程；任何一项不合法都整体拒绝（WorkflowError，带全部原因）。"""
    data = data if isinstance(data, dict) else {}
    errors: List[str] = []
    enabled = bool(data.get("enabled"))
    name = _text(data.get("name"), "流程名称", 64, errors)
    remind_after = _integer(data.get("remind_after_minutes"), "提醒时间（分钟）", 0, MAX_MINUTES, errors)
    remind_repeat = _integer(data.get("remind_repeat_minutes"), "重复提醒间隔（分钟）", 0, MAX_MINUTES, errors)
    if remind_repeat and not remind_after:
        errors.append("设置了重复提醒间隔就必须设置提醒时间")

    # 级别名称：管理台维护的一份可自定义的列表，各级别从这里选。没有给出列表（旧的调用方）时，以各级别
    # 现有的名称作为列表，保持原有行为。
    raw_names = data.get("level_names")
    if raw_names is not None and not isinstance(raw_names, list):
        errors.append("级别名称必须是一个列表")
        raw_names = None
    if isinstance(raw_names, list) and len(raw_names) > MAX_LEVEL_NAMES:
        errors.append(f"级别名称最多 {MAX_LEVEL_NAMES} 个")
        raw_names = raw_names[:MAX_LEVEL_NAMES]
    names: List[str] = []
    for raw in raw_names if isinstance(raw_names, list) else []:
        name = str(raw).strip()
        if not name:
            errors.append("级别名称不能为空")
        elif len(name) > MAX_LEVEL_NAME_LENGTH:
            errors.append(f"级别名称“{name[:20]}…”超过 {MAX_LEVEL_NAME_LENGTH} 个字符")
        elif name in names:
            errors.append(f"级别名称“{name}”重复")
        else:
            names.append(name)

    raw_levels = data.get("levels")
    if not isinstance(raw_levels, list):
        raw_levels = []
        errors.append("审批级别必须是一个列表")
    if len(raw_levels) > MAX_LEVELS:
        errors.append(f"最多 {MAX_LEVELS} 个审批级别")
        raw_levels = raw_levels[:MAX_LEVELS]
    levels: List[Dict] = []
    seen_people = {}
    for index, raw in enumerate(raw_levels, 1):
        raw = raw if isinstance(raw, dict) else {}
        approvers = raw.get("approvers")
        approvers = [str(item).strip() for item in approvers if str(item).strip()] if isinstance(approvers, list) else []
        unique = []
        for username in approvers:
            if username not in unique:
                unique.append(username)
        if enabled and not unique:
            errors.append(f"第 {index} 级至少指定一名审批人")
        if len(unique) > MAX_APPROVERS_PER_LEVEL:
            errors.append(f"第 {index} 级的审批人最多 {MAX_APPROVERS_PER_LEVEL} 名")
        for username in unique:
            if not valid_username(username):
                errors.append(f"第 {index} 级的审批人“{username}”不是合法的账号名")
            elif username in seen_people:
                errors.append(f"“{username}”不能同时是第 {seen_people[username]} 级和第 {index} 级的审批人")
            else:
                seen_people[username] = index
        levels.append({"order": index, "name": _text(raw.get("name"), f"第 {index} 级的名称", 32, errors,
                                                     default=f"第 {index} 级"), "approvers": unique})
    # 给出了名称列表时，每一级都必须从中选一个名称；列表里可以有暂时没用到的名称。没有给出列表时，各级别的
    # 名称就是列表（旧的调用方）。
    if isinstance(raw_names, list):
        for index, level in enumerate(levels, 1):
            typed = (raw_levels[index - 1] if isinstance(raw_levels[index - 1], dict) else {}).get("name")
            if not str(typed or "").strip():
                errors.append(f"第 {index} 级还没有选择级别名称")
            elif level["name"] not in names:
                errors.append(f"第 {index} 级的名称“{level['name']}”不在级别名称列表里")
    else:
        names = []
        for level in levels:
            if level["name"] not in names:
                names.append(level["name"])
    if enabled and not levels:
        errors.append("启用的流程至少需要一个审批级别")

    email = data.get("email") if isinstance(data.get("email"), dict) else {}
    host = _text(email.get("host"), "邮件服务器", 253, errors)
    if host and ("://" in host or "/" in host or " " in host):
        errors.append("邮件服务器只填主机名，不带协议和路径")
    security = str(email.get("security") or EMAIL_DEFAULTS["security"])
    if security not in ("starttls", "ssl"):
        errors.append("邮件加密方式必须是 starttls 或 ssl")
        security = EMAIL_DEFAULTS["security"]
    sender = _text(email.get("sender"), "发件人", 254, errors)
    if sender and not re.fullmatch(r"[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+", sender):
        errors.append("发件人必须是一个邮件地址")
    portal_url = _text(email.get("portal_url"), "门户地址", 200, errors)
    if portal_url and not HTTPS_URL.fullmatch(portal_url):
        errors.append("门户地址必须是以 https:// 开头的地址")
    notify = bool(email.get("notify"))
    if notify and enabled:
        if not host:
            errors.append("启用邮件通知必须填写邮件服务器")
        if not sender:
            errors.append("启用邮件通知必须填写发件人")
    # 通知渠道：企业微信、飞书经审批连接器转发；处理页地址写进邮件里的处理链接。没有给出这一项时保持关闭。
    channels = data.get("channels") if isinstance(data.get("channels"), dict) else {}
    for channel, label in (("wecom", "企业微信通知"), ("feishu", "飞书通知")):
        if channel in channels and not isinstance(channels[channel], bool):
            errors.append(f"{label}的开关必须是布尔值")
    decision_url = _text(channels.get("decision_url"), "处理页地址", 200, errors)
    if decision_url and not HTTPS_URL.fullmatch(decision_url):
        errors.append("处理页地址必须是以 https:// 开头的地址")
    portal_switches = validate_portals(data.get("portals"), registry)
    if enabled and not any(portal_switches.values()) and not (channels.get("wecom") or channels.get("feishu")):
        # 所有门户都关了、即时通讯也没开：申请发出去之后没有任何地方能处理它，只能等到过期。
        errors.append("至少要有一个审批入口：某个区域门户，或企业微信 / 飞书通知")
    clean = {
        "enabled": enabled, "name": name, "remind_after_minutes": remind_after, "remind_repeat_minutes": remind_repeat,
        "levels": levels, "level_names": names, "portals": portal_switches,
        "channels": {"wecom": bool(channels.get("wecom")), "feishu": bool(channels.get("feishu")), "decision_url": decision_url},
        "email": {"notify": notify, "host": host, "port": _integer(email.get("port"), "邮件端口", 1, 65535, errors,
                                                                default=EMAIL_DEFAULTS["port"]),
                  "security": security, "username": _text(email.get("username"), "邮件账号", 128, errors),
                  "sender": sender, "portal_url": portal_url},
    }
    if errors:
        raise WorkflowError(errors)
    return clean


def save(store, clean: Dict, actor: str, registry, audit=None) -> Dict:
    """整体替换流程定义（级别与审批人随之重建，审批入口在同一次事务里写入）。"""
    now = int(time.time())
    statements: List[Tuple] = [(
        "INSERT INTO approval_workflows(id,enabled,name,remind_after_minutes,remind_repeat_minutes,email_notify,"
        "smtp_host,smtp_port,smtp_security,smtp_username,smtp_sender,portal_url,updated_at,updated_by,"
        "wecom_notify,feishu_notify,decision_url) "
        "VALUES(1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled,name=excluded.name,"
        "remind_after_minutes=excluded.remind_after_minutes,remind_repeat_minutes=excluded.remind_repeat_minutes,"
        "email_notify=excluded.email_notify,smtp_host=excluded.smtp_host,smtp_port=excluded.smtp_port,"
        "smtp_security=excluded.smtp_security,smtp_username=excluded.smtp_username,smtp_sender=excluded.smtp_sender,"
        "portal_url=excluded.portal_url,updated_at=excluded.updated_at,updated_by=excluded.updated_by,"
        "wecom_notify=excluded.wecom_notify,feishu_notify=excluded.feishu_notify,decision_url=excluded.decision_url",
        (int(clean["enabled"]), clean["name"], clean["remind_after_minutes"], clean["remind_repeat_minutes"],
         int(clean["email"]["notify"]), clean["email"]["host"], clean["email"]["port"], clean["email"]["security"],
         clean["email"]["username"], clean["email"]["sender"], clean["email"]["portal_url"], now, actor,
         int(clean.get("channels", {}).get("wecom", False)), int(clean.get("channels", {}).get("feishu", False)),
         clean.get("channels", {}).get("decision_url", ""))),
        ("DELETE FROM approval_levels WHERE workflow_id=1", ()),
        ("DELETE FROM approval_level_names", ()),          # 级别名称列表随流程整体替换
    ]
    for name in clean.get("level_names") or []:
        statements.append(("INSERT INTO approval_level_names(name,created_at,created_by) VALUES(?,?,?)", (name, now, actor)))
    if "portals" in clean:
        statements.append(portal_statement(clean["portals"], now, actor))
    for level in clean["levels"]:
        statements.append(("INSERT INTO approval_levels(workflow_id,level_order,name) VALUES(1,?,?)",
                           (level["order"], level["name"])))
    if audit is None:
        store.transaction(statements)
    else:
        store.transaction_audited(tuple(statements), audit=audit)
    # 审批人挂在新建的级别上，需要知道各级别的自增 id，所以在级别写入之后再登记。
    links = []
    for level in store.all("SELECT id, level_order FROM approval_levels WHERE workflow_id=1"):
        for username in next(item["approvers"] for item in clean["levels"] if item["order"] == level["level_order"]):
            links.append(("INSERT INTO approval_level_approvers(level_id,username) VALUES(?,?)", (level["id"], username)))
    if links:
        store.transaction(tuple(links))
    return definition(store, registry)


def snapshot(store, registry) -> Optional[Dict]:
    """发起申请时使用的流程快照；流程停用或不可用时返回 None。

    审批入口不进快照：它管的是谁能进来处理，改了对进行中的申请同样生效。"""
    current = definition(store, registry)
    if not current["enabled"] or not current["levels"]:
        return None
    if any(not level["approvers"] for level in current["levels"]):
        return None
    return {"name": current["name"], "remind_after_minutes": current["remind_after_minutes"],
            "remind_repeat_minutes": current["remind_repeat_minutes"],
            "levels": [{"order": level["order"], "name": level["name"], "approvers": list(level["approvers"])}
                       for level in current["levels"]]}


def approvers_of(current: Dict, level: int) -> List[str]:
    for item in current.get("levels", []):
        if item["order"] == level:
            return list(item["approvers"])
    return []


def start(store, transfer: Dict, snap: Dict, now: int = None) -> str:
    """为一个已通过扫描与分类的外发文件发起审批；返回写进 transfer 的 approval_id。"""
    now = int(time.time()) if now is None else now
    store.execute_audited(
        "INSERT INTO approval_requests(id,snapshot,current_level,state,level_entered_at,created_at,updated_at) "
        "VALUES(?,?,1,'pending',?,?,?)", (transfer["id"], json.dumps(snap, ensure_ascii=False, sort_keys=True), now, now, now),
        error="approval request could not be created", audit={
            "request_id": f"approval-start-{transfer['id']}", "actor": transfer["uploader"], "action": "approval.started",
            "object_id": transfer["id"], "outcome": "success", "source_zone": "local", "remote_addr": "local",
            "details": {"levels": [level["name"] for level in snap["levels"]],
                        "approvers": approvers_of(snap, 1)}})
    queue(store, transfer["id"], "pending", approvers_of(snap, 1), level=1, now=now)
    return f"{PROVIDER}:{transfer['id']}"


def request(store, transfer_id: str) -> Optional[Dict]:
    """审批实例：状态、当前级别、当前级别的审批人、完整历史。"""
    row = store.one("SELECT * FROM approval_requests WHERE id=?", (transfer_id,))
    if not row:
        return None
    snap = json.loads(row["snapshot"] or "{}")
    history = [dict(step) for step in store.all(
        "SELECT level_order, username, decision, comment, created_at FROM approval_steps WHERE request_id=? ORDER BY id",
        (transfer_id,))]
    current = next((level for level in snap.get("levels", []) if level["order"] == row["current_level"]), None)
    return {"state": row["state"], "current_level": row["current_level"], "level_count": len(snap.get("levels", [])),
            "level_name": current["name"] if current else "", "approvers": approvers_of(snap, row["current_level"]),
            "workflow_name": snap.get("name", ""), "level_entered_at": row["level_entered_at"],
            "reminded_count": row["reminded_count"], "created_at": row["created_at"], "history": history}


def is_approver(store, username: str) -> bool:
    return bool(store.one("SELECT 1 AS ok FROM approval_level_approvers WHERE username=?", (username,)))


def is_designated(store, username: str) -> bool:
    """是否为审批人：流程定义里有这个人，或进行中的申请里仍有等他处理的级别。

    后一种情况覆盖“流程改了、人被换掉，但他在途的申请还没办完”：否则这些申请会显示给一个进不了待办页的人。
    """
    return is_approver(store, username) or bool(pending_for(store, username))


def check_approvers(store, clean: Dict) -> None:
    """审批人必须是能登录处理待办的人：服务账号（自动化传输用的令牌身份）不能作为审批人。"""
    people = sorted({name for level in clean["levels"] for name in level["approvers"]})
    rows = store.all("SELECT username FROM users WHERE principal_type<>'human' AND username IN (%s)"
                     % ",".join("?" * len(people)), people) if people else []
    if rows:
        raise WorkflowError(["服务账号不能作为审批人：" + "、".join(row["username"] for row in rows)])


def pending_for(store, username: str) -> List[Dict]:
    """页面待办：当前级别的审批人里有这个人的、仍在审批中的申请。

    附带审批人判断时要看的证据（类型、哈希、扫描结论、外发用途）；文件内容不在这里，也不经区域门户下发。
    """
    result = []
    rows = store.all("SELECT r.id, r.snapshot, r.current_level, r.level_entered_at, r.created_at, r.reminded_count, "
                     "t.filename, t.uploader, t.size, t.sha256, t.media_type, t.type_conflict, t.scan_detail, "
                     "t.classification, t.purpose, t.approval_expires_at "
                     "FROM approval_requests r JOIN outbound_transfers t ON t.id=r.id "
                     "WHERE r.state='pending' AND t.state='pending_approval' ORDER BY r.created_at")
    for row in rows:
        snap = json.loads(row["snapshot"] or "{}")
        if username not in approvers_of(snap, row["current_level"]):
            continue
        current = next((level for level in snap.get("levels", []) if level["order"] == row["current_level"]), {})
        result.append({"id": row["id"], "reference": reference_code(row["id"], row["created_at"]),
                       "filename": row["filename"], "uploader": row["uploader"], "size": row["size"],
                       "sha256": row["sha256"], "media_type": row["media_type"], "type_conflict": row["type_conflict"],
                       "scan_detail": row["scan_detail"], "classification": row["classification"], "purpose": row["purpose"],
                       "approval_expires_at": row["approval_expires_at"], "current_level": row["current_level"],
                       "level_count": len(snap.get("levels", [])), "level_name": current.get("name", ""),
                       "approvers": approvers_of(snap, row["current_level"]), "level_entered_at": row["level_entered_at"],
                       "created_at": row["created_at"], "reminded_count": row["reminded_count"]})
    return result


def record_decision(store, transfer_id: str, level: int, username: str, decision: str, comment: str, now: int = None) -> None:
    now = int(time.time()) if now is None else now
    store.execute("INSERT INTO approval_steps(request_id,level_order,username,decision,comment,created_at) VALUES(?,?,?,?,?,?)",
                  (transfer_id, level, username, decision, comment, now))


def advance(store, transfer_id: str, level: int, now: int = None) -> None:
    now = int(time.time()) if now is None else now
    store.execute("UPDATE approval_requests SET current_level=?, level_entered_at=?, reminded_count=0, last_reminded_at=0, "
                  "updated_at=? WHERE id=?", (level, now, now, transfer_id))


def finish(store, transfer_id: str, state: str, now: int = None) -> None:
    now = int(time.time()) if now is None else now
    store.execute("UPDATE approval_requests SET state=?, updated_at=? WHERE id=?", (state, now, transfer_id))


def queue(store, transfer_id: str, kind: str, recipients: List[str], *, level: int = 0, seq: int = 0,
          now: int = None) -> int:
    """把一封通知排进发送队列。dedup_key 保证同一级别、同一种通知、同一个人只排一次；提醒按次数区分。

    level 记下这条通知对应哪一级：带决定令牌的通知只有在申请仍停在这一级时才能用来批准或驳回。
    """
    now = int(time.time()) if now is None else now
    count = 0
    for username in recipients:
        # 已停用或已不存在的账号不排队：此前照样排队，发出的通知里还带着新签发的决定令牌（2026-12 的安全审计）
        account = store.one("SELECT email, enabled, principal_type FROM users WHERE username=?", (username,))
        if not account or not account["enabled"] or account["principal_type"] != "human":
            continue
        user = {"email": account["email"]}
        key = f"{kind}:{transfer_id}:{level}:{seq}:{username}"          # 提醒按第几次区分
        try:
            store.execute("INSERT INTO approval_notifications(request_id,kind,dedup_key,recipient,email,queued_at,next_attempt_at,level) "
                          "VALUES(?,?,?,?,?,?,?,?)", (transfer_id, kind, key, username, (user or {}).get("email", ""), now, now, level))
            count += 1
        except Exception:
            # 重复排队（同一级别已通知过）直接忽略；其它错误照常抛出
            if store.one("SELECT 1 AS ok FROM approval_notifications WHERE dedup_key=?", (key,)):
                continue
            raise
    return count


def due_reminders(store, now: int = None) -> List[Dict]:
    """到了提醒时间的审批中申请：每个级别在停留超过设定时间后提醒一次（设了间隔则重复）。返回并记账。"""
    now = int(time.time()) if now is None else now
    due = []
    rows = store.all("SELECT id, snapshot, current_level, level_entered_at, reminded_count, last_reminded_at "
                     "FROM approval_requests WHERE state='pending'")
    for row in rows:
        snap = json.loads(row["snapshot"] or "{}")
        after = int(snap.get("remind_after_minutes") or 0)
        repeat = int(snap.get("remind_repeat_minutes") or 0)
        if after <= 0 or (row["reminded_count"] and not repeat):
            continue
        interval = after if not row["reminded_count"] else repeat
        since = row["level_entered_at"] if not row["reminded_count"] else row["last_reminded_at"]
        if now - since < interval * 60:
            continue
        count = row["reminded_count"] + 1
        store.execute("UPDATE approval_requests SET reminded_count=?, last_reminded_at=?, updated_at=? WHERE id=?",
                      (count, now, now, row["id"]))
        due.append({"id": row["id"], "level": row["current_level"], "count": count,
                    "approvers": approvers_of(snap, row["current_level"])})
    return due


def link(store, new_id: str, old_id: str, now: int = None) -> None:
    now = int(time.time()) if now is None else now
    store.execute("INSERT INTO outbound_links(id,supersedes_id,created_at) VALUES(?,?,?)", (new_id, old_id, now))


def links(store, transfer_id: str) -> Dict:
    """重新提交的关联：supersedes 是它取代的那次申请，superseded_by 是取代它的那次。"""
    row = store.one("SELECT supersedes_id FROM outbound_links WHERE id=?", (transfer_id,))
    newer = store.one("SELECT id FROM outbound_links WHERE supersedes_id=? ORDER BY created_at DESC LIMIT 1", (transfer_id,))
    return {"supersedes": row["supersedes_id"] if row else None, "superseded_by": newer["id"] if newer else None}


def resubmittable(store, transfer_id: str, actor: str) -> Dict:
    """被驳回且属于本人的申请才能重新提交；文件必须还在。"""
    transfer = store.one("SELECT id, uploader, state, storage_path FROM outbound_transfers WHERE id=?", (transfer_id,))
    if not transfer or transfer["uploader"] != actor:
        raise WorkflowError(["只能重新提交本人的外发申请"])
    if transfer["state"] != "approval_rejected":
        raise WorkflowError(["只有被驳回的外发申请才能重新提交"])
    if not transfer["storage_path"]:
        raise WorkflowError(["原申请的文件已按保留策略清除，请作为新的外发申请重新上传"])
    return dict(transfer)


def delivery_problems(store) -> List[Dict]:
    """最近没送到、也不会再自己变好的通知（给管理台显示）：还在重试的，和已经停止重试的（超过次数、
    没有可用的通知地址、渠道未启用）。附带申请的文件名与下发用的渠道，管理员看得出是哪一份申请、哪条渠道。"""
    return [dict(row) for row in store.all(
        "SELECT n.request_id, t.filename, n.kind, n.recipient, n.channel, n.attempts, n.error, n.queued_at, "
        "CASE WHEN n.next_attempt_at>=? THEN 'stopped' ELSE 'retrying' END AS delivery_state "
        "FROM approval_notifications n JOIN outbound_transfers t ON t.id=n.request_id "
        "WHERE n.error<>'' AND n.sent_at=0 ORDER BY n.id DESC LIMIT 50", (NEVER,))]


# ---- 通知渠道与 IM 账号绑定 -----------------------------------------------------------------------

def notify_profile(store, username: str) -> Dict:
    """账号的审批通知资料：企业微信 / 飞书的账号标识、邮箱、偏好的通知方式（空串表示自动）。"""
    row = store.one("SELECT email, wecom_userid, feishu_userid, notify_channel FROM users WHERE username=?", (username,))
    row = dict(row) if row else {}
    return {"email": row.get("email") or "", "wecom_userid": row.get("wecom_userid") or "",
            "feishu_userid": row.get("feishu_userid") or "", "notify_channel": row.get("notify_channel") or ""}


def decision_revocation(username: str, channels):
    """让这个账号已经送出的决定卡片和链接作废的语句：对应渠道的通知行上清掉令牌。给调用方放进它自己的带审计事务。

    账号的企业微信 / 飞书地址或邮箱被改掉、清除、重新绑定之后，送到旧地址的卡片和链接不能再用来批准——此前令牌
    只认收件人的名字，不看它送到了哪个地址（2026-12 的安全审计）。还没送出的通知不动（会带着令牌发到新地址）；
    在途的申请不受影响：审批人照旧可以在「待我审批」里处理，下一次提醒会送到新地址。没有要作废的渠道时返回 None。
    """
    channels = tuple(channel for channel in CHANNELS if channel in channels)
    if not channels:
        return None
    return ("UPDATE approval_notifications SET token='' WHERE recipient=? AND token<>'' AND sent_at<>0 "
            "AND channel IN (%s)" % ",".join("?" * len(channels)), (username, *channels))


def revoke_decision_tokens(store, username: str, channels) -> int:
    """同上，单独执行；返回作废的条数。"""
    statement = decision_revocation(username, channels)
    return store.execute(*statement) if statement else 0


def validate_notify_profile(store, username: str, changes: Dict) -> Dict:
    """校验管理员对账号通知资料的修改；返回要写入的字段。不认识的字段一律拒绝。"""
    if not store.one("SELECT 1 AS ok FROM users WHERE username=?", (username,)):
        raise WorkflowError(["账号不存在"])
    allowed = {"wecom_userid", "feishu_userid", "notify_channel"}
    unknown = sorted(set(changes) - allowed)
    if unknown:
        raise WorkflowError([f"不支持的通知设置：{'、'.join(unknown)}"])
    clean = {}
    for field in ("wecom_userid", "feishu_userid"):
        if field in changes:
            value = str(changes[field] if changes[field] is not None else "").strip()
            if value and not IM_ADDRESS.fullmatch(value):
                raise WorkflowError([f"{field} 只能包含字母、数字和 _ @ . -，最长 128 个字符"])
            clean[field] = value
    if "notify_channel" in changes:
        channel = str(changes["notify_channel"] if changes["notify_channel"] is not None else "").strip()
        if channel and channel not in CHANNELS:
            raise WorkflowError([f"通知方式必须是 {'、'.join(CHANNELS)} 之一，留空表示自动"])
        clean["notify_channel"] = channel
    return clean


def create_binding(store, username: str, channel: str, now: int = None) -> Dict:
    """为一个账号生成 IM 账号绑定码；同一账号同一渠道的旧码随之作废。只有企业微信用绑定码（BINDING_CHANNELS）。"""
    if channel not in BINDING_CHANNELS:
        raise WorkflowError([("飞书账号按邮箱定位，不需要绑定码" if channel == "feishu" else f"{channel} 不支持账号绑定")])
    now = int(time.time()) if now is None else now
    code = "".join(secrets.choice(BINDING_ALPHABET) for _ in range(8))
    store.transaction((("DELETE FROM approval_im_bindings WHERE username=? AND channel=? AND used_at=0", (username, channel)),
                       ("INSERT INTO approval_im_bindings(code,username,channel,created_at,expires_at) VALUES(?,?,?,?,?)",
                        (code, username, channel, now, now + BINDING_TTL_SECONDS))))
    return {"code": code, "channel": channel, "expires_at": now + BINDING_TTL_SECONDS}


def use_binding(store, code: str, channel: str, event_id: str, now: int = None) -> Optional[str]:
    """消费一个绑定码，返回它属于的账号。码不存在、渠道不符、被别的事件用过或已过期都返回 None，不区分原因。

    连接器重试同一个事件（event_id 相同）时返回同样的结果，所以回传丢失后的重试不会把一次成功的绑定变成失败。
    """
    now = int(time.time()) if now is None else now
    row = store.one("SELECT username, channel, expires_at, used_at, event_id FROM approval_im_bindings WHERE code=?", (code,))
    if not row or row["channel"] != channel:
        return None
    if row["used_at"]:
        return row["username"] if row["event_id"] == event_id else None
    if row["expires_at"] < now:
        return None
    claimed = store.execute("UPDATE approval_im_bindings SET used_at=?, event_id=? WHERE code=? AND used_at=0",
                            (now, event_id, code))
    return row["username"] if claimed else None
