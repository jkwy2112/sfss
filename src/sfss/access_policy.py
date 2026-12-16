"""网络访问白名单：谁能打开管理台，统一入口把访客导向哪个门户，各区域门户允许哪些来源访问。

一条记录保存在数据库 ``system_config`` 表的 ``access_policy`` 键里，随表计入配置指纹：

- 网页只读显示（``GET /v1/admin/access-policy``），没有任何写入接口；
- 只能在主机上由 root 经 ``sfss-admin set-access-policy`` 写入（操作入口是部署包的
  ``stack.sh set-access-policy``），每次写入都进审计日志，核心运行时拒绝写入；
- 部署工具渲染网关与核心配置时以这条记录为准，所以改完必须重新渲染并重启；
  生产预检要求记录存在，并且与渲染进核心配置的值一致。

绿区、红区门户各有一个“允许访问的来源网段”名单（v16 起）：留空表示不限制（网络能通就能打开门户，再登录）；
不为空时，只有名单里的来源能打开这个门户的页面和接口，其余来源在区域网关就被拒绝（403）。它与“统一入口导向
哪个门户”的名单是两回事：后者只决定访客打开统一入口地址时被跳转到哪里，不限制直接访问门户地址。
名单由区域网关执行（部署工具渲染进网关配置）；服务器本机地址始终放行，供健康检查与部署验证使用。

没有记录（开发、测试，或尚未初始化）时回落到部署配置 ``SFSS_ADMIN_SOURCE_CIDRS``。
"""
from __future__ import annotations

import ipaddress
import json
import time
from typing import Dict, Iterable, List, Optional

KEY = "access_policy"
MAX_ENTRIES = 100
MANAGEMENT = "management_source_cidrs"
LANDING_GREEN = "landing_green_cidrs"
LANDING_RED = "landing_red_cidrs"
# 区域门户允许访问的来源网段（v16 新增；之前的记录里没有这两项，读出来是空名单）
PORTAL_GREEN = "green_portal_cidrs"
PORTAL_RED = "red_portal_cidrs"
FIELDS = (MANAGEMENT, LANDING_GREEN, LANDING_RED, PORTAL_GREEN, PORTAL_RED)


class AccessPolicyError(ValueError):
    """白名单不合法，或数据库里的记录已损坏。"""


def normalize_networks(values: Iterable, label: str, *, required: bool = True) -> List[str]:
    """把网段列表规范化：去空白、去重、写成标准形式。任何一项不合法都整体拒绝。"""
    if values is None: values = []
    if isinstance(values, (str, bytes)) or not isinstance(values, (list, tuple)):
        raise AccessPolicyError(f"{label} must be a list of networks")
    if len(values) > MAX_ENTRIES or (required and not values):
        raise AccessPolicyError(f"{label} must list {'1' if required else '0'} to {MAX_ENTRIES} networks")
    result: List[str] = []
    for value in values:
        try:
            network = ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError as exc:
            raise AccessPolicyError(f"{label}: invalid network {value!r}") from exc
        if network.prefixlen == 0:
            raise AccessPolicyError(f"{label} must not include every address ({value})")
        if str(network) not in result:
            result.append(str(network))
    return result


def _overlaps(left: Iterable[str], right: Iterable[str]) -> bool:
    return any(a.overlaps(b) for a in map(ipaddress.ip_network, left) for b in map(ipaddress.ip_network, right))


def build(management, landing_green=None, landing_red=None, green_portal=None, red_portal=None) -> Dict[str, List[str]]:
    """校验并归一化一条完整记录。两个门户名单可以为空（不限制）；同一个网段可以同时出现在两个门户的名单里。"""
    record = {
        MANAGEMENT: normalize_networks(management, "management source networks"),
        LANDING_GREEN: normalize_networks(landing_green, "landing green source networks", required=False),
        LANDING_RED: normalize_networks(landing_red, "landing red source networks", required=False),
        PORTAL_GREEN: normalize_networks(green_portal, "green portal source networks", required=False),
        PORTAL_RED: normalize_networks(red_portal, "red portal source networks", required=False),
    }
    # 统一入口按来源网段把访客分到绿区或红区：两个列表必须同时存在，且不能重叠。
    if bool(record[LANDING_GREEN]) != bool(record[LANDING_RED]):
        raise AccessPolicyError("the landing entry needs both the green and the red source networks")
    if _overlaps(record[LANDING_GREEN], record[LANDING_RED]):
        raise AccessPolicyError("landing green and red source networks must not overlap")
    return record


def _parse(raw: str) -> Dict[str, List[str]]:
    try:
        document = json.loads(raw)
    except ValueError as exc:
        raise AccessPolicyError("the recorded access policy is not valid JSON") from exc
    if not isinstance(document, dict):
        raise AccessPolicyError("the recorded access policy is not an object")
    try:
        return build(document.get(MANAGEMENT), document.get(LANDING_GREEN), document.get(LANDING_RED),
                     document.get(PORTAL_GREEN), document.get(PORTAL_RED))
    except AccessPolicyError as exc:
        raise AccessPolicyError(f"the recorded access policy is invalid: {exc}") from exc


def read(store) -> Optional[Dict]:
    """数据库里的记录；没有记录时返回 None。记录损坏时抛出 AccessPolicyError（失败关闭）。"""
    row = store.one("SELECT value, updated_at, updated_by FROM system_config WHERE key=?", (KEY,))
    if not row or not row["value"]:
        return None
    record = _parse(row["value"])
    record.update({"updated_at": row["updated_at"], "updated_by": row["updated_by"]})
    return record


def effective(store, settings=None) -> Dict:
    """生效的访问白名单：数据库记录优先；没有记录时，管理来源网段取部署配置。

    返回值里的 ``recorded`` 标明是哪一种情况，控制台据此显示“保存在数据库”还是“尚未写入”。
    """
    record = read(store)
    if record:
        return {**record, "recorded": True}
    configured = getattr(settings, "admin_source_cidrs", "") if settings is not None else ""
    networks = normalize_networks(
        [value for value in (item.strip() for item in configured.split(",")) if value],
        "management source networks")
    return {MANAGEMENT: networks, LANDING_GREEN: [], LANDING_RED: [], PORTAL_GREEN: [], PORTAL_RED: [],
            "updated_at": None, "updated_by": None, "recorded": False}


def write(store, management, landing_green=None, landing_red=None, green_portal=None, red_portal=None, *,
          actor="system", action="admin.access_policy.updated", before=None) -> Dict:
    """写入一条记录并记入审计日志。调用方负责保证核心已停止（数据目录独占）。"""
    record = build(management, landing_green, landing_red, green_portal, red_portal)
    now = int(time.time())
    document = json.dumps(record, sort_keys=True)
    store.transaction_audited(((
        "INSERT INTO system_config(key,value,updated_at,updated_by) VALUES(?,?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at,"
        "updated_by=excluded.updated_by",
        (KEY, document, now, actor),
    ),), audit={
        "request_id": f"access-policy-{now}", "actor": actor, "action": action, "object_id": KEY,
        "outcome": "success", "source_zone": "local", "remote_addr": "local",
        "details": {"before": {field: (before.get(field) or []) for field in FIELDS} if before else None,
                    "after": record},
    })
    return {**record, "updated_at": now, "updated_by": actor, "recorded": True}


def as_args(record: Dict) -> Dict[str, str]:
    """把一条记录变回命令行上的五个逗号分隔列表。"""
    return {"management": ",".join(record[MANAGEMENT]),
            "landing_green": ",".join(record.get(LANDING_GREEN) or []),
            "landing_red": ",".join(record.get(LANDING_RED) or []),
            "green_portal": ",".join(record.get(PORTAL_GREEN) or []),
            "red_portal": ",".join(record.get(PORTAL_RED) or [])}
