"""管理员区域/策略/企微工作流 CRUD 服务。

区域管理（F6）：先注册隔离容器（物理接口+网段），再添加区域绑定容器；
区域增删改后重建运行时 ZoneRegistry，立即生效。

策略管理（F7）：防火墙规则风格——源区域→目的区域、allow/deny、扫描器、审批、TTL、CIDR。

企微工作流（F8）：模板 ID + 凭据文件引用 + 启用/禁用。
"""
from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
from contextlib import closing
from typing import Dict, List

from .zones import CAPABILITIES, KINDS, ZONE_ID_PATTERN, ZoneRegistry, ZoneSpecError, parse_zones

CN_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


class ManagerError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _now() -> int:
    return int(time.time())


# ---------------------------------------------------------------------------
# 隔离容器
# ---------------------------------------------------------------------------

def list_containers(store) -> List[Dict]:
    return [dict(row) for row in store.all("SELECT * FROM zone_containers ORDER BY name")]


def create_container(store, data: Dict, actor: str) -> Dict:
    name = str(data.get("name", "")).strip()
    interface = str(data.get("physical_interface", "")).strip()
    subnet = str(data.get("subnet", "")).strip()
    address = str(data.get("gateway_address", "")).strip()
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", name or ""):
        raise ManagerError(400, "容器名须为小写字母/数字/连字符")
    if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9._-]{0,14}", interface or ""):
        raise ManagerError(400, "物理接口名无效")
    if subnet:
        try:
            ipaddress.ip_network(subnet, strict=False)
        except ValueError:
            raise ManagerError(400, "网段格式无效")
    if address and subnet:
        try:
            if ipaddress.ip_address(address) not in ipaddress.ip_network(subnet, strict=False):
                raise ManagerError(400, "网关地址不在网段内")
        except ValueError:
            raise ManagerError(400, "网关地址无效")
    if store.one("SELECT name FROM zone_containers WHERE name=?", (name,)):
        raise ManagerError(409, f"容器 {name} 已存在")
    now = _now()
    store.transaction([("INSERT INTO zone_containers(name,physical_interface,subnet,gateway_address,description,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                        (name, interface, subnet, address, str(data.get("description", ""))[:255], now, now))])
    return dict(store.one("SELECT * FROM zone_containers WHERE name=?", (name,)))


def update_container(store, name: str, data: Dict, actor: str) -> Dict:
    if not store.one("SELECT * FROM zone_containers WHERE name=?", (name,)):
        raise ManagerError(404, f"容器 {name} 不存在")
    fields, args = [], []
    for key in ("physical_interface", "subnet", "gateway_address", "description"):
        if key in data:
            fields.append(f"{key}=?")
            args.append(str(data[key]).strip()[:255])
    if not fields:
        raise ManagerError(400, "无可更新字段")
    fields.append("updated_at=?")
    args.append(_now())
    args.append(name)
    store.transaction([(f"UPDATE zone_containers SET {','.join(fields)} WHERE name=?", tuple(args))])
    return dict(store.one("SELECT * FROM zone_containers WHERE name=?", (name,)))


def delete_container(store, name: str) -> None:
    if store.one("SELECT name FROM zone_containers WHERE name=?", (name,)):
        bound = store.one("SELECT id FROM managed_zones WHERE container_name=?", (name,))
        if bound:
            raise ManagerError(409, f"容器 {name} 被区域 {bound['id']} 使用，先删除或迁移区域")
        store.transaction([("DELETE FROM zone_containers WHERE name=?", (name,))])


# ---------------------------------------------------------------------------
# 托管区域
# ---------------------------------------------------------------------------

def _effective_registry(db, settings) -> ZoneRegistry:
    original = parse_zones(settings.zones_spec)
    rows = db.execute("SELECT * FROM managed_zones ORDER BY id").fetchall()
    data_zones = [r for r in rows if r["kind"] == "data"]
    for row in rows:
        if row["kind"] == "management" and (
                row["id"] not in original.management_ids or not row["enabled"]):
            raise ZoneSpecError("管理入口由部署清单定义，不能新增或停用")
    if not data_zones:
        return original
    parts = []
    for r in data_zones:
        if r["enabled"]:
            parts.append(f"{r['id']}:data:{'+'.join(json.loads(r['capabilities']))}")
    if not parts:
        raise ZoneSpecError("至少保留一个启用的托管数据区；删除全部托管数据区后才恢复部署清单")
    for zone in original.zones:
        if zone.kind == "management":
            parts.append(f"{zone.id}:management")
    return parse_zones(",".join(parts))


def rebuild_registry(store, settings) -> ZoneRegistry:
    with closing(store.connect()) as db:
        registry = _effective_registry(db, settings)
    object.__setattr__(settings, "zone_registry", registry)
    return registry


_registry_write_lock = threading.Lock()


def _change_zone(store, settings, sql, args):
    # Serialize commit + publication so a slower writer cannot publish an older snapshot.
    with _registry_write_lock:
        with closing(store.connect()) as db, db:
            db.execute(sql, args)
            try:
                registry = _effective_registry(db, settings)
            except ZoneSpecError as exc:
                raise ManagerError(400, str(exc)) from exc
        object.__setattr__(settings, "zone_registry", registry)


def list_zones(store) -> List[Dict]:
    rows = store.all("""SELECT z.*, c.physical_interface, c.subnet, c.gateway_address
                        FROM managed_zones z LEFT JOIN zone_containers c ON c.name=z.container_name
                        ORDER BY z.id""")
    result = []
    for row in rows:
        zone = dict(row)
        zone["capabilities"] = json.loads(zone.get("capabilities") or "[]")
        result.append(zone)
    return result


def zone_inventory(store, settings):
    with _registry_write_lock:
        return {"zones": list_zones(store),
                "effective_zones": settings.zone_registry.as_public_list()}


def create_zone(store, settings, data: Dict, actor: str) -> Dict:
    zone_id = str(data.get("id", "")).strip()
    display_name = str(data.get("display_name", "")).strip()
    kind = str(data.get("kind", "")).strip()
    capabilities = data.get("capabilities", [])
    gateway_cn = str(data.get("gateway_cn", "")).strip()
    container_name = str(data.get("container_name", "")).strip()
    if not ZONE_ID_PATTERN.fullmatch(zone_id or ""):
        raise ManagerError(400, "区域 ID 无效（小写字母/数字/连字符）")
    if not display_name or len(display_name) > 64:
        raise ManagerError(400, "显示名称必填且 ≤64 字符")
    if kind not in KINDS:
        raise ManagerError(400, f"类型须为 {'/'.join(KINDS)}")
    if not CN_PATTERN.fullmatch(gateway_cn or ""):
        raise ManagerError(400, "网关证书 CN 无效")
    if not container_name:
        raise ManagerError(400, "必须绑定一个隔离容器（先注册容器再添加区域）")
    if not store.one("SELECT name FROM zone_containers WHERE name=?", (container_name,)):
        raise ManagerError(404, f"隔离容器 {container_name} 不存在——请先注册容器")
    if kind == "management" and capabilities:
        raise ManagerError(400, "管理区不能声明传输能力")
    if kind == "data":
        if not isinstance(capabilities, list) or not capabilities:
            raise ManagerError(400, "数据区至少声明一项传输能力")
        caps = [str(c).strip() for c in capabilities]
        unknown = set(caps) - set(CAPABILITIES)
        if unknown:
            raise ManagerError(400, f"未知能力：{sorted(unknown)}")
    else:
        caps = []
    if store.one("SELECT id FROM managed_zones WHERE id=?", (zone_id,)):
        raise ManagerError(409, f"区域 {zone_id} 已存在")
    now = _now()
    _change_zone(store, settings, "INSERT INTO managed_zones(id,display_name,kind,capabilities,gateway_cn,container_name,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,1,?,?)",
                 (zone_id, display_name, kind, json.dumps(caps), gateway_cn, container_name, now, now))
    return next(z for z in list_zones(store) if z["id"] == zone_id)


def update_zone(store, settings, zone_id: str, data: Dict, actor: str) -> Dict:
    if not store.one("SELECT * FROM managed_zones WHERE id=?", (zone_id,)):
        raise ManagerError(404, f"区域 {zone_id} 不存在")
    fields, args = [], []
    for key in ("display_name", "gateway_cn"):
        if key in data:
            value = str(data[key]).strip()
            if not value:
                raise ManagerError(400, f"{key} 不能为空")
            fields.append(f"{key}=?")
            args.append(value[:255])
    if "enabled" in data:
        fields.append("enabled=?")
        args.append(1 if data["enabled"] else 0)
    if "capabilities" in data:
        existing = store.one("SELECT kind FROM managed_zones WHERE id=?", (zone_id,))
        if existing["kind"] == "data":
            caps = [str(c).strip() for c in (data["capabilities"] or [])]
            unknown = set(caps) - set(CAPABILITIES)
            if unknown:
                raise ManagerError(400, f"未知能力：{sorted(unknown)}")
            if not caps:
                raise ManagerError(400, "数据区至少声明一项能力")
            fields.append("capabilities=?")
            args.append(json.dumps(caps))
    if "container_name" in data:
        container_name = str(data["container_name"]).strip()
        if not store.one("SELECT name FROM zone_containers WHERE name=?", (container_name,)):
            raise ManagerError(404, f"容器 {container_name} 不存在")
        fields.append("container_name=?")
        args.append(container_name)
    if not fields:
        raise ManagerError(400, "无可更新字段")
    fields.append("updated_at=?")
    args.append(_now())
    args.append(zone_id)
    _change_zone(store, settings, f"UPDATE managed_zones SET {','.join(fields)} WHERE id=?", tuple(args))
    return next(z for z in list_zones(store) if z["id"] == zone_id)


def delete_zone(store, settings, zone_id: str) -> None:
    if not store.one("SELECT id FROM managed_zones WHERE id=?", (zone_id,)):
        raise ManagerError(404, f"区域 {zone_id} 不存在")
    policy = store.one("SELECT id FROM channel_policies WHERE (source_zone=? OR destination_zone=?) AND enabled=1",
                       (zone_id, zone_id))
    if policy:
        raise ManagerError(409, f"区域 {zone_id} 被策略 #{policy['id']} 引用，先禁用或删除相关策略")
    _change_zone(store, settings, "DELETE FROM managed_zones WHERE id=?", (zone_id,))


# ---------------------------------------------------------------------------
# 通道策略（防火墙规则风格）
# ---------------------------------------------------------------------------

def list_policies(store) -> List[Dict]:
    rows = store.all("SELECT * FROM channel_policies ORDER BY priority DESC, id")
    result = []
    for row in rows:
        policy = dict(row)
        policy["required_scanners"] = json.loads(policy.get("required_scanners") or "[]")
        policy["source_cidrs"] = json.loads(policy.get("source_cidrs") or "[]")
        result.append(policy)
    return result


def _validate_cidrs(cidrs: list) -> List[str]:
    if not isinstance(cidrs, list):
        raise ManagerError(400, "CIDR 列表格式无效")
    valid = []
    for cidr in cidrs:
        try:
            valid.append(str(ipaddress.ip_network(str(cidr).strip(), strict=False)))
        except ValueError:
            raise ManagerError(400, f"无效 CIDR：{cidr}")
    return valid


def create_policy(store, data: Dict, actor: str) -> Dict:
    source = str(data.get("source_zone", "")).strip()
    destination = str(data.get("destination_zone", "")).strip()
    action = str(data.get("action", "allow")).strip()
    if source == destination:
        raise ManagerError(400, "源区域与目的区域不能相同")
    if action not in ("allow", "deny"):
        raise ManagerError(400, "动作须为 allow 或 deny")
    scanners = data.get("required_scanners", ["clamav"])
    if not isinstance(scanners, list) or not scanners:
        raise ManagerError(400, "至少声明一个必选扫描器")
    cidrs = _validate_cidrs(data.get("source_cidrs", ["0.0.0.0/0"]))
    approval_required = 1 if data.get("approval_required") else 0
    approval_provider = str(data.get("approval_provider", "local")).strip()
    if approval_provider not in ("local", "wecom"):
        raise ManagerError(400, "审批提供者须为 local 或 wecom")
    ttl = int(data.get("ttl_seconds", 86400))
    if not 60 <= ttl <= 365 * 86400:
        raise ManagerError(400, "TTL 须在 60 秒至 365 天之间")
    priority = int(data.get("priority", 0))
    if not 0 <= priority <= 9999:
        raise ManagerError(400, "优先级须在 0-9999 之间")
    now = _now()
    store.transaction([("INSERT INTO channel_policies(priority,source_zone,destination_zone,action,required_scanners,approval_required,approval_provider,ttl_seconds,source_cidrs,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,1,?,?)",
                        (priority, source, destination, action, json.dumps([str(s) for s in scanners]),
                         approval_required, approval_provider, ttl, json.dumps(cidrs), now, now))])
    row = store.one("SELECT * FROM channel_policies ORDER BY id DESC LIMIT 1")
    result = dict(row)
    result["required_scanners"] = json.loads(result["required_scanners"])
    result["source_cidrs"] = json.loads(result["source_cidrs"])
    return result


def update_policy(store, policy_id: int, data: Dict, actor: str) -> Dict:
    if not store.one("SELECT * FROM channel_policies WHERE id=?", (policy_id,)):
        raise ManagerError(404, f"策略 #{policy_id} 不存在")
    fields, args = [], []
    for key in ("priority", "source_zone", "destination_zone", "action",
                "approval_provider", "ttl_seconds"):
        if key in data:
            fields.append(f"{key}=?")
            args.append(data[key])
    if "required_scanners" in data:
        scanners = data["required_scanners"]
        if not isinstance(scanners, list) or not scanners:
            raise ManagerError(400, "至少声明一个扫描器")
        fields.append("required_scanners=?")
        args.append(json.dumps([str(s) for s in scanners]))
    if "source_cidrs" in data:
        fields.append("source_cidrs=?")
        args.append(json.dumps(_validate_cidrs(data["source_cidrs"])))
    if "approval_required" in data:
        fields.append("approval_required=?")
        args.append(1 if data["approval_required"] else 0)
    if "enabled" in data:
        fields.append("enabled=?")
        args.append(1 if data["enabled"] else 0)
    if not fields:
        raise ManagerError(400, "无可更新字段")
    fields.append("updated_at=?")
    args.append(_now())
    args.append(policy_id)
    store.transaction([(f"UPDATE channel_policies SET {','.join(fields)} WHERE id=?", tuple(args))])
    row = store.one("SELECT * FROM channel_policies WHERE id=?", (policy_id,))
    result = dict(row)
    result["required_scanners"] = json.loads(result["required_scanners"])
    result["source_cidrs"] = json.loads(result["source_cidrs"])
    return result


def delete_policy(store, policy_id: int) -> None:
    if not store.one("SELECT id FROM channel_policies WHERE id=?", (policy_id,)):
        raise ManagerError(404, f"策略 #{policy_id} 不存在")
    store.transaction([("DELETE FROM channel_policies WHERE id=?", (policy_id,))])


# ---------------------------------------------------------------------------
# 企微工作流
# ---------------------------------------------------------------------------

def list_wecom_workflows(store) -> List[Dict]:
    return [dict(row) for row in store.all("SELECT * FROM wecom_workflows ORDER BY name")]


def create_wecom_workflow(store, data: Dict, actor: str) -> Dict:
    workflow_id = str(data.get("id", "")).strip()
    name = str(data.get("name", "")).strip()
    template_id = str(data.get("template_id", "")).strip()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", workflow_id or ""):
        raise ManagerError(400, "工作流 ID 无效")
    if not name or len(name) > 128:
        raise ManagerError(400, "名称必填且 ≤128 字符")
    if not template_id:
        raise ManagerError(400, "企微模板 ID 必填")
    if store.one("SELECT id FROM wecom_workflows WHERE id=?", (workflow_id,)):
        raise ManagerError(409, f"工作流 {workflow_id} 已存在")
    secret_file = str(data.get("secret_file", "")).strip()
    if secret_file and not secret_file.startswith("/"):
        raise ManagerError(400, "凭据文件路径必须为绝对路径")
    now = _now()
    store.transaction([("INSERT INTO wecom_workflows(id,name,template_id,corp_id,agent_id,secret_file,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,1,?,?)",
                        (workflow_id, name, template_id, str(data.get("corp_id", "")).strip()[:64],
                         str(data.get("agent_id", "")).strip()[:64], secret_file, now, now))])
    return dict(store.one("SELECT * FROM wecom_workflows WHERE id=?", (workflow_id,)))


def update_wecom_workflow(store, workflow_id: str, data: Dict, actor: str) -> Dict:
    if not store.one("SELECT id FROM wecom_workflows WHERE id=?", (workflow_id,)):
        raise ManagerError(404, f"工作流 {workflow_id} 不存在")
    fields, args = [], []
    for key in ("name", "template_id", "corp_id", "agent_id", "secret_file"):
        if key in data:
            fields.append(f"{key}=?")
            args.append(str(data[key]).strip()[:255])
    if "enabled" in data:
        fields.append("enabled=?")
        args.append(1 if data["enabled"] else 0)
    if not fields:
        raise ManagerError(400, "无可更新字段")
    fields.append("updated_at=?")
    args.append(_now())
    args.append(workflow_id)
    store.transaction([(f"UPDATE wecom_workflows SET {','.join(fields)} WHERE id=?", tuple(args))])
    return dict(store.one("SELECT * FROM wecom_workflows WHERE id=?", (workflow_id,)))


def delete_wecom_workflow(store, workflow_id: str) -> None:
    if not store.one("SELECT id FROM wecom_workflows WHERE id=?", (workflow_id,)):
        raise ManagerError(404, f"工作流 {workflow_id} 不存在")
    store.transaction([("DELETE FROM wecom_workflows WHERE id=?", (workflow_id,))])
