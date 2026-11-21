"""SFSS 数据库驱动角色服务 — 全部角色可配置，无硬编码。

角色和权限都存在 roles 表中，管理员可通过 API 完整 CRUD。
唯一保护：is_system=1 的角色不可删除（防止锁定系统）。

权限检查入口：
    has_page(store, user_role, page)      → 该角色能否访问某管理页面
    can_approve(store, user_role)           → 该角色能否审批
    can_transfer(store, user_role)          → 该角色能否上传/下载
    is_admin(store, user_role)              → 是否有 "*" 全部管理权限
"""
from __future__ import annotations

import json
from typing import Dict, List, Optional


def _parse_list(raw) -> list:
    if isinstance(raw, list):
        return raw
    try:
        return json.loads(raw or "[]")
    except (ValueError, TypeError):
        return []


def get_role(store, role_id: str) -> Optional[Dict]:
    """从数据库获取角色定义。"""
    row = store.one("SELECT * FROM roles WHERE id=? AND enabled=1", (role_id,))
    if not row:
        return None
    role = dict(row)
    role["capabilities"] = _parse_list(role.get("capabilities"))
    role["admin_pages"] = _parse_list(role.get("admin_pages"))
    return role


def get_all_roles(store) -> List[Dict]:
    """获取全部启用的角色，按 sort_order 排序。"""
    roles = []
    for row in store.all("SELECT * FROM roles WHERE enabled=1 ORDER BY sort_order, id"):
        role = dict(row)
        role["capabilities"] = _parse_list(role.get("capabilities"))
        role["admin_pages"] = _parse_list(role.get("admin_pages"))
        roles.append(role)
    return roles


def has_page(store, user_role: str, page: str) -> bool:
    """检查角色是否可访问指定管理页面。"""
    role = get_role(store, user_role)
    if not role:
        return False
    pages = role.get("admin_pages", [])
    return "*" in pages or page in pages


def can_approve(store, user_role: str) -> bool:
    role = get_role(store, user_role)
    return bool(role and role.get("can_approve"))


def can_transfer(store, user_role: str) -> bool:
    role = get_role(store, user_role)
    if not role:
        return True  # 无角色定义时默认允许（兼容旧用户）
    return bool(role.get("can_transfer", True))


def is_admin(store, user_role: str) -> bool:
    """是否有全部管理权限（admin_pages 含 "*"）。"""
    role = get_role(store, user_role)
    return bool(role and "*" in role.get("admin_pages", []))


def has_capability(store, user_role: str, capability: str) -> bool:
    """检查角色是否具有某项传输能力。"""
    role = get_role(store, user_role)
    if not role:
        return True  # 无角色定义时默认允许
    caps = role.get("capabilities", [])
    return capability in caps


# ── CRUD ──

def validate_role_id(role_id: str) -> bool:
    import re
    return bool(re.fullmatch(r"[a-z][a-z0-9_]{1,30}", role_id or ""))


def create_role(store, data: dict, actor: str) -> Dict:
    """创建角色。is_system 只能由数据库种子设置，API 不允许创建系统角色。"""
    role_id = str(data.get("id", "")).strip()
    label = str(data.get("label", "")).strip()
    if not validate_role_id(role_id):
        raise ValueError("角色 ID 须为小写字母/数字/下划线（2-31 字符）")
    if not label or len(label) > 64:
        raise ValueError("角色名称必填且 ≤64 字符")
    if store.one("SELECT id FROM roles WHERE id=?", (role_id,)):
        raise ValueError(f"角色 {role_id} 已存在")
    import time
    now = int(time.time())
    store.transaction([(
        "INSERT INTO roles(id,label,description,capabilities,admin_pages,"
        "can_approve,can_transfer,is_system,enabled,sort_order,created_at,updated_at) "
        "VALUES(?,?,?,?,?,?,?,0,1,100,?,?)",
        (role_id, label, str(data.get("description", ""))[:255],
         json.dumps(data.get("capabilities", [])),
         json.dumps(data.get("admin_pages", [])),
         1 if data.get("can_approve") else 0,
         1 if data.get("can_transfer", True) else 0,
         now, now))])
    role = get_role(store, role_id)
    return role


def update_role(store, role_id: str, data: dict, actor: str) -> Dict:
    """更新角色。is_system=1 的角色不可移除 admin_pages 中的 "*"。"""
    existing = store.one("SELECT * FROM roles WHERE id=?", (role_id,))
    if not existing:
        raise ValueError(f"角色 {role_id} 不存在")
    fields, args = [], []
    for key in ("label", "description"):
        if key in data:
            fields.append(f"{key}=?")
            args.append(str(data[key]).strip()[:255])
    if "capabilities" in data:
        fields.append("capabilities=?")
        args.append(json.dumps(data["capabilities"]))
    if "admin_pages" in data:
        new_pages = data["admin_pages"]
        if existing["is_system"] and "*" not in new_pages:
            raise ValueError("系统角色不可移除全部管理权限")
        fields.append("admin_pages=?")
        args.append(json.dumps(new_pages))
    if "can_approve" in data:
        fields.append("can_approve=?")
        args.append(1 if data["can_approve"] else 0)
    if "can_transfer" in data:
        fields.append("can_transfer=?")
        args.append(1 if data["can_transfer"] else 0)
    if "enabled" in data:
        if existing["is_system"] and not data["enabled"]:
            raise ValueError("系统角色不可停用")
        fields.append("enabled=?")
        args.append(1 if data["enabled"] else 0)
    if "sort_order" in data:
        fields.append("sort_order=?")
        args.append(int(data["sort_order"]))
    if not fields:
        raise ValueError("无可更新字段")
    import time
    fields.append("updated_at=?")
    args.append(int(time.time()))
    args.append(role_id)
    store.transaction([(f"UPDATE roles SET {','.join(fields)} WHERE id=?", tuple(args))])
    return get_role(store, role_id)


def delete_role(store, role_id: str) -> None:
    """删除角色。is_system=1 不可删除；被用户引用时不可删除。"""
    existing = store.one("SELECT * FROM roles WHERE id=?", (role_id,))
    if not existing:
        raise ValueError(f"角色 {role_id} 不存在")
    if existing["is_system"]:
        raise ValueError("系统角色不可删除")
    in_use = store.one("SELECT username FROM users WHERE role=? LIMIT 1", (role_id,))
    if in_use:
        raise ValueError(f"角色被用户 {in_use['username']} 使用，先变更用户角色")
    store.transaction([("DELETE FROM roles WHERE id=?", (role_id,))])
