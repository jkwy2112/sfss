"""SFSS 角色定义与权限矩阵。

角色是显式的权限集合，不是布尔标志。每个角色声明：
- zones: 允许接入的区域（空=全部，由网关决定）
- capabilities: 传输能力
- admin_pages: 可访问的管理页面
- description: 中文说明

管理员 UI 和后端路由检查都消费这份矩阵。
"""

# 角色定义（按权限从高到低）
ROLES = {
    "admin": {
        "label": "平台管理员",
        "description": "全部管理权限，不可上传/下载文件",
        "zones": [],             # 空 = 不限（但管理员不参与传输）
        "capabilities": [],       # 管理员无传输能力
        "admin_pages": ["*"],     # 全部管理页面
        "can_approve": True,
        "can_transfer": False,
    },
    "security_officer": {
        "label": "安全管理员",
        "description": "管理策略/区域/通道，不可管理用户或系统配置",
        "zones": [],
        "capabilities": [],
        "admin_pages": ["zone-mgmt", "policy-mgmt", "wecom-mgmt", "governance-objects"],
        "can_approve": True,
        "can_transfer": False,
    },
    "approver": {
        "label": "审批员",
        "description": "审批外发文件，可查看审计日志",
        "zones": [],
        "capabilities": [],
        "admin_pages": ["governance-audit"],
        "can_approve": True,
        "can_transfer": False,
    },
    "auditor": {
        "label": "审计员",
        "description": "只读审计日志与扫描器状态",
        "zones": [],
        "capabilities": [],
        "admin_pages": ["governance-audit", "governance-scanners"],
        "can_approve": False,
        "can_transfer": False,
    },
    "green_user": {
        "label": "绿区用户",
        "description": "上传传入文件，下载已审批外发文件",
        "zones": ["green"],
        "capabilities": ["inbound_upload", "outbound_download"],
        "admin_pages": [],
        "can_approve": False,
        "can_transfer": True,
    },
    "red_user": {
        "label": "红区用户",
        "description": "下载已放行传入文件，提交外发",
        "zones": ["red"],
        "capabilities": ["inbound_download", "outbound_upload"],
        "admin_pages": [],
        "can_approve": False,
        "can_transfer": True,
    },
    "user": {
        "label": "普通用户",
        "description": "全部区域可用（由网关决定），可上传下载",
        "zones": [],             # 空 = 全部区域
        "capabilities": ["inbound_upload", "inbound_download",
                         "outbound_upload", "outbound_download"],
        "admin_pages": [],
        "can_approve": False,
        "can_transfer": True,
    },
    "service": {
        "label": "服务身份",
        "description": "非交互式 Agent，区域和能力由服务令牌决定",
        "zones": [],
        "capabilities": [],
        "admin_pages": [],
        "can_approve": False,
        "can_transfer": True,
    },
}

# 角色下拉选项（创建/编辑表单用，按权限排序）
ROLE_OPTIONS = [
    ("admin", "平台管理员"),
    ("security_officer", "安全管理员"),
    ("approver", "审批员"),
    ("auditor", "审计员"),
    ("green_user", "绿区用户"),
    ("red_user", "红区用户"),
    ("user", "普通用户"),
    ("service", "服务身份"),
]


def get_role(username_role: str) -> dict:
    """获取角色的权限定义；未知角色回落到普通用户。"""
    return ROLES.get(username_role, ROLES["user"])


def can_access_admin_page(username_role: str, page: str) -> bool:
    """检查角色是否可访问指定管理页面。"""
    role = get_role(username_role)
    pages = role.get("admin_pages", [])
    return "*" in pages or page in pages


def can_approve(username_role: str) -> bool:
    return get_role(username_role).get("can_approve", False)


def can_transfer(username_role: str) -> bool:
    return get_role(username_role).get("can_transfer", False)


def allowed_zones(username_role: str) -> list:
    """角色允许的区域列表；空=不限。"""
    return get_role(username_role).get("zones", [])


def is_admin(username_role: str) -> bool:
    """是否具有完整管理权限（admin 角色独有）。"""
    return username_role == "admin"
