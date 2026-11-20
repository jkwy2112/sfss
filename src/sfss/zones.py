"""区域注册表：区域是数据，不是代码。

P3 之前 server/auth 中硬编码的 {"green","red","admin"} 集合在这里收敛为
一个显式注册表。默认注册表保持既有语义；`SFSS_ZONES` 环境变量按同一语法
声明自定义区域集合，新增区域不再需要修改任何后端代码。

语法（逗号分隔，每区域一项）::

    id:kind[:capability+capability...]

- id   : 小写字母/数字/连字符，且不得与固定服务名冲突；
- kind : data（业务区）或 management（管理面）；
- capability（仅 data 区）：inbound_upload / inbound_download /
  outbound_upload / outbound_download 至少一项，`+` 连接。

默认值等价于：
    green:data:inbound_upload+outbound_download,
    red:data:inbound_download+outbound_upload,
    admin:management
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import FrozenSet, Optional, Tuple

CAPABILITIES = ("inbound_upload", "inbound_download", "outbound_upload", "outbound_download")
DATA_KIND = "data"
MANAGEMENT_KIND = "management"
KINDS = (DATA_KIND, MANAGEMENT_KIND)
# 与容器内固定服务名/网络名冲突的保留字（P1 渲染器同款约束）。
RESERVED_IDS = frozenset({"core", "blue", "clamav", "updater", "scanner", "identity", "updates"})
# 开发控制台伪区域：无网关时的本地入口，不属于部署区域。
DEVELOPMENT_ZONE = "development"
MANAGEMENT_ROLE = "admin"

ZONE_ID_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,30}\Z")
DEFAULT_SPEC = ",".join((
    f"green:{DATA_KIND}:inbound_upload+outbound_download",
    f"red:{DATA_KIND}:inbound_download+outbound_upload",
    f"admin:{MANAGEMENT_KIND}",
))


class ZoneSpecError(ValueError):
    """区域清单不合规：启动必须失败关闭。"""


@dataclass(frozen=True)
class ZoneDescriptor:
    id: str
    kind: str
    capabilities: FrozenSet[str] = frozenset()

    @property
    def is_data(self) -> bool:
        return self.kind == DATA_KIND

    @property
    def is_management(self) -> bool:
        return self.kind == MANAGEMENT_KIND


class ZoneRegistry:
    """区域注册表：边界校验、门户路由、能力查询的唯一事实来源。"""

    def __init__(self, zones: Tuple[ZoneDescriptor, ...]):
        by_id = {}
        for zone in zones:
            if zone.id in by_id:
                raise ZoneSpecError(f"duplicate zone id {zone.id!r}")
            by_id[zone.id] = zone
        self.zones = tuple(zones)
        self._by_id = by_id

    # ── 查询 ──────────────────────────────────────────────
    @property
    def ids(self) -> FrozenSet[str]:
        return frozenset(self._by_id)

    @property
    def data_ids(self) -> FrozenSet[str]:
        return frozenset(zone.id for zone in self.zones if zone.is_data)

    @property
    def management_ids(self) -> FrozenSet[str]:
        return frozenset(zone.id for zone in self.zones if zone.is_management)

    @property
    def session_ids(self) -> FrozenSet[str]:
        """人工会话可绑定的入口：全部区域 + 开发控制台。"""
        return self.ids | {DEVELOPMENT_ZONE}

    def descriptor(self, zone_id: str) -> Optional[ZoneDescriptor]:
        return self._by_id.get(zone_id)

    def is_data(self, zone_id: str) -> bool:
        zone = self._by_id.get(zone_id)
        return bool(zone and zone.is_data)

    def is_management(self, zone_id: str) -> bool:
        zone = self._by_id.get(zone_id)
        return bool(zone and zone.is_management)

    def zones_with(self, capability: str) -> FrozenSet[str]:
        """具备某能力（如 inbound_upload）的区域集合。"""
        return frozenset(zone.id for zone in self.zones if capability in zone.capabilities)

    def capabilities_of(self, zone_id: str) -> FrozenSet[str]:
        zone = self._by_id.get(zone_id)
        return zone.capabilities if zone else frozenset()

    def as_public_list(self) -> list:
        """前端目录：区域/类型/能力（不含内部路径）。"""
        return [{"id": zone.id, "kind": zone.kind,
                 "capabilities": sorted(zone.capabilities)} for zone in self.zones]


@lru_cache(maxsize=16)
def _parse(spec: str) -> ZoneRegistry:
    zones = []
    for raw in spec.split(","):
        item = raw.strip()
        if not item:
            raise ZoneSpecError("empty zone entry in SFSS_ZONES")
        pieces = item.split(":")
        if len(pieces) not in (2, 3):
            raise ZoneSpecError(f"zone {item!r} must be id:kind[:capabilities]")
        zone_id, kind = pieces[0].strip(), pieces[1].strip()
        capabilities: FrozenSet[str] = frozenset()
        if len(pieces) == 3:
            capabilities = frozenset(piece.strip() for piece in pieces[2].split("+") if piece.strip())
        if not ZONE_ID_PATTERN.fullmatch(zone_id):
            raise ZoneSpecError(f"invalid zone id {zone_id!r}")
        if zone_id in RESERVED_IDS:
            raise ZoneSpecError(f"zone id {zone_id!r} collides with a fixed service name")
        if kind not in KINDS:
            raise ZoneSpecError(f"zone {zone_id!r} kind must be one of {', '.join(KINDS)}")
        if kind == MANAGEMENT_KIND and capabilities:
            raise ZoneSpecError(f"management zone {zone_id!r} cannot declare transfer capabilities")
        unknown = capabilities - frozenset(CAPABILITIES)
        if unknown:
            raise ZoneSpecError(f"zone {zone_id!r} declares unknown capabilities {sorted(unknown)}")
        if kind == DATA_KIND and not capabilities:
            raise ZoneSpecError(f"data zone {zone_id!r} must declare at least one capability")
        zones.append(ZoneDescriptor(zone_id, kind, capabilities))
    registry = ZoneRegistry(tuple(zones))
    if not registry.data_ids:
        raise ZoneSpecError("at least one data zone is required")
    if not registry.management_ids:
        raise ZoneSpecError("at least one management zone is required")
    return registry


def parse_zones(spec: str) -> ZoneRegistry:
    """解析区域清单；空串使用默认（green/red/admin）。"""
    return _parse(spec.strip() or DEFAULT_SPEC)
