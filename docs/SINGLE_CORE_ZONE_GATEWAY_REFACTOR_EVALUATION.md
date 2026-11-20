# 单核心容器 + 每区域网关容器架构改造评估

状态：代码修改已全部实施（P1–P4）。当前快照与交接记录见
[UNIFIED_REFACTOR_STATE.md](UNIFIED_REFACTOR_STATE.md)。

状态：代码修改评估（基于 codegraph 对当前代码的分析），尚未实施。本文不改变现有生产验收结论；实施前必须按 [PRODUCTION_ACCEPTANCE.md](PRODUCTION_ACCEPTANCE.md) 重新取证。

## 1. 目标架构

```text
 绿区网络(NIC1)          红区网络(NIC2)         管理网络(NIC3)        [未来新区网络(NICn)]
      │                      │                     │                     │
 ┌────▼─────┐   ┌────────────▼───┐   ┌─────────────▼──┐   ┌─────────────▼──┐
 │green-gw  │   │red-gw          │   │admin-gw        │   │<zone>-gw        │
 │nginx 容器│   │nginx 容器      │   │nginx 容器      │   │同一模板实例化   │
 └─┬─────┬──┘   └─┬─────────┬────┘   └─┬────────┬─────┘   └─┬─────────┬────┘
   │macvlan只挂 │  │macvlan只挂    │     │macvlan只挂      │    │
   │区域NIC     │  │区域NIC        │     │区域NIC          │    │
   │           │  │              │     │                │    │
 gw-green-core│  gw-red-core    │     gw-admin-core    │    gw-<zone>-core
 (独立内部网) │  (独立内部网)   │     (独立内部网)     │    (独立内部网)
   └─────┬─────┴────────┬──────┴──────────┬──────────┴─────────┬──────┘
         └──────────────┴───────┬─────────┴────────────────────┘
                        ┌───────▼────────┐
                        │ sfss-core 单容器│  绿区传入(inbound) + 红区外发(outbound)
                        │ Unix socket    │  双工作流共用一套 DB/存储/扫描/审批
                        └──┬─────────┬───┘
                     scanner-net  identity-net
                       clamav        LDAPS
```

三个要点与现状的对应：

1. **红区外发与绿区传入合并进一个核心容器** —— 当前是两套独立系统（`SFSS_DEPLOYMENT_MODE=inbound` / `outbound`），生产模式显式拒绝合并（`config.py:465`）。
2. **每个隔离区网卡绑定一个网关容器** —— 当前 green/red/admin 三个网关容器共用一个 `BIND_ADDRESS` 和同一 `gateway` docker 网络（`deploy/docker-production-inbound/compose.yaml`）；[MULTI_ZONE_ARCHITECTURE.md](MULTI_ZONE_ARCHITECTURE.md) 已明确指出这一点尚未实现。
3. **不同网关容器互相隔离** —— 当前三个网关同处 `172.29.10.0/24`，二层互通，网关之间没有隔离。

## 2. 现状关键代码事实（评估依据）

| 事实 | 位置 | 对改造的影响 |
|---|---|---|
| 生产拒绝 combined 模式 | `src/sfss/config.py:465`（`production requires a single-purpose inbound or outbound deployment mode`） | 单容器双向必须新增部署模式并重审该拒绝理由 |
| 工作流开关已支持双向 | `src/sfss/service.py:87` `workflow_enabled`：`combined` 时 inbound+outbound 全开；`server.py:1751/1857` 的 job kinds 与 handlers 也已支持 combined | 核心逻辑基本现成，改动集中在"生产准许"与路径/边界 |
| 双系统 fail-closed 互斥检查 | `src/sfss/server.py:1760` `_validate_deployment_database_scope` | 合并后此检查失效（需保留给单向模式），数据迁移必须显式映射 |
| socket/数据目录按模式命名 | `server.py:1819`（`/run/sfss-{mode}`）、compose 挂载 `/srv/sfss-inbound` | 需要新的单容器路径约定（如 `/srv/sfss`、`/run/sfss`） |
| 网关角色/区域硬编码 `{"green","red","admin"}` | `server.py:472-489`（`enforce_gateway_boundary`）、`server.py:713`（门户路径）、`server.py:1264-1496`（约 20 处方向↔区域映射） | 增加新区的主要代码障碍，需改为注册表驱动 |
| 会话/令牌区域硬编码 | `auth.py:22` `HUMAN_SESSION_ZONES`、`auth.py:66` 令牌签发 `zone not in {"green","red"}` | 同上 |
| Agent 令牌 scope 映射硬编码 | `agent.py`（green/inbound_upload 等 4 组合） | 需泛化为 zone×capability |
| 前端门户硬编码 | `src/sfss/web/app.js`（24 处 green/red） | 门户渲染需注册表/接口驱动 |
| nginx 配置手写 12 份 | `deploy/nginx/*`（CN→role map、每网关 proxy inc） | 需收敛为单模板 + 每区域变量 |
| 网关容器共享网络 | `deploy/docker-production-inbound/compose.yaml`：green/red/admin 全在 `networks: [gateway]`，`ports` 绑同一 `BIND_ADDRESS` | 需改为每区域 macvlan + 每网关独立 core 网 |
| V2 多区域数据模型已存在且区域无关 | `deploy/postgresql/001_multi_zone.sql`（zone/gateway/channel/policy_version/transfer）、`zone_policy.py`、`pg_transfers.py` | 增加 N 区域的正确目标形态；尚未接 HTTP 入口 |

## 3. 代码修改评估（按层）

### 3.1 部署编排层（deploy/）——工作量最大但风险最低

> **状态：已实施**（`deploy/docker-unified/`，见其 README；测试 `tests/test_deploy_unified.py`）。
> 实现方式：区域清单 `zones.env` 为唯一事实来源，`render.py` 失败关闭校验后生成 compose 与全部 nginx 配置；渲染器与模板**零区域常量**（仅保留两个跨层契约值：管理面角色 `admin` 与 `/v1/admin/` API 前缀，测试单独锁定）。每网关互不共享网络、blue 只经 Unix socket 连核心由结构测试强制；加区域后既有区域产物逐字节不变由专门测试保证。

**目标拓扑**（改造 `deploy/docker-production-inbound/` 为新的 `deploy/docker-unified/`，或参数化原目录）：

- 每区域一个 **macvlan 网络**绑定宿主机对应 NIC：`driver_opts: {parent: ${GREEN_NIC}}`，网关容器在区域网内取静态 IP，`internal: false` 只对该区域网放行。
- 每网关一个 **独立内部网络** `gw-<zone>-core`（`internal: true`），成员只有 {该网关, blue 入口}。网关之间无共同二层，天然互不可达；blue 入口容器加入全部 `gw-*-core` 网络。
- blue 入口仍只经 **Unix socket** 连核心容器；核心容器加入 scanner/identity 网络，不加入任何区域网。
- 宿主机防火墙显式 default-deny FORWARD，验证 macvlan 间无主机层路由绕过（[MULTI_ZONE_ARCHITECTURE.md](MULTI_ZONE_ARCHITECTURE.md) 网络节的要求原样适用）。

**修改点**：
1. `compose.yaml`：删除共享 `gateway` 网络与共享 `BIND_ADDRESS`；新增 per-zone macvlan + `gw-<zone>-core`；green/red/admin 服务用 `x-zone-gateway` 锚点统一。
2. `deploy/nginx/`：12 份手写 conf 收敛为 1 份网关模板 + 1 份 blue 入口模板，区域差异（监听地址、CN→zone 映射、上游别名、证书路径）全部变量化。mTLS CN 仍是唯一区域信任来源，`X-SFSS-Zone`/`X-SFSS-Gateway-Role` 仍由 blue 覆盖写入（保持 `enforce_gateway_boundary` 的信任模型不变）。
3. `deploy/docker-production-inbound/manage.py`、`answers.env.example`、smoke-test：改为单核心容器 + N 网关清单驱动。

**估计**：编排+模板 2~4 人日；跨网关隔离与绕过验证（防火墙、伪造 CN、跨区会话拒绝）另计 2~3 人日取证。

### 3.2 部署模式层——单容器双向的核心开关

> **状态：已实施**。`SFSS_DEPLOYMENT_MODE=bidirectional` 复用 combined 运行时语义并可进生产，
> 前提是显式设置 `SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN=1`（放弃双系统故障域隔离是必须声明的决策）。
> socket/数据目录约定 `/run/sfss`、`/srv/sfss`；单向模式的互斥检查保留；
> `scripts/unify_merge.py` 提供失败关闭的双库合并（停写/纯度/冲突检查 + 审计锚点 + 备份）。

**方案**：新增显式模式 `SFSS_DEPLOYMENT_MODE=bidirectional`（复用 combined 的全部运行时语义，但走独立命名与验收），而不是悄悄放开 combined 进生产——保留"combined 仅开发"的文档与测试语义，避免破坏现有 `test_deployment_mode.py` 的安全断言。

**修改点**：
1. `config.py:397` 允许 `bidirectional`；`:465` 生产拒绝清单移除 `bidirectional`，但要求显式确认变量（如 `SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN=1`），把"放弃双系统故障域隔离"变成一个必须显式声明的决策。
2. `service.py:88` `workflow_enabled`：`{"combined", direction}` → `{"combined", "bidirectional", direction}`。
3. `server.py:1751/1857`：job kinds 与 handlers 增加 bidirectional 分支（等同 combined）。
4. `server.py:1819` socket 父目录：`bidirectional` → `/run/sfss`；数据目录约定 `/srv/sfss`。
5. `server.py:1760` `_validate_deployment_database_scope`：bidirectional 直接返回（与 combined 一致）；**保留** inbound/outbound 的互斥检查。
6. 会话 Cookie：原两系统靠不同 DNS 名隔离 Cookie；合并后同一分区 DNS 域名解析到不同区域 NIC IP，`auth.py:184` 的会话区域绑定（`row["zone"] != requested_zone` 拒绝）成为唯一防线——必须补"同域名跨区域 Cookie 重放被拒"的测试。
7. 数据迁移工具：两套 SQLite（`/srv/sfss-inbound`、`/srv/sfss-outbound`）→ 一套，按 [MULTI_ZONE_ARCHITECTURE.md](MULTI_ZONE_ARCHITECTURE.md) "旧数据迁移"节执行显式映射（inbound→green→red、outbound→red→green）、停写/备份/试迁移/审计锚点核对。**这是全改造风险最高的一步。**

**估计**：模式开关与测试 2~3 人日；迁移工具+演练 3~5 人日。

### 3.3 区域注册表层——增加新区域便利性的关键

> **状态：已实施**。`src/sfss/zones.py` 是区域唯一事实来源：`SFSS_ZONES` 环境变量按
> `id:kind:capability+capability` 语法声明区域（空值=默认 green/red/admin），构造即校验、失败关闭。
> server.py 边界/门户/方向检查、auth.py 会话与令牌区域、DB v4（去除 auth_sessions/service_tokens
> 固定区域 CHECK）、agent `--zone`、前端区域目录（/v1/me 下发）全部改为注册表驱动。
> 加区域 = 改 `SFSS_ZONES` + 部署清单，0 行代码（`tests/test_zone_registry.py` 端到端验证）。

现状：区域身份散落在 4 个 Python 文件（约 34 处 `"green"/"red"` 字面量）、nginx map、compose 服务名和前端里。加一个"实验室区"要改 6+ 处。

**方案**：引入单一事实来源 **ZoneRegistry**（第一阶段 env/JSON，第二阶段直接落到 V2 的 `sfss_v2.zone`/`gateway`/`channel` 表）：

```python
# 概念示意，非最终实现
@dataclass(frozen=True)
class ZoneDescriptor:
    id: str                      # "green" / "red" / "lab" ...
    kind: str                    # "data" | "management"
    capabilities: FrozenSet[str] # {"inbound_upload","outbound_download"} 等
    portal: bool                 # 是否有独立门户路径
    gateway_cn: str              # nginx mTLS CN，与 Gateway 表对应
```

**逐文件去硬编码**：
1. `server.py:enforce_gateway_boundary`（472-489）：`{"green","red","admin"}` 与门户路径判断改为 registry 查询；"management 网关不能断言数据区域"改为 `kind` 判断。
2. `server.py:713` 门户分发、`server.py:1264-1266` 权限矩阵、`1334-1496` 的 `required_zone = "green" if direction=="inbound" else ...` 系列：方向↔区域的强绑定改为"区域 capability + 通道授权"判断。注意 v1 模型把区域与方向强耦合（绿=传入、红=外发），新区若要双向收发，v1 语义不够，这正是 V2 Channel 模型解决的问题（见 3.4）。
3. `auth.py:22` `HUMAN_SESSION_ZONES`、`auth.py:66` 令牌签发区域校验：registry 驱动；`zone_policy.py` 已是区域无关的纯函数，直接复用其 `Zone`/`Gateway`/`gateway_zone()`。
4. `agent.py` scope 映射：`zone × capability` 组合泛化。
5. `web/app.js`：门户由 `/v1/...` 返回的区域/能力信息渲染，`/green`、`/red` 路由保留为兼容别名。
6. 部署侧（见 3.1）：新区域 = 1 个 env 条目（zone id、NIC、网段、网关 CN）+ 自动实例化 macvlan/网关/nginx conf/blue 接入。

**估计**：registry + server/auth 去硬编码 + 测试 5~8 人日；前端 2~3 人日；agent 1~2 人日。

### 3.4 长期形态：完成 V2 多区域接线（建议作为第 4 阶段而非本次范围）

`sfss_v2` schema（zone/gateway/channel/policy_version/transfer）与 `pg_*` Repository、`zone_policy.py` 已经是区域无关且通道化的：增加区域 = `INSERT zone/gateway` + `INSERT channel`（默认不互通）+ 起一个网关容器，无需改代码。当前缺口是 V2 尚未接真实 HTTP 入口（[MULTI_ZONE_INGRESS_CONTRACT.md](MULTI_ZONE_INGRESS_CONTRACT.md)）。本次改造应把"区域是数据不是代码"作为方向，避免在 v1 上做过多一次性硬编码修补。

## 4. 安全影响（必须显式接受的部分）

1. **放弃双系统故障域隔离**：现设计使单个蓝区主机失陷不波及另一方向（独立 CA/LDAP 绑定/审计链）。合并后单容器失陷 = 双向数据+审批凭据同时暴露。补偿控制：每区域网关网络隔离成为主要网络隔离手段；每区域网关 CA 仍独立；代码层 `require_workflow` 的路由/scope 隔离保留；存储仍按 `objects/` 与 `outbound/` 分目录封存。
2. **共享扫描与队列容量**：双向共用 clamav/队列/磁盘预留，容量规划需按双向峰值重测（SQLite 单节点队列本就是单故障域）。
3. **网关互隔离依赖宿主机**：Docker macvlan 隔离不等于主机级隔离（文档既有结论）；"无跨区路由"必须实测取证，不能只看 compose。
4. **同域名 Cookie**：合并后跨区域会话隔离完全依赖服务端区域绑定校验，需新增对应验收项。

## 5. 工作量汇总与节奏

| 阶段 | 内容 | 估计 | 风险 |
|---|---|---|---|
| P1 编排与网络 ✅ 已实施 | 单核心 compose、per-zone macvlan、网关互隔离、nginx 模板化（`deploy/docker-unified/`，25 项测试） | 4~7 人日 | 低（不动核心逻辑） |
| P2 部署模式 ✅ 已实施 | `bidirectional` 模式（显式接受统一故障域）、socket/路径、跨区会话重放测试、`scripts/unify_merge.py` 双系统合并工具（34 项测试） | 5~8 人日 | 高（迁移） |
| P3 区域注册表 ✅ 已实施 | `src/sfss/zones.py` 注册表 + `SFSS_ZONES` 清单；server/auth 全部能力化；DB v4 去除固定区域 CHECK；Agent `--zone`；前端目录服务端下发（41 项新测试） | 8~13 人日 | 中 |
| P4 V2 接线 ✅ 已完成（本机可验证范围） | 生产可信入口（`v2_ingress`）、登录会话（`POST/DELETE /v2/sessions`）、**V2 服务令牌**（schema 005 + `pg_service_tokens` + Bearer 认证，作用域实时取自 channel_grant）、**Worker 启动器**（`sfss-v2-scan-worker`/`sfss-v2-release-worker`，生产强制受信扫描适配器）、blue v2 nginx 示例。V2 环境全量 682 项测试通过（含真实 PostgreSQL 16.2 集成）。剩余：目标环境 mTLS/LDAP/HA 验收与服务令牌管理面 HTTP 入口（`docs/V2_INGRESS.md` 清单） | 已完成主要增量 | — |

顺序建议：P1 可先行独立验收（即便仍跑两个核心容器，网络隔离改造单独成立）；P2 迁移放最后切换；P3 与 P1/P2 并行开发。新增一个区域在 P3 完成后的成本目标：**0 行 Python 代码**，仅 1 个 zone 描述条目 + 1 个网关容器实例 + 数据库通道配置。

## 6. 前端已按防火墙风格重构（已实施）

控制台已改为防火墙式布局，与上述区域模型对齐（`src/sfss/web/index.html` / `app.js` / `styles.css`）：

- **侧边栏导航**仿防火墙控制台：仪表盘 / 文件传输（传入·绿⇒红、外发·红⇒绿）/ 区域 / 策略 / 审批 / 监控（对象处置、活动会话、审计日志、扫描器）/ 系统（传输配置、用户与服务身份、服务令牌、目录同步）；按角色（平台管理员/审批员）、按部署模式、按当前区域裁剪可见项。
- **顶栏区域徽标**展示网关认证的当前接入区域——区域不可由用户切换，与防火墙"接口决定信任"一致；原 /green、/red、/admin 门户语义与自动跳转逻辑保留。
- **区域总览页**仿防火墙接口列表：区域（信任边界）、网关证书身份、允许操作、在线状态，以及跨区通道矩阵（默认拒绝、显式放行）。
- **策略页**仿防火墙策略表：每条通道一行（源区域 → 目的区域、允许分类、检查动作、审批提供者与超时、下载有效期、来源 IP 范围、启用状态），由现有 `/v1/admin/outbound-policy` 与 `/v1/admin/network-policy` API 驱动。
- 前端区域/通道目录数据驱动（`zoneCatalog` / `channelCatalog`）：加新区 = 加目录条目，UI 结构零改动；后端区域注册表（3.3 节）落地后可无缝切到服务端下发。
- 后端无改动：全部 API、信任边界与门户测试保持原语义（585 项测试通过）。
