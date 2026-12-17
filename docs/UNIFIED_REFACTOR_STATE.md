# 统一架构改造状态记录（2026-11-21）

> 本文是交接快照：改了什么、验证到什么程度、什么在运行、什么还没做。
> 权威依据见 [SINGLE_CORE_ZONE_GATEWAY_REFACTOR_EVALUATION.md](SINGLE_CORE_ZONE_GATEWAY_REFACTOR_EVALUATION.md)
> 与 [V2_INGRESS.md](V2_INGRESS.md)、[MULTI_ZONE_PROGRESS.md](MULTI_ZONE_PROGRESS.md)。

## 1. 快照摘要

| 项 | 值 |
|---|---|
| 记录日期 | 2026-11-21 |
| 测试基线 | 主环境（Python 3.14）682 项通过 / 239 项可选依赖跳过；V2 环境（Python 3.12 + fastapi/uvicorn/psycopg/pgserver 固定版）**682 项全部通过**（含真实 PostgreSQL 16.2 集成）。会话起点为 585 项 |
| Git | **全部未提交**：40 个修改 + 83 个未跟踪（其中相当部分为会话开始前已存在的遗留未提交工作，见 §6） |
| 数据库 schema | v1 SQLite 升至 v4（auth_sessions/service_tokens 去除固定区域 CHECK，旧库首启自动迁移）；V2 PostgreSQL 增至 005 |

## 2. 四阶段交付状态（全部完成）

### P1 编排与网络 ✅ `deploy/docker-unified/`
- 区域清单 `zones.env` 唯一事实来源 → `render.py` 失败关闭校验并生成 compose + nginx；
  渲染器/模板**零区域常量**（测试强制：模板整词匹配无 green/red/admin）
- 拓扑：每区域 macvlan（绑定区域网卡）+ 每网关独享 `gw-<zone>-core` 内部网（**网关互不可达**，结构测试强制）；blue 只经 Unix socket 连核心
- 能力档案（data-upload/data-download/management）决定网关路由面；渲染器另出 `zone-registry.env`（后端 `SFSS_ZONES` 片段，与部署清单同源）
- 测试：`tests/test_deploy_unified.py`（25 项，含"加区域后既有区域产物逐字节不变"）

### P2 单核心双向模式 ✅
- `SFSS_DEPLOYMENT_MODE=bidirectional`：生产需显式 `SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN=1`；socket `/run/sfss`、数据目录 `/srv/sfss`；单向互斥检查保留
- 跨区会话重放拒绝测试（单核心合并后的关键防线）
- `scripts/unify_merge.py`：双库合并（停写 WAL 检查、方向纯度、用户/配置冲突中止、审计锚点+`system.merge` 标记、强制备份、`--dry-run`）
- 测试：`tests/test_deployment_mode.py` 扩展 + `tests/test_unify_merge.py`（10 项）

### P3 区域注册表 ✅ `src/sfss/zones.py`
- `SFSS_ZONES=id:kind:capability+capability,...`（空=默认 green/red/admin），构造即校验失败关闭
- `server.py` 34 处区域字面量清零（边界/门户/方向/令牌全按能力集合）；`auth.py` 会话与令牌区域注册表化；DB v4；`agent.py --zone`；前端目录由 `/v1/me.zones` 下发
- **加区域 = 改 SFSS_ZONES + 部署清单，0 行后端代码**（`tests/test_zone_registry.py` 用 office/lab/secops 端到端验证）
- 测试：`tests/test_zones.py`（含 v3→v4 迁移）+ `tests/test_zone_registry.py`

### P4 V2 生产入口 ✅（本机可验证范围）
- **受信入口** `src/sfss/v2_ingress.py`：blue 覆盖写入的 `X-SFSS-Gateway-CN` 解析（CN 校验 + https 断言 + 非受信传输拒绝）；生产前置校验（仅 `/run/sfss-v2/*.sock`）；LDAP/本地身份适配器
- **登录会话**：`api_v2` `POST/DELETE /v2/sessions`（服务端口令验证 → `ensure_human_principal` JIT → 区域绑定 HttpOnly Cookie；登出强制 Origin+CSRF）
- **服务令牌**：`005_service_tokens.sql` + `pg_service_tokens.py`（作用域实时取自 channel_grant；令牌区域绑定受信网关，跨区重放拒绝）+ `api_v2` Bearer 优先服务令牌
- **Worker**：`sfss-v2-scan-worker` / `sfss-v2-release-worker`（生产强制受信扫描适配器模块，mock 仅开发）
- **部署件**：`sfss[v2]` 依赖组、`sfss-v2-api` 入口、`deploy/nginx/blue-v2.conf.example` + `v2-proxy.inc.example`、`docs/V2_INGRESS.md`
- 测试：`test_v2_ingress`(11) / `test_v2_sessions_api`(6) / `test_v2_service_auth_api`(5) / `test_pg_service_tokens`(9, 真实 PG) / `test_v2_workers`(8)

## 3. 前端与主题状态

- **布局**：防火墙式控制台（顶栏+深色侧边导航+数据密集内容区；14 页面 7 导航组；区域/通道矩阵一等可视化）——`src/sfss/web/index.html/app.js/styles.css`
- **主题**：XTUI 双主题令牌基线（`--xt-*`，`data-theme` 手动 + `prefers-color-scheme` 回退 + localStorage + 防闪白脚本）；顶栏/侧边栏/登录页/Toast **全部随主题切换**；登录页与控制台均有 ◐ 切换按钮（多按钮状态同步）
- **Logo**：官方横版双版切换（浅色彩色/深色白色，`/assets/*`，路由白名单+防穿越）
- **规范固化**：`.opencode/skills/sfss-theme/SKILL.md`（XTUI 基线 + SFSS 语义映射：绿区=success/红区=error/管理区=info 令牌）；仓库外另有 `xtui` skill（伙伴门户基准）

## 4. 验证基线

```sh
# 主环境（核心，无 V2 可选依赖）
cd /home/wangwei1/repo/sfss && PYTHONPATH=src python3.14 -m unittest discover -s tests -q
# → Ran 682 tests OK (skipped=239)

# V2 环境（真实 PostgreSQL 集成）
PYTHONPATH=src:tests /tmp/opencode/sfss-v2-venv/bin/python -m unittest discover -s tests -q
# → Ran 682 tests OK（含 pgserver PostgreSQL 16.2 全部仓储/文件流集成）
```

本会话修复的真缺陷（均有测试锁定）：logout 未 await 的线程池协程（撤销静默丢失）、
PG CHECK 子查询不支持、`-m` 缺 `__main__` 守卫、CSS 自定义属性别名不随主题块重解析、
配置指纹误含派生注册表对象。

## 5. 运行时状态（均为开发演示，非生产）

| 进程 | 用途 | 数据 | 停止 |
|---|---|---|---|
| :8080（PID 见 pgrep） | 前端演示：XTUI 主题 + 防火墙控制台 + 种子数据（6 对象/3 用户/1140 审计；mock 扫描器；combined 模式；admin/admin123） | `/tmp/opencode/sfss-demo-data`（已自动迁移 v4） | `kill $(pgrep -f 'port 8080')` |
| :18099 | P3 自定义区域冒烟（office/lab/secops + bidirectional） | `/tmp/opencode/sfss-zreg` | `kill $(pgrep -f 'port 18099')` |
| V2 venv | `/tmp/opencode/sfss-v2-venv`（fastapi/uvicorn/psycopg/pgserver 固定版，Python 3.12） | — | 用完可删 |
| 种子脚本 | `/tmp/opencode/seed_demo.py`（8080 演示数据重建） | — | — |

重启 8080 演示：`PYTHONPATH=src SFSS_DATA_DIR=/tmp/opencode/sfss-demo-data python3.14 -m sfss.server --port 8080`

## 6. Git 状态与提交建议

工作区 40 修改 + 83 未跟踪，**含会话开始前即存在的遗留未提交工作**（如 `deploy/docker-production-inbound/`、`docs/MULTI_ZONE_*`、`scripts/check.sh`、WeCom 桥等，见 `MULTI_ZONE_PROGRESS.md` 2026-11-15 记录）。本会话新增的核心文件：

- `src/sfss/`：`zones.py`、`v2_ingress.py`、`v2_server.py`、`v2_workers.py`、`pg_service_tokens.py`；修改 `server.py/auth.py/config.py/db.py/service.py/api_v2.py/pg_sessions.py/agent.py/web/*`
- `deploy/`：`docker-unified/`（整包）、`nginx/blue-v2.conf.example`+`v2-proxy.inc.example`、`postgresql/005_service_tokens.sql`
- `tests/`：`test_deploy_unified/test_unify_merge/test_zones/test_zone_registry/test_v2_ingress/test_v2_sessions_api/test_v2_service_auth_api/test_v2_workers/test_pg_service_tokens`
- `docs/`：`SINGLE_CORE_ZONE_GATEWAY_REFACTOR_EVALUATION.md`、`V2_INGRESS.md`、本文件；`scripts/unify_merge.py`
- `.opencode/skills/sfss-theme/`

建议按 P1/P2/P3/P4/前端主题 **分五个提交**，遗留改动单独审阅提交；提交前 `bash scripts/check.sh`。

## 7. 未完成边界（不得声称已具备）

1. **目标环境上线验收**：真实企业 mTLS、LDAPS、PostgreSQL-HA、防火墙 default-deny 取证——`docs/V2_INGRESS.md` 8 项清单与 `PRODUCTION_ACCEPTANCE.md` 均未执行
2. **V2 服务令牌管理面 HTTP 入口**（签发/撤销目前为仓储接口，管理面需独立安全评审）
3. 双系统→bidirectional 的**生产数据迁移演练**（unify_merge 已实现+测试，未在真实数据上演练）
4. V2 扫描沙箱与审批执行器的目标环境联调；P1 拓扑在真实多网卡宿主机上的防火墙实测
5. `docker-unified` 未含 updater/_LDAP 等全部生产配套（与 docker-production-inbound 对齐属迁移期工作）——2026-12-17 反向完成：
   生产部署包增加了 `bidirectional` 方向（配置封存、预检、verify、原地升级、访问白名单、冒烟齐全），双向走生产包；本目录保留为原型

## 8. 继续指引

- 补 V2 管理面：在 `pg_service_tokens` 之上加管理网关专属路由（复用 v1 `/v1/admin` 的鉴权模式），需先评审管理面信任模型
- 跑生产验收：按 `deploy/docker-production-inbound/README.md`（现有生产路径）或 `deploy/docker-unified` + bidirectional（新架构）出证据链
- 数据迁移演练：`scripts/unify_merge.py --dry-run` 先行，按 `MULTI_ZONE_ARCHITECTURE.md` 旧数据迁移节执行
