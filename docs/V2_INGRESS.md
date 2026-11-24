# V2 多区域 API 生产入口（P4 第一增量）

> **注意（schema v13）**：LDAP 认证与 LDAP 目录同步已从 SFSS 移除，登录统一经 Keycloak SSO（`SFSS_AUTH_BACKEND=oidc`）。本文中涉及 LDAPS/LDAP 的配置步骤已失效，待按 SSO 改写；历史记录部分保持原样。

> V2 目前只剩本地开发口令表这一种身份适配器，生产入口校验会拒绝它；接入 Keycloak 的 OIDC 适配器尚未实现，在此之前 V2 不能以生产模式启动。

状态：入口适配层、登录会话与启动器已实现并通过注入式测试；**真实 mTLS、LDAP 与
PostgreSQL 的目标环境验收仍未执行**（见文末清单）。契约依据：
[MULTI_ZONE_INGRESS_CONTRACT.md](MULTI_ZONE_INGRESS_CONTRACT.md)、
[MULTI_ZONE_API_CONTRACT.md](MULTI_ZONE_API_CONTRACT.md)。

## 信任路径

```text
浏览器/Agent → 区域网关(mTLS) → blue 验证网关证书并覆盖 X-SFSS-Gateway-CN
  → 权限保护的 Unix socket(/run/sfss-v2/*.sock, 0600)
  → sfss-v2-api（uvicorn，仅 Unix socket）
  → v2_ingress 校验受信头 + X-Forwarded-Proto=https（失败关闭）
  → 身份适配器验证口令（LDAP 绑定/本地开发表）→ ensure_human_principal
  → PostgresSessions.issue_authenticated_human（区域绑定会话）
  → HttpOnly Cookie（sfss_v2_session，Secure/SameSite/Path=/）
```

- `X-SFSS-Gateway-CN` 由 blue 的 `proxy_set_header` **恒覆盖**（见
  `deploy/nginx/blue-v2.conf.example` + `v2-proxy.inc.example`）；客户端同名头永不透传。
- V2 不消费 `X-SFSS-Zone`/`X-SFSS-Gateway-Role`；blue 一律清空。
- 登录限速在 blue（`sfss_v2_login` 5r/m），与 v1 同策略。

## 组件

| 组件 | 说明 |
|---|---|
| `src/sfss/v2_ingress.py` | 受信 CN 头解析（失败关闭）、启动前置校验、LDAP/本地身份适配器 |
| `src/sfss/api_v2.py` | 新增 `POST /v2/sessions`（登录→Cookie）与 `DELETE /v2/sessions`（登出，Cookie 变更需 Origin+CSRF） |
| `src/sfss/pg_sessions.py` | 新增 `ensure_human_principal`：按 (human, external_subject) 查找或 JIT 供给；停用主体拒绝登录 |
| `src/sfss/v2_server.py` | 启动器 `sfss-v2-api`：仅 Unix socket（生产强制 `/run/sfss-v2/*.sock`）、umask 0077、开发回环 TCP 需显式 |
| `deploy/nginx/blue-v2.conf.example` | blue→V2 接入示例（CN 提取、恒覆盖、登录限速） |
| `pyproject.toml` | `sfss[v2]` 可选依赖组 + `sfss-v2-api` 入口 |

## 部署步骤

```sh
# 1) Python 3.12 环境安装 V2 组件
pip install '.[v2]'

# 2) 离线应用 PostgreSQL 迁移（001→004，见 deploy/postgresql/README.md）
psql "$SFSS_V2_DATABASE_URL" -f deploy/postgresql/001_multi_zone.sql   # 首次
# ... 002/003/004 按序

# 3) 配置（示例；LDAP 为生产形态，local 仅评估）
export SFSS_ENVIRONMENT=production
export SFSS_V2_DATABASE_URL=postgresql://sfss_v2@.../sfss_v2
export SFSS_V2_AUTH_BACKEND=ldap
export SFSS_V2_LDAP_URI=ldaps://directory.example.internal
export SFSS_V2_LDAP_USER_TEMPLATE='cn={username},ou=people,dc=example,dc=internal'
export SFSS_V2_LDAP_CA_FILE=/etc/sfss/pki/ldap-ca.pem
export SFSS_V2_ALLOWED_ORIGINS=https://portal.example.internal

# 4) 启动（systemd 单元需 ProtectSystem=strict、RuntimeDirectory=sfss-v2）
sfss-v2-api --unix-socket /run/sfss-v2/api.sock

# 5) blue 挂载 blue-v2.conf.example + v2-proxy.inc.example 并 nginx -t
# 6) Worker（扫描适配器模块由部署方评审提供，暴露 SCANNERS 字典）
export SFSS_V2_STORAGE_ROOT=/srv/sfss-v2/objects
export SFSS_V2_SCANNER_MODULE=site_scanners          # 生产禁用 mock
sfss-v2-scan-worker --interval 5 &
sfss-v2-release-worker --interval 5 &
```

服务令牌（Agent 自动化）：`pg_service_tokens.ServiceTokens.issue/revoke` 签发与撤销
（绑定服务主体 + 区域；通道/动作作用域实时取自 channel_grant），API 侧 Bearer 优先按
服务令牌认证。签发/撤销的管理 HTTP 入口需独立评审后另行提供。

## 已验证与未验证边界

**本机已实测**（Python 3.12 + fastapi/uvicorn/psycopg/pgserver 固定版环境）：
`tests/test_v2_ingress.py`（受信解析/失败关闭/身份适配器）、
`tests/test_v2_sessions_api.py`（登录 Cookie/CSRF/登出/停用主体）、
`tests/test_v2_service_auth_api.py`（Bearer 服务令牌/区域绑定/Cookie 隔离）、
`tests/test_pg_service_tokens.py`（真实 PostgreSQL：签发/撤销/过期/跨区重放拒绝/
channel_grant 实时收窄）、`tests/test_v2_workers.py`（扫描适配器装载与失败关闭）、
以及既有全部 V2 仓储/ASGI/真实文件流测试——V2 环境全量 682 项通过。

**仍未完成（不得声称已具备）**：
1. ~~V2 服务令牌~~ ✅ 已实施（schema 005 + `pg_service_tokens` + Bearer 认证路径；
   作用域实时取自 channel_grant，令牌区域绑定受信网关）；
2. ~~Worker 编排入口~~ ✅ 已实施（`sfss-v2-scan-worker` / `sfss-v2-release-worker`，
   生产强制受信扫描适配器模块、mock 仅限开发）；
3. 真实 mTLS / 企业 LDAP / 目标环境 PostgreSQL-HA 的上线验收（下表）；
4. 服务令牌的签发/撤销管理 HTTP 入口（当前为仓储接口，管理面需独立评审）。

## 上线验收清单（目标环境取证）

- [ ] 无证书/伪造 CN 访问 blue:8444 全部 403；有效网关 CN 通过
- [ ] `X-SFSS-Gateway-CN` 客户端直发被 blue 覆盖（抓包验证）
- [ ] 绕过 blue 直连 `/run/sfss-v2/api.sock` 仅限服务用户（socket 0600）
- [ ] 生产启动拒绝 TCP 监听与 `/run/sfss-v2` 之外的 socket 路径
- [ ] 真实 LDAPS 登录：正确口令获 Cookie、错误口令统一 401、停用账号拒绝
- [ ] Cookie 会话跨网关重放被拒（会话绑定签发网关）
- [ ] 登录限速生效（blue 5r/m）
- [ ] 迁移后 schema 版本一致；审计事件记录 principal.provision / human_session.issue
