# V2 多区域 API 生产入口（P4 第一增量）

状态：生产入口只接受 Keycloak OIDC；本地口令仅供开发。**真实 mTLS、企业 Keycloak 与
PostgreSQL 的目标环境联合验收仍未执行**（见文末清单）。契约依据：
[MULTI_ZONE_INGRESS_CONTRACT.md](MULTI_ZONE_INGRESS_CONTRACT.md)、
[MULTI_ZONE_API_CONTRACT.md](MULTI_ZONE_API_CONTRACT.md)。

## 信任路径

```text
浏览器/Agent → 区域网关(mTLS) → blue 验证网关证书并覆盖 X-SFSS-Gateway-CN
  → 权限保护的 Unix socket(/run/sfss-v2/*.sock, 0600)
  → sfss-v2-api（uvicorn，仅 Unix socket）
  → v2_ingress 校验受信头 + X-Forwarded-Proto=https（失败关闭）
  → Keycloak 授权码 + PKCE S256 → UserInfo issuer/sub → ensure_human_principal
  → PostgresSessions.issue_authenticated_human（区域绑定会话）
  → HttpOnly Cookie（__Host-sfss_v2_session，Secure/SameSite/Path=/）
```

- `X-SFSS-Gateway-CN` 由 blue 的 `proxy_set_header` **恒覆盖**（见
  `deploy/nginx/blue-v2.conf.example` + `v2-proxy.inc.example`）；客户端同名头永不透传。
- V2 不消费 `X-SFSS-Zone`/`X-SFSS-Gateway-Role`；blue 一律清空。
- 登录限速在 blue（`sfss_v2_login` 5r/m），与 v1 同策略。

## 组件

| 组件 | 说明 |
|---|---|
| `src/sfss/v2_ingress.py` | 受信 CN 头解析（失败关闭）、启动前置校验、本地开发身份适配器 |
| `src/sfss/v2_oidc.py` | HTTPS discovery、短时一次性 state、同浏览器/同网关绑定 |
| `src/sfss/api_v2.py` | `GET /v2/sessions/sso/login`（生产登录）、`POST /v2/sessions`（仅开发口令）、`DELETE /v2/sessions`（登出需 Origin+CSRF） |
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

# 3) 配置生产 OIDC
export SFSS_ENVIRONMENT=production
export SFSS_V2_DATABASE_URL=postgresql://sfss_v2@.../sfss_v2
export SFSS_V2_AUTH_BACKEND=oidc
export SFSS_V2_SSO_ISSUER_URL=https://sso.example.internal/realms/sfss
export SFSS_V2_SSO_CLIENT_ID=sfss-v2
export SFSS_V2_SSO_CLIENT_SECRET_FILE=/etc/sfss/secrets/v2-oidc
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

Keycloak 使用独立的机密客户端，开启 Standard Flow 和 PKCE S256，关闭 Direct Access Grants。
为每个门户 origin 登记精确的 `/v2/sessions/sso/callback`，不使用通配符。客户端密钥置于
绝对路径的私有文件（0400/0600，至少 32 个字符）。浏览器和 API 都须信任 issuer 的证书链。
区域网关须保留原始门户 Host，并且各级网关的 callback 日志不得记录查询串。
回调成功跳转 `/v2/context`。待处理登录存于单一 API 进程，重启后须重新登录。
主体按 `issuer#sub` 匹配，不按可改名的用户名匹配；既有开发主体不会自动合并，请显式审查权限迁移。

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
3. 真实 mTLS / 企业 Keycloak / 目标环境 PostgreSQL-HA 的上线验收（下表）；
4. 服务令牌的签发/撤销管理 HTTP 入口（当前为仓储接口，管理面需独立评审）。

## 上线验收清单（目标环境取证）

- [ ] 无证书/伪造 CN 访问 blue:8444 全部 403；有效网关 CN 通过
- [ ] `X-SFSS-Gateway-CN` 客户端直发被 blue 覆盖（抓包验证）
- [ ] 绕过 blue 直连 `/run/sfss-v2/api.sock` 仅限服务用户（socket 0600）
- [ ] 生产启动拒绝 TCP 监听与 `/run/sfss-v2` 之外的 socket 路径
- [ ] 通过 Keycloak 验证正确账号发放 Cookie、错误口令或停用账号不发放 Cookie
- [ ] Cookie 会话跨网关重放被拒（会话绑定签发网关）
- [ ] 登录限速生效（blue 5r/m）
- [ ] 迁移后 schema 版本一致；审计事件记录 principal.provision / human_session.issue
