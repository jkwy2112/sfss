# 入站系统（文件上传网关）生产部署进度快照

记录日期：2026-10-15（第二次更新：参数配置任务会话）；2026-11-09（第三次更新：多红区扩展决策）。依据：`docs/DOCKER_INBOUND_ACCEPTANCE.md`、`docs/PRODUCTION_ACCEPTANCE.md`、`docs/REMEDIATION_PLAN.md`、`deploy/docker-production-inbound/README.md`、`deploy/production/INBOUND-3HOST-RUNBOOK.md`。

## 当前状态（一句话）

生产模式部署包已完成开发与单机隔离验收，处于 **production candidate** 状态；按 `docs/PRODUCTION_ACCEPTANCE.md` 的标准，正式生产放行仍为 **blocked**——目标环境（真实 AD、正式 PKI、物理分区、负载）的实测证据目前为零。

当前进行中：**为 Docker 单机生产包生成"待填模板 + 生产默认值"的参数配置**。用户已确认路径与方式，代码勘察已完成，交付物尚未落盘（本会话未修改任何文件）。

## 多红区扩展决策（2026-11-09 会话，已定案）

需求：扩展到更多红区（首个场景：实验室），新区域复用本套系统。已确认前提：实验室与总部**同一 AD**；实验室为**独立信任边界**。

结论：**每区一套独立入站实例**（复用 `deploy/docker-production-inbound/` 部署包）——

- 排除"同实例加红区网关"：独立信任边界下共享蓝核 = 合并信任域（同一审计链、同一全局策略、无法按区独立止血）。
- 排除"单实例多区域标签"：代码 zone 只是方向角色（green/red/admin 硬编码，`server.py:463-490`、`auth.py:22`），数据隔离靠个人空间（身份）而非区域；无差异化策略需求前不做架构演进。
- 同一 AD 可作为各实例身份源（`SFSS_LDAP_URI` 相同），但 LDAP 同步绑定账号、HMAC 密钥、证书、应答文件按实例独立。

完整决策、新实例开通清单（目录/PKI/凭据/管理面/域名命名五项）与关联 UX 项（IdP SSO，未排期）见 **`docs/REMEDIATION_PLAN.md` E3 节**。后续新区域上线时直接按该清单执行。

## 本会话进展（2026-10-15 参数配置任务）

### 已确认决策（用户选择）

1. 部署路径：**`deploy/docker-production-inbound/` Docker 单机生产包**（非三主机 runbook）。
2. 参数来源：**生成待填模板 + 生产默认值**——站点真实值处标 CHANGE-ME，附填写说明与校验方法；真实环境值由用户后续填写。

### 勘察结论（参数体系全貌，写交付物时直接引用，无需重读源码）

**数据流**：`manage.py` 解析 literal `KEY=value` 应答文件（`parse_env` :29，值禁 `$` 反引号/引号/换行/CR/LF，键名 `[A-Z][A-Z0-9_]*`，重复键报错）→ `configuration()` :96 校验基础设施参数 → `render()` :443（prepare 时）以 `deploy/sfss-inbound.env.example` 为基底，用应答文件中所有 `SFSS_*` 键覆盖，再套固定不变量，生成 `<state>/config/core.env`；镜像摘要进 `<state>/config/images.lock.json`；`compose.env` 必须与应答+镜像锁完全一致（`lock()` :152 校验）。

**必填项**（render :444-448 强校验，值含 `CHANGE-ME`/`REPLACE_WITH` 即拒绝）：
`SFSS_RELEASE_ID`（:587 复查，`[A-Za-z0-9][A-Za-z0-9_.-]{0,127}`）、`SFSS_LDAP_URI`（必须 `ldaps://` 且主机名为 DNS 名——写 IP 会报错，静态地址改用 `LDAP_ENDPOINT_IP`）、`SFSS_LDAP_BASE_DN`、`SFSS_BOOTSTRAP_ADMINS`、`SFSS_ADMIN_SOURCE_CIDRS`（逗号分隔 CIDR，禁 /0）、`SFSS_LDAP_CA_FILE`、`SFSS_YARA_RULES`（后两者必须普通非链接文件，prepare 复制进 config/ 并记 SHA-256）。

**可选键**：
- `LDAP_ENDPOINT_IP`：把 LDAPS 域名映射到静态 IP（extra_hosts），TLS 主机名校验保留；
- `SFSS_LDAP_SYNC_BIND_PASSWORD_FILE`：若填必须恰为 `<HOST_SECRETS_DIR>/ldap-sync-bind-password`，容器内映射 `/run/credentials/sfss-inbound/ldap-sync-bind-password`（:483-487）；
- `SFSS_LDAP_USER_TEMPLATE`、`SFSS_MIN_FREE_BYTES`（env.example 为 100 GiB=107374182400；QA fixture 显式 1 GiB；正式值按数据量/组装副本/扫描临时空间/备份容量测量）；
- 任意其他 `SFSS_*` 键透传覆盖 env.example 默认。

**固定不变量**（answers 写不同值直接报错，:461-470）：`SFSS_ENVIRONMENT=production`、`SFSS_DEPLOYMENT_MODE=inbound`、`SFSS_AUTH_BACKEND=ldap`、`SFSS_DEV_TOKENS_ENABLED=false`、`SFSS_LOCAL_CREDENTIALS=`、`SFSS_ALLOW_LOCAL_APPROVAL=false`、`SFSS_ALLOW_BASIC_AUTH=false`、`SFSS_REQUIRE_TRUSTED_PROXY=true`、`SFSS_REQUIRE_FORWARDED_HTTPS=true`、`SFSS_TRUSTED_ZONE_PROXY_CIDRS=127.0.0.1/32,::1/128`、`SFSS_SCANNERS=clamav,yara`、`SFSS_CLAMAV_CONFIG_FILE=/etc/sfss/clamd.conf`、`SFSS_DATA_DIR=/srv/sfss-inbound`、`SFSS_CLAMAV_HOST=<派生>`、`SFSS_MANIFEST_HMAC_KEY_FILE=/run/credentials/sfss-inbound/manifest-hmac`。
**禁止出现**：`SFSS_APPROVAL_RELAY_*`、`SFSS_MANIFEST_HMAC_KEY`（裸秘密，:489-491）。

**基础设施参数**（configuration() :96-141）：
- `HOST_STATE_DIR` / `HOST_SECRETS_DIR` / `HOST_TLS_DIR`：必填、绝对路径、无符号链接/相对成分、位于仓库外；secrets 与 state 必须两棵独立树；
- `COMPOSE_PROJECT_NAME`（默认 `sfss-inbound-production`，`[a-z0-9][a-z0-9_-]{0,62}`）；
- `BIND_ADDRESS`（默认 `127.0.0.1`）+ `GREEN_PORT`/`RED_PORT`/`ADMIN_PORT`（默认 8443/8444/8445；1024–65535；三者互异）；远程访问须显式配 BIND_ADDRESS、来源 CIDR 与宿主机防火墙；
- `GATEWAY_SUBNET`/`SCANNER_SUBNET`/`IDENTITY_SUBNET`（默认 172.29.10/11/12.0/24；IPv4 且 ≥16 地址）；`BLUE_ADDRESS`/`CLAMAV_ADDRESS` = 对应子网网络地址 +10 派生，手填不一致即报错；
- 镜像源（`lock-images` 消费，禁 `:latest` 与 CHANGE-ME，:423）：`PYTHON_IMAGE_SOURCE`/`NGINX_IMAGE_SOURCE`/`CLAMAV_IMAGE_SOURCE`；lock 记录 registry digest + 本地镜像 ID，后续操作校验未变。

**TLS 输入**（`HOST_TLS_DIR`，结构常量 TLS_FILES :22）：
- `blue/`：server.pem、server-key.pem、client-ca.pem、client-ca.crl.pem；
- `green|red|admin/` 各自：server.pem、server-key.pem、client.pem、client-key.pem、blue-ca.pem、blue-ca.crl.pem；
- SAN：blue 服务端含 `blue-in-sfss.internal`，门户服务端含各自入口主机名；网关客户端 CN 精确 `sfss-green-gateway` / `sfss-red-gateway` / `sfss-admin-gateway`。

**部署后动作**：管理员在 `/admin` 配置实际绿区上传 CIDR（默认仅本机）；运行期配置变更走 停机 → `fingerprint` → 严格 `preflight` → `up`。

### 交付物计划（下次直接执行）

采用"单一事实来源"方案，不新建第二份 answers 模板（README 的"复制 answers.env.example"流程保持不变）：

1. **充实 `deploy/docker-production-inbound/answers.env.example`**：分区注释组织（发布标识 / 身份源 LDAP / 管理面 / 存储与传输 / 网络发布 / 镜像源 / TLS 输入清单）；生产默认值直接填好（端口 8443-8445、三子网、BIND_ADDRESS=127.0.0.1、MIN_FREE_BYTES=100 GiB、镜像源等）；站点真实值标 CHANGE-ME，行内注释写"如何取值 + 会被哪条校验以什么报错拒绝"。
2. **新增 `deploy/docker-production-inbound/PRODUCTION-PARAMS.md`**（中文，风格对齐部署包 README）：完整参数参考表（参数 / 默认 / 说明 / 校验方式与报错点）、TLS 材料清单（SAN/CN 要求）、填写→验证全流程（`lock-images → prepare → build → initialize → preflight → up`，每步校验什么、失败怎么排查）、部署后动作（admin 配置绿区 CIDR 等）与常见校验失败对照表。
3. 用户填完真实值后，跑一次全链命令验证参数文件可部署（可用 QA override 目录外的新状态目录做演练）。

## 两条部署路径

| 路径 | 状态 |
|---|---|
| `deploy/docker-production-inbound/`（单机 Docker 生产模式包） | 主线路径，已实现并多轮实测；**参数配置任务进行中（见上）** |
| `deploy/production/INBOUND-3HOST-RUNBOOK.md`（三主机 systemd+nginx 拓扑，方案B） | 手册完备，参数表未填、无目标环境执行记录；0.2 节拓扑偏离需安全评审签认 |

## 已完成

- 部署包：非 root 镜像（UID/GID 10001）、基础镜像摘要锁定、6 容器（core/blue/clamav/green/red/admin）、应用仅 Unix socket、只读根文件系统、无 capabilities、仅三个网关发布 127.0.0.1 端口（inspect 实测确认）。
- 测试实例 `sfss-prod-qa-4851be2000`（状态目录 `/tmp/sfss-production-qa-i1bs5se2`，需 QA compose override）多轮实测：
  - 真实 LDAPS bind、错误密码拒绝、安全 cookie/CSRF、跨入口会话拒绝、越权拒绝。
  - multipart 分片 SHA-256 校验、绿区上传→红区下载摘要一致；EICAR/YARA/未知类型拒绝并隔离；核心重启后会话与文件保持；停机备份/恢复（审计链头一致）。
  - 测试数演进 270→275→284→288→289→300 项全通过（`scripts/check.sh`）。
  - 隔离原因与超时修复；扫描 deadline/原因链路覆盖；管理扫描详情字段。
  - 病毒库在线更新实测（daily 28087→28152，updater 独立镜像锁定 ClamAV 1.5.4）；离线 CVD 上传验证（签名/防回退/失败保留）。
  - ClamAV MaxFiles 后台管理（暂存→指纹→预检→重启生效流程）。
  - 当前工作区代码部署复验：核心镜像 `sha256:13725084dd83…`、updater `sha256:1d1a288e8032…`；升级前备份 171233280 字节 + 隔离恢复演练通过；37 项链路 + 三个 HTTPS 入口（绿 47077 / 红 34303 / 管理 35659，均绑 127.0.0.1）验证 CA 与域名后 200。
  - 一键变更命令 `apply-clamav`、`update-domain` 实测成功（含证书校验、配置封存到 `changes/`、失败停核心不回退）。
- 运维命令链完整：`lock-images / prepare / build / initialize / preflight / up / down / backup / restore / export-audit / fingerprint / apply-clamav / update-domain / refresh-signatures`。

## 未完成（文档明确的验证边界）

- **身份**：隔离测试 LDAP，未接目标真实 AD（禁用账号传播、MFA/条件访问路径）。
- **PKI**：测试 CA 证书仅两天有效期；正式 PKI、CRL 自动分发、紧急吊销演练未做。
- **网络**：绿/蓝/红为单机 Docker 网络模拟；物理分区与防火墙逐条负向实测未执行。
- **规模**：2 GiB 极限文件、512 MiB CVD 极限上传、并发/慢客户端/存储满/扫描器饱和等负载 soak 未做。
- **浏览器**：仅验证静态资源与真实 API，完整浏览器交互验收未执行。
- **病毒库**：缓存库 ClamAV 1.5.4 / daily 28087（2026-08-09）仅用于功能测试；正式启用前需更新批准的库与镜像版本并重新预检。
- **流量切换**：离线恢复已验证数据完整性，未演练正式流量切换。
- **架构**：SQLite + 本地存储单节点候选；HA（PostgreSQL/对象存储/持久化 broker）属后续里程碑 E2，未实现（REMEDIATION_PLAN E1/E2 均未实现）。
- **独立验收**：威胁模型评审、渗透测试、各方签核、go/no-go 决议均未完成。

## 下一步（建议顺序）

1. **[进行中，本任务入口]** 按上文"交付物计划"落盘：充实 `answers.env.example` + 新增 `PRODUCTION-PARAMS.md`。
2. 用户填入真实环境值后，按 `lock-images → prepare → build → initialize → preflight → up` 全链验证参数文件可部署。
3. 固化工作区：runbook 第 1 步要求 commit + tag 冻结发布；当前 `git status` 有大量未提交修改（REMEDIATION_PLAN 亦注明"工作区未提交"）。
4. 对照 `docs/PRODUCTION_ACCEPTANCE.md` 逐项采集带日期、有责任人的目标环境证据（真实 AD、正式 PKI、防火墙负向、负载 soak、浏览器验收等）。
5. 安全评审签认（如涉及三主机拓扑偏离项）后放行流量；放行前完成 INBOUND-3HOST-RUNBOOK 第 8 节验收清单。

## 注意事项

- 管理测试实例需显式携带 QA override：`manage.sh --env /tmp/sfss-production-qa-i1bs5se2/answers.env <cmd> --compose-override /tmp/sfss-production-qa-i1bs5se2/qa-compose.json`。
- 生产运行期配置变更必经：停机 → `fingerprint` 回填 → 严格 `preflight` → 启动；漂移 503 是设计门禁，不得绕过。
- 测试 PKI、测试 LDAP 账号、缓存病毒库均不可作为正式环境证据。
