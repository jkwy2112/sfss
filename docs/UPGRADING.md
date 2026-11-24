# 升级、回退与数据兼容

本页适用于个人空间模型（数据库 schema v3/v4）的单节点实例。入站和出站系统必须分别操作，不能共用数据库、凭据或恢复目标。

## schema v12 → v13（移除 LDAP 认证后端）

v13 移除 SFSS 自带的 LDAP 认证：生产环境只接受 `SFSS_AUTH_BACKEND=oidc`（Keycloak SSO），`ldap` 不再是合法取值；目录集成由 Keycloak 自己的 LDAP 联合完成。`ldap3`/`pyasn1` 依赖随之移除。

- 迁移幂等重建 `auth_sessions`，把 `auth_backend` 的 CHECK 收敛为 `local`/`oidc`/`legacy`；LDAP 后端的会话已无法认证，迁移时直接删除，其它会话保留。
- 升级后配置指纹必然变化（`Settings` 不再含 LDAP 字段），流程与 v12 相同：备份 → `sfss-admin migrate` → 重封指纹 → 启动。
- 环境配置中的 `SFSS_LDAP_*`、`SFSS_LDAP_CA_*` 不再读取，应删除；部署包不再要求 LDAPS 应答，也不再把 `ldap-ca.pem` 挂进核心。
- 回退同样只能使用升级前的备份。

## schema v11 → v12（移除内置 LDAP 目录同步）

v12 移除 SFSS 内置的 LDAP 目录同步：用户与审批员身份由 Keycloak 等外部身份源负责（Keycloak 可自行联合 LDAP）。管理台的「目录同步」页与 `/v1/admin/ldap-sync*` 接口一并移除；`SFSS_AUTH_BACKEND=ldap` 的 LDAP **认证**后端不受影响。

旧 v11 数据库由新版本首次打开时自动就地迁移，可重复执行：

- 删除 `ldap_sync_state` 表（含旧版 `bind_secret` 明文凭据）、`users.ldap_synced` 列和 `system_config` 中的 `ldap_sync_*` 键。同步导入的用户本身保留，状态不变。
- 清除了任何残留时写入一条 `ldap_sync.retired` 审计事件，只记录数量，不含凭据。
- 配置指纹必然变化（`Settings` 不再含同步凭据字段；若清除了 `ldap_sync_*` 键，持久化配置也变了），因此生产模式必须重新封存指纹。

操作顺序（入站为例，出站同理）：

1. 按下文「同一 schema v3 内升级」的第 1–3 步冻结写入、校验，并用**当前版本**备份。
2. 保持服务停止，用新版本执行离线迁移：`sfss-admin migrate --data-dir /srv/sfss-inbound`。它持有数据目录运行锁，服务运行时拒绝执行，并输出版本前后的 schema 号。`verify`、`config-fingerprint`、`preflight` 都是只读的，在迁移完成前无法打开 v11 库。
3. 从环境配置中删除 `SFSS_LDAP_SYNC_BIND_PASSWORD_FILE`（新版本不再读取）。
4. 执行 `sfss-admin config-fingerprint --data-dir /srv/sfss-inbound`，经变更流程更新 `SFSS_EXPECTED_CONFIG_SHA256`，执行 `sfss-admin preflight`。
5. 启动服务，确认 `/ready` 的配置状态为 accepted、管理台不再出现「目录同步」。

迁移后旧版本二进制无法再打开该库（见「回退」）；回退只能使用第 1 步之前的备份。v12 之前的数据库备份可能含 LDAP 同步凭据，旧备份仍按含秘密资产处理。

## schema v3 → v4（区域注册表）

v4 移除 `auth_sessions.zone` 与 `service_tokens.zone` 的固定区域 `CHECK` 约束（区域合法性改由 `SFSS_ZONES` 注册表在应用层校验）。旧 v3 数据库首次启动时自动就地重建这两张表并保留全部数据；重建前请照常备份。只读工具在完成迁移（用新版本启动一次）之前无法打开 v3 库。

## 同一 schema v3 内升级

1. 记录当前代码版本、Python 补丁版本、部署模式、配置指纹、依赖版本及外部审批 relay 契约。冻结写入并停止对应 SFSS 服务；确认不存在其他持有数据目录的进程。
2. 使用当前版本执行 `sfss-admin verify --data-dir /srv/sfss-inbound`。失败先调查，不能带着已知完整性错误继续升级。
3. 执行 `sfss-admin backup --data-dir /srv/sfss-inbound --output /secure-staging/inbound-before-upgrade.tar`；输出文件必须不存在。把 SHA-256 和审计链头保存在独立受控渠道，对备份加密并异机保留。
4. 配置、证书、密钥与扫描规则独立备份。它们不应依赖数据库备份恢复。v12 之前的数据库可能含 LDAP 同步明文凭据，因此旧备份按含秘密资产处理。
5. 在隔离演练环境使用新版本恢复到一个不存在的新目标：`sfss-admin restore --archive /secure-staging/inbound-before-upgrade.tar --expected-sha256 TRUSTED_DIGEST --target /srv/sfss-inbound-drill`。不得覆盖运行中的数据目录；确认摘要、审计链、文件权限、对象数量和代表性下载。
6. 验证本次行为变化：WeCom relay 提交采用个人空间字段，不再携带项目字段；文件列表客户端理解 `next_cursor`。先部署兼容的 relay，再启用外发提交。
7. 替换应用构建，加载目标系统环境配置，生成 `sfss-admin config-fingerprint --data-dir /srv/sfss-inbound`，通过变更流程更新 `SFSS_EXPECTED_CONFIG_SHA256`，执行 `sfss-admin preflight`。严格 preflight 必须使用目标生产环境配置。
8. 启动服务，通过管理网关检查 `/ready`、队列工作线程、扫描依赖和维护状态。演练上传、扫描、本人下载、越权拒绝，以及出站审批完整流程。通过后恢复流量。

上面的入站路径仅为示例。出站必须使用自己的数据目录、环境配置和证据记录。仓库测试通过不能替代目标 AD、relay、PKI 和网络演练。

## 从旧项目模型升级

schema v1/v2 的项目成员关系与 schema v3 的个人空间不是同一种授权语义。当前程序明确拒绝自动转换，重新初始化空数据库不等于迁移。

在提供专门迁移工具前，应保留旧实例及其备份，在隔离环境完成以下映射评审：

- 每个历史对象的实际所有者、预期接收者与个人空间对应关系。
- 项目成员、管理员、审批员如何转换，哪些权限必须撤销；不得把项目管理权限直接转换为平台管理权限。
- 项目策略如何合并为全局策略，冲突时采取什么限制；旧审批记录和审批中任务如何归档。
- 历史令牌、会话应撤销后重新发放；不能自动继承旧作用域。
- 原审计链应独立保留和验证，不能改写历史事件来伪造新模型下的历史。

迁移工具的准入条件是 dry-run 映射清单、对象摘要/数量比对、权限差异报告、拒绝歧义映射、可重复执行和恢复演练。该工具尚未实现，不能直接用当前二进制打开旧库完成迁移。

## 回退

- 不允许旧二进制直接写入更高版本 schema。
- 即使 schema 版本相同，也必须确认配置、凭据来源、relay 协议和新增行为兼容。
- 若需要从升级前备份回退，先冻结新写入并独立保留升级后数据与审计证据，再恢复到新目录、校验并切换。备份之后的新上传/审批变更需要单独核对，不能声称零数据损失。
- 任何回退都需重新匹配应用版本、配置指纹和外部契约；不能通过关闭完整性校验或扩大权限让服务启动。
