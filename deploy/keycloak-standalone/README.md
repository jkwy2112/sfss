# 独立部署的 Keycloak

Keycloak 作为**独立的身份服务**运行在自己的服务器上，用标准 OIDC 对接各个应用（例如 SFSS）。
它不依赖任何应用，应用也不需要知道它的内部结构——应用只需要四项对接信息（见文末）。

本目录是一套可执行的部署物料：一台裸机，六条命令，到可用的身份服务。

| 文件 | 作用 |
|---|---|
| `keycloak.sh` / `keycloak.py` | 部署总入口：体检、初始化、证书、部署、为应用准备客户端、验证与维护 |
| `keycloak.env.example` | 应答文件模板，**每个参数都有功能说明** |
| `compose.yaml` | Keycloak 与 PostgreSQL 的编排定义 |
| `Dockerfile.keycloak` | 部署专用镜像：预先构建，运行时只读 |
| `../deploy_common.py` | 与 SFSS 部署包共用的证书、主机、HTTPS 工具（分发时带上整个 `deploy/` 目录） |

## 它部署出什么

- **Keycloak**：以自带的非特权用户运行，根文件系统只读，移除全部能力；只通过 HTTPS 服务，
  只响应配置中那一个主机名；证书来自你的 CA。
- **PostgreSQL**：Keycloak 的数据库，放在隔离的内部网络上，只有 Keycloak 能访问；同样只读根文件系统。
- 镜像在部署时锁定为不可变摘要；Keycloak 在锁定镜像的基础上预先构建一次（固化健康检查与数据库驱动）。

## 前置条件

| 项目 | 要求 |
|---|---|
| 主机 | Ubuntu 24.04（参考目标）、至少 4 GiB 内存、20 GiB 可用磁盘、root 权限 |
| 域名 | 一个专用主机名（例如 `sso.sfss.cddk.cn`），在 DNS 中指向本机 |
| 防火墙 | 放行入站 443/tcp，来源是**所有需要登录的用户网段**和应用服务器；出站放行到企业域控的 636/tcp（配置了目录联邦时） |
| 证书 | 由 AD CS 签发、SAN 为该主机名的服务端证书；模板要求见下 |
| 企业 CA 证书包 | 根 CA 与中间 CA 合并成一个 PEM 文件 |
| 口令 | 两个私有文件：管理员口令（至少 16 位）、数据库口令（至少 24 位），权限 0600 |
| 镜像 | 能访问镜像仓库（或事先导入）：Keycloak 26、PostgreSQL 官方镜像 |

## 从裸机到可用：六步

```bash
cd deploy/keycloak-standalone

# 0. 准备应答文件与口令文件（所有命令都用同一个 --env）
cp keycloak.env.example /root/keycloak.env && chmod 600 /root/keycloak.env && vi /root/keycloak.env
mkdir -p -m 700 /etc/sfss-keycloak/stack
openssl rand -base64 32 > /etc/sfss-keycloak/stack/keycloak-admin-password
openssl rand -base64 32 > /etc/sfss-keycloak/stack/db-password
chmod 600 /etc/sfss-keycloak/stack/*-password

# 1. 只读体检：确认主机、Docker、目录、端口、口令文件都没问题，再往下走
./keycloak.sh --env /root/keycloak.env check-host

# 2. 初始化主机：安装 Docker（见 DOCKER_INSTALL_MODE）并创建目录。可重复执行
./keycloak.sh --env /root/keycloak.env bootstrap

# 3. 向 AD CS 申请证书
./keycloak.sh --env /root/keycloak.env certs request
#    → 私钥在本机生成，不出主机；STACK_DIR/enrollment/outbox 里是 CSR、submit.cmd 和 README-ADCS.md
#    → 在能访问 CA 的 Windows 主机上运行 submit.cmd，或把 .req 文件交给 PKI 团队
./keycloak.sh --env /root/keycloak.env certs import --inbox /root/inbox

# 4. 部署：锁定镜像 → 预构建 → 初始化数据目录 → 启动 → 验证
./keycloak.sh --env /root/keycloak.env deploy

# 5. 为 SFSS 创建 OIDC 客户端并导出客户端密钥（会自动创建 realm）
./keycloak.sh --env /root/keycloak.env sfss-client

# 6. 把导出的客户端密钥交给 SFSS 部署包
scp STACK_DIR/export/sfss-client-secret  <SFSS 主机>:/root/sfss-provision/sso-client-secret   # 权限保持 0600
```

## 应用需要知道的四项信息

`sfss-client` 命令结束时会把它们打印出来。以 SFSS 为例，填进 SFSS 的应答文件：

| 应用侧参数 | 值 | 说明 |
|---|---|---|
| `SFSS_SSO_ISSUER_URL` | `https://<主机名>[:端口]/realms/<realm>` | 本服务的发现地址 |
| `SFSS_SSO_CLIENT_ID` | 应答文件里的 `SFSS_CLIENT_ID` | 为该应用创建的客户端 |
| `SFSS_SSO_REDIRECT_URIS` | 应答文件里的 `SFSS_REDIRECT_URIS` | 登录成功后跳回应用的地址，逐条精确登记 |
| `SFSS_SSO_CLIENT_SECRET_SOURCE` | 导出的密钥文件（拷到应用主机） | 机密客户端的密钥 |

`sfss-client` 创建的客户端是按最小权限配置的：机密客户端、只开授权码流程、强制 PKCE（S256）、
精确的回调地址、关闭密码直授与隐式流程。再次执行会更新客户端配置并**保留原密钥**；
需要更换密钥时加 `--rotate-secret`，然后重新向应用交付密钥文件。

## 对接企业目录（LDAP / Active Directory）

用户来源在 Keycloak 管理控制台里配置，本工具不代替管理员写入组织特有的目录信息：

1. 浏览器打开 `https://<主机名>/admin/`，用 `KEYCLOAK_ADMIN_USERNAME` 和口令文件里的口令登录。
2. 左上角切换到 SFSS 的 realm（应答文件里的 `SFSS_REALM`）。
3. **用户联邦（User Federation）→ LDAP**：
   - 供应商选 Active Directory；连接地址填 `ldaps://<域控>:636`（本服务不直接信任明文 LDAP）；
   - 绑定 DN 与密码使用只读的服务账号；用户 DN 填账号所在的目录位置；
   - 用户名属性按组织规范选 `sAMAccountName` 或 `userPrincipalName`，其余保持默认；
   - 保存后点“同步所有用户”，确认账号被导入。
4. SFSS 用 Keycloak 的 `preferred_username` 作为账号名（默认即用户名）。
   它只能包含字母、数字和 `. _ @ + -`，且首尾须为字母或数字；含有其它字符的账号将无法登录 SFSS。
5. 在目录里禁用账号后，需要在 Keycloak 中同步，该账号的**新登录**才会被拒绝；
   已登录的会话可在 SFSS 管理台里逐个撤销。

## 运行维护

```bash
./keycloak.sh --env /root/keycloak.env status            # 容器状态
./keycloak.sh --env /root/keycloak.env verify            # 证书、发现文档、管理控制台
./keycloak.sh --env /root/keycloak.env stop              # 停止（保留数据）
./keycloak.sh --env /root/keycloak.env start             # 启动并验证
./keycloak.sh --env /root/keycloak.env backup --output /backup/keycloak-$(date +%F).dump
```

- **备份**：`backup` 在线导出 PostgreSQL 逻辑备份（`pg_dump` 自定义格式）。把备份文件加密离站保存，
  并定期在隔离环境做恢复演练：`pg_restore --clean --if-exists`。
- **证书续期**：与首次申请相同——`certs request --regenerate-keys`（或沿用原私钥再生成 CSR）→
  AD CS 签发 → `certs import --inbox ...` → `stop` → `start`。导入要求剩余有效期不少于 `MIN_CERT_DAYS`。
- **升级**：按变更流程在新目录用新的镜像版本执行 `deploy`，再用 `backup`/恢复把数据迁过去；
  本工具不支持在原目录上原地替换镜像。
- **日志**：`docker compose --env-file <状态目录>/config/compose.env -f compose.yaml logs keycloak`。

## 已知边界

- 单节点部署，没有高可用。Keycloak 与 PostgreSQL 都在一台主机上，主机故障即登录不可用
  （已经登录应用的会话不受影响，直到过期）。
- 管理员口令与数据库口令经 compose 环境文件传给容器，该文件权限 0600，主机上的 root 可见。
- 没有内置监控告警：请把 `verify` 纳入巡检，并对证书到期、容器健康配置告警。
- 本工具不配置目录联邦、不创建普通用户、不调整登录策略（密码策略、二次验证等）；这些在管理控制台完成。
