# 入站生产部署参数

此文档与 `answers.env.example`、`manage.py` 和 `compose.yaml` 的当前实现对应。参数文件是 literal `KEY=value`，由管理工具解析而不是作为 shell 执行；不要放入密码、私钥或含 `$`、引号、反引号的值。将副本放在仓库外并限制为 `0600`。必填项必须按实际环境替换示例值；可选项省略时使用表中默认值。

## 参数说明

| 参数 | 必填/默认 | 用途与约束 |
|---|---|---|
| `COMPOSE_PROJECT_NAME` | 可选；`sfss-inbound-production` | Compose 项目名；仅小写字母、数字、下划线、连字符，最多 63 字符。 |
| `HOST_STATE_DIR` | 必填 | 绝对、规范化、无符号链接的状态目录，位于源码仓库之外。存放数据库、运行状态和生成配置。 |
| `HOST_SECRETS_DIR` | 必填 | 绝对、规范化、无符号链接的秘密目录，位于仓库外且与状态目录分离。不要把秘密放进答案文件或数据目录。 |
| `HOST_TLS_DIR` | 必填 | 绝对、规范化的 TLS 输入目录。必须提供 `blue/` 的 `server.pem`、`server-key.pem`、`client-ca.pem`、`client-ca.crl.pem`，以及 `green/`、`red/`、`admin/` 各自的 `server.pem`、`server-key.pem`、`client.pem`、`client-key.pem`、`blue-ca.pem`、`blue-ca.crl.pem`。密钥应为未加密 PEM；工具按运行要求复制并设定所有权/权限。 |
| `SFSS_RELEASE_ID` | 必填 | 此部署的发布标识，禁止保留 `CHANGE-ME`。 |
| `SFSS_LDAP_URI` | 必填 | 生产身份源 LDAPS URI，例如 `ldaps://ad.example.internal:636`。主机名必须是证书 DNS 名，不能直接写 IP；TLS 校验保持启用。 |
| `LDAP_ENDPOINT_IP` | 可选；空 | AD 没有可用 DNS 解析时，将 `SFSS_LDAP_URI` 中的证书主机名静态映射到此 IP。仅改变网络目标，不改变 TLS 主机名校验。 |
| `SFSS_LDAP_BASE_DN` | 必填 | 用户搜索的 LDAP Base DN。 |
| `SFSS_LDAP_USER_TEMPLATE` | 可选；基础示例模板 | LDAP 用户 DN/登录名模板；按实际 AD 目录结构填写。 |
| `SFSS_BOOTSTRAP_ADMINS` | 必填 | 首次初始化时引导的平台管理员标识；替换占位符并限制在授权人员。 |
| `SFSS_LDAP_CA_FILE` | 必填 | 宿主机上的可信 LDAP CA 文件路径。prepare 复制并校验其摘要，核心使用生成后的只读 CA 文件。 |
| `SFSS_YARA_RULES` | 必填 | 经审查的 YARA 规则文件路径；prepare 将其纳入生成配置和指纹。 |
| `SFSS_LDAP_SYNC_BIND_PASSWORD_FILE` | 可选；空（未配置同步凭据） | LDAP 同步专用密码文件。若配置，必须恰为 `HOST_SECRETS_DIR/ldap-sync-bind-password`，由 UID/GID `10001:10001` 持有、模式 `0400`；不得放在数据目录。同步启用及目录规则还需在应用中配置。 |
| `SFSS_ADMIN_SOURCE_CIDRS` | 必填 | 允许访问管理入口的来源 CIDR，逗号分隔；不得使用全网段 `/0`。Nginx 和核心均执行来源限制。 |
| `SFSS_MIN_FREE_BYTES` | 可选；部署基础模板默认 100 GiB | 磁盘最低可用空间门槛（字节）。答案文件可覆盖基础模板值；按最大文件、并发、扫描临时空间、保留和备份容量估算。 |
| `BIND_ADDRESS` | 可选；`127.0.0.1` | 宿主机发布端口绑定的单个 IP。远程服务需选择受控宿主机地址，并配置防火墙；它不是容器网卡或网关专属绑定设置。 |
| `GREEN_PORT` | 可选；`8443` | 绿区门户宿主机 HTTPS 端口。 |
| `RED_PORT` | 可选；`8444` | 红区下载门户宿主机 HTTPS 端口。 |
| `ADMIN_PORT` | 可选；`8445` | 管理入口宿主机 HTTPS 端口。三个宿主机端口必须互不相同，范围为 1024–65535。 |
| `GATEWAY_SUBNET` | 可选；`172.29.10.0/24` | 网关 Docker 内部网络 IPv4 子网。 |
| `SCANNER_SUBNET` | 可选；`172.29.11.0/24` | 扫描服务 Docker 内部网络 IPv4 子网。 |
| `IDENTITY_SUBNET` | 可选；`172.29.12.0/24` | 身份服务 Docker 内部网络 IPv4 子网。所有子网须至少有 16 个地址，并避免与主机、VPN、企业网络及其他 Docker 网络重叠。 |
| `BLUE_ADDRESS` | 不需设置；从 `GATEWAY_SUBNET` 派生 | 蓝区入口静态地址，取网段网络地址加 10。若显式填写，必须与派生值相同。 |
| `CLAMAV_ADDRESS` | 不需设置；从 `SCANNER_SUBNET` 派生 | ClamAV 静态地址，取扫描子网网络地址加 10。若显式填写，必须与派生值相同。 |
| `PYTHON_IMAGE_SOURCE` | 可选；`python:3.12-slim-bookworm` | lock-images 使用的 Python 镜像来源。需显式版本或摘要，拒绝 `latest`；工具锁定 registry digest。 |
| `NGINX_IMAGE_SOURCE` | 可选；`nginx:stable-alpine` | Nginx 镜像来源，要求显式版本或摘要，最终锁定 digest。 |
| `CLAMAV_IMAGE_SOURCE` | 可选；`clamav/clamav:1.5.4` | ClamAV 镜像来源，要求显式版本或摘要，最终锁定 digest。 |

环境文件可包含当前 `deploy/sfss-inbound.env.example` 支持的 `SFSS_` 应用参数，但必须经 `manage.py` 的生产约束校验；本部署拒绝 approval relay 参数和原始 manifest HMAC 密钥值。不要复制其他版本/部署方式中新加但此处尚未实现的选项。此部署固定为 production、inbound、LDAP、ClamAV+YARA，必要安全开关由工具强制生成，不能通过答案文件覆盖。

## 地址、端口与网卡边界

三个入口分别发布为 `BIND_ADDRESS:GREEN_PORT`、`BIND_ADDRESS:RED_PORT`、`BIND_ADDRESS:ADMIN_PORT`。默认只绑定 loopback，适合本机验证而非远程生产接入。远程部署应绑定专用宿主机 IP，按来源 CIDR和主机防火墙限制访问，并为绿、红、管理门户配置不同 DNS 名称。入口通常使用 8443/8444/8445；改端口不会改变容器内部监听端口 8443。

这是单机 Docker 拓扑，不是物理隔离网络。当前 `BIND_ADDRESS` 是 Compose 的宿主机发布绑定地址；没有按网关分别绑定不同宿主机 IP/网卡的参数或实现，不能把它当成独立绿/红/管理网卡绑定。Docker 子网也不是生产物理分区替代品。确认三段 Docker IPv4 网段与主机路由、VPN、企业网和 Docker 现有网络无冲突。

## 证书、DNS、AD 与扫描

- 为 `blue-in-sfss.internal` 配置蓝区服务端证书 SAN；门户服务端证书 SAN 必须匹配各自实际入口 DNS 名。绿、红、管理网关客户端证书 CN 分别为 `sfss-green-gateway`、`sfss-red-gateway`、`sfss-admin-gateway`。检查证书链、有效期、CRL 和私钥匹配；蓝区 CA/CRL 与各网关材料放入上述角色目录。
- DNS 应使绿、红、管理的不同主机名指向批准入口。若 LDAPS 的 DNS 暂不可用，可设置 `LDAP_ENDPOINT_IP`，但 URI 仍保留与 AD 证书相符的 DNS 主机名。部署方负责 DNS、终端 CA 信任、证书签发与轮换；工具不会签发证书或改 DNS。
- 提供 LDAPS CA、真实 Base DN、用户模板和首批管理员；验证从部署网络可连接目标 AD，并用真实 AD/PKI 做验收。可选同步密码仅通过受限秘密文件提供。
- YARA 文件及规则来源须经安全审查。部署固定使用 ClamAV 与 YARA；ClamAV 病毒库需监控更新、加载状态和更新失败。扫描超时、最大文件和临时空间要结合数据规模验证。扫描失败不能被视为放行。

## 上线前检查

1. 将答案文件放在仓库外并设为 `0600`；核对所有必填项已替换、目录绝对规范且状态/秘密目录分离。
2. 核验端口、宿主机绑定 IP、来源 CIDR、DNS、子网路由、防火墙及组织要求的实际网络分区；确认未与本机或 VPN 网络冲突。
3. 验证 TLS/CRL、LDAP CA、SAN/CN、证书有效期和私钥匹配；检查 AD LDAPS 连通性、管理员标识、YARA 规则与秘密文件所有权/模式。不要在日志或交接中暴露秘密。
4. 由组织批准镜像来源和版本，运行 `lock-images` 后审阅不可变 digest；确认磁盘容量涵盖数据、上传组装、扫描临时空间和备份。
5. 仅对新的状态目录运行 `prepare`，然后依 README 顺序执行 build、initialize、preflight、up。不要用 prepare 修复已有目录权限。
6. 上线前实测管理入口 CIDR 拒绝行为、真实 AD 登录、完整上传/扫描/隔离/放行/下载路径、扫描器健康和告警；验证备份、恢复演练、日志审计、证书/CRL/规则/病毒库轮换及故障处置流程。
7. 记录配置指纹、镜像 digest、验收结果、容量和恢复 SLO。配置或证书轮换须按停机、更新指纹、严格预检和启动流程进行；不得绕过生产门禁。
