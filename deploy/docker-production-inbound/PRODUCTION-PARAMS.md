# 入站生产部署参数

> 企业目录联邦由独立部署的 Keycloak 管理。SFSS 不保存目录绑定参数、不直接连接 LDAP，也不运行身份服务。
> 从裸机到部署完成的完整步骤见 [PRODUCTION-DEPLOY.md](PRODUCTION-DEPLOY.md)；
> 每个参数的功能说明见 `answers.production.env.example`。本文只补充约束与边界。

参数文件是 literal `KEY=value`，由管理工具解析而不是作为 shell 执行；不要放入密码、私钥或含 `$`、引号、反引号的值。
将副本放在仓库外并限制为 `0600`。必填项必须按实际环境替换示例值；可选项省略时使用表中默认值。

## 参数说明

| 参数 | 必填/默认 | 用途与约束 |
|---|---|---|
| `COMPOSE_PROJECT_NAME` | 可选；`sfss-inbound-production` | Compose 项目名；仅小写字母、数字、下划线、连字符，最多 63 字符。 |
| `HOST_STATE_DIR` | 必填 | 绝对、规范化、无符号链接的状态目录，位于源码仓库之外。存放数据库、运行状态和生成配置。 |
| `HOST_SECRETS_DIR` | 必填 | 绝对、规范化、无符号链接的秘密目录，位于仓库外且与状态目录分离。不要把秘密放进答案文件或数据目录。 |
| `HOST_TLS_DIR` | 必填 | 绝对、规范化的 TLS 输入目录。`blue/` 提供 `server.pem`、`server-key.pem`、`client-ca.pem`、`client-ca.crl.pem`；`green/`、`red/`、`admin/` 各自提供这四类内部文件以及企业 CA 签发的 `server.pem`、`server-key.pem`；`landing/` 提供 `server.pem`、`server-key.pem`。工具按运行要求复制并设定所有权/权限。 |
| `STACK_DIR` | 必填（总入口） | 部署工具的私有工作目录：企业证书私钥、内部 CA 私钥、证书申请与更换的暂存区。绝对路径，与状态目录、秘密目录互不包含，保持 `0700`。 |
| `SFSS_RELEASE_ID` | 必填 | 此部署的发布标识，禁止保留 `CHANGE-ME`。原地升级（`stack.sh upgrade-release`）由工具把这一行改写成新发布包的编号，其余应答不变。 |
| `SFSS_DEPLOYMENT_MODE` | 可选；`inbound` | 部署方向：`inbound`（缺省）、`outbound` 或 `bidirectional`（一个核心同时承载两个方向）。决定容器内的路径、蓝区内部主机名、网关模板、默认的项目名、镜像前缀与备份目录（`manage.py` 的 `direction_profile` 一处）。写成别的值直接拒绝。 |
| `SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN` | 双向必填 | 只有 `bidirectional` 需要：显式接受两个方向共用一个核心、扫描器、队列和数据库（同一个故障域，核心出问题时两个方向同时受影响）。取值 `yes`；属于封存配置，之后随发布包原地升级保留。没有它时部署工具在渲染阶段就拒绝。见 PRODUCTION-DEPLOY.md「双向部署」。 |
| `SFSS_BOOTSTRAP_ADMINS` | 可选 | 平台引导管理员的身份源用户名（逗号分隔）；列出的账号首次登录即成为平台管理员。留空（推荐）则域用户不会成为管理员，管理员只有主机上创建的本地 `admin`，网页上也不能把域用户设为管理员。 |
| `SFSS_AUTH_BACKEND` | 固定 `oidc` | 登录只经身份源（授权码 + PKCE）。LDAP 直连认证已移除。 |
| `SFSS_SSO_ISSUER_URL` | 必填 | 身份源的 HTTPS issuer：`https://<主机名>[:端口]/realms/<realm名>`。浏览器和核心经它访问 Keycloak，核心所在主机必须能出站访问。只接受 HTTPS。 |
| `SFSS_SSO_CLIENT_ID` | 默认 `sfss-web` | 身份源中为 SFSS 创建的机密客户端。 |
| `SFSS_SSO_REDIRECT_URIS` | 必填 | 不带通配符的各门户 HTTPS `/v1/auth/sso/callback` 地址，与浏览器地址栏和身份源登记的完全一致。 |
| `SFSS_SSO_CLIENT_SECRET_SOURCE` | 必填 | 身份源导出的客户端密钥文件（宿主机绝对路径，`0600`，至少 32 位可打印字符）。`prepare` 把它复制进秘密目录。 |
| `GREEN_HOSTNAME` `RED_HOSTNAME` `ADMIN_HOSTNAME` | 可选 | 门户对外主机名，写入各自 Nginx 的 `server_name`；必须是某条回调地址的主机名。不填则取统一入口跳转地址里的主机名。 |
| `TRUSTED_CA_FILE` | 强烈建议 | 企业 CA 证书包（PEM：中间 CA 在前，根在后）。核心据此校验身份源的 HTTPS 证书；导入证书时也用它验证证书链。身份源证书由公信 CA 签发时可省略。 |
| `SFSS_SSO_ALLOW_INSECURE_ENDPOINT` | 禁止开启 | 本部署包拒绝该开关：身份源必须经 HTTPS 访问。 |
| `SFSS_YARA_RULES` | 必填 | 经审查的 YARA 规则文件路径；prepare 将其纳入生成配置和指纹。 |
| `SFSS_ALLOW_CLAMAV_DISABLE` | 可选；留空（不允许） | 填 `yes` 时允许平台管理员在管理台关闭病毒扫描（ClamAV）。默认不允许，生产模式必须启用 ClamAV。属于封存配置，只能在主机上修改，修改后需重新封存。见 PRODUCTION-DEPLOY.md「关闭病毒扫描」。 |
| `SFSS_ADMIN_SOURCE_CIDRS` | 必填 | 允许访问管理入口的来源 CIDR，逗号分隔；不得使用全网段 `/0`。Nginx 和核心均执行来源限制。只在部署时作为初始值记入数据库，此后以数据库记录为准，修改用 `stack.sh set-access-policy`。 |
| `LANDING_GREEN_CIDRS` / `LANDING_RED_CIDRS` | 必填 | 统一入口导向绿区、红区门户的来源网段；两者不得重叠。同样只在部署时作为初始值记入数据库，修改用 `stack.sh set-access-policy`（每个名单可以单独改）。 |
| `GREEN_PORTAL_CIDRS` / `RED_PORTAL_CIDRS` | 可选；留空（不限制） | 允许直接打开绿区、红区门户的来源网段，逗号分隔。与导向名单是两回事：导向名单只决定统一入口把访客送到哪个门户；这两项由区域网关执行，名单之外的来源打开门户得到 403。服务器自己的地址始终放行。同样只在部署时作为初始值记入数据库，修改用 `stack.sh set-access-policy`。 |
| `BIND_ADDRESS` | 可选；`127.0.0.1` | 门户与统一入口发布到的单个宿主机 IPv4 地址。 |
| `GREEN_PORT` `RED_PORT` `ADMIN_PORT` | 可选；`8443` `8444` `8445` | 宿主机 HTTPS 端口，443 或 1024–65535，三个必须互不相同。 |
| `LANDING_PORT` | 启用统一入口时可选；`8446` | 统一入口的宿主机 HTTPS 端口，443 或 1024–65535，且不同于三个门户端口。生产用 443，用户只需记住入口域名。 |
| `GATEWAY_SUBNET` `SCANNER_SUBNET` `IDENTITY_SUBNET` `LANDING_SUBNET` | 可选；`172.29.10.0/24` `172.29.11.0/24` `172.29.12.0/24` `172.29.13.0/24` | Docker 内部网络 IPv4 子网。所有子网须至少有 16 个地址，并避免与主机、VPN、企业网络及其他 Docker 网络重叠。`BLUE_ADDRESS`、`CLAMAV_ADDRESS` 从对应网段派生。 |
| `IDENTITY_SUBNET` 的用途 | — | 核心经它出站访问独立部署的身份源；该网络不隔离。本部署包不在其上运行任何服务。 |
| `LANDING_DOMAIN` 及 `LANDING_*` | 统一入口必填 | 入口域名、端口、绿/红来源网段（不得重叠）与三个跳转目标。门户主机名必须两两不同且不同于入口域名；跳转目标是各门户的域名加端口（页面在根路径上，不带 `/green`、`/red`、`/admin`）。总入口要求启用统一入口。 |
| `PYTHON_IMAGE_SOURCE` `NGINX_IMAGE_SOURCE` `CLAMAV_IMAGE_SOURCE` | 可选；`python:3.12-slim-bookworm` `nginx:stable-alpine` `clamav/clamav:1.5.4` | 镜像来源，要求显式版本或摘要，拒绝 `latest`；最终锁定 digest。 |
| `S3_IMAGE_SOURCE` | 启用对象存储时必填 | S3 兼容服务镜像来源；`lock-s3` 锁定摘要。 |

环境文件可包含当前 `deploy/sfss-inbound.env.example` 支持的 `SFSS_` 应用参数，但必须经 `manage.py` 的生产约束校验；
入站部署拒绝 approval relay 参数（出站与双向可以接审批连接器，见 PRODUCTION-DEPLOY.md「审批连接器」）；任何部署都拒绝原始 manifest HMAC 密钥值。此部署固定为 production、`inbound` / `outbound` / `bidirectional` 之一（`SFSS_DEPLOYMENT_MODE`）、OIDC、ClamAV+YARA（除非用 `SFSS_ALLOW_CLAMAV_DISABLE` 明确允许
管理台关闭 ClamAV），必要安全开关由工具强制生成，不能通过答案文件覆盖。

## 地址、端口与网卡边界

三个门户和统一入口分别发布为 `BIND_ADDRESS:<各自端口>`。`127.0.0.1` 只适合本机验证。远程部署应绑定专用宿主机 IP，
按来源 CIDR 和主机防火墙限制访问，并为四个入口配置不同的 DNS 名称。改端口不会改变容器内部监听端口 8443。

这是单机 Docker 拓扑，不是物理隔离网络。没有按网关分别绑定不同宿主机 IP/网卡的参数或实现；
Docker 子网也不是生产物理分区替代品。确认各段 Docker IPv4 网段与主机路由、VPN、企业网和 Docker 现有网络无冲突。

## 证书、DNS、身份源与扫描

- 门户证书的 SAN 必须匹配各自实际入口 DNS 名；统一入口证书的 SAN 必须是 `LANDING_DOMAIN`。蓝区服务端证书 SAN 必须含
  `blue-in-sfss.internal`；三个网关客户端证书 CN 分别为 `sfss-green-gateway`、`sfss-red-gateway`、`sfss-admin-gateway`。
  检查证书链、有效期和私钥匹配。
- 对外门户与统一入口的证书由企业 CA（AD CS）签发，私钥在部署主机上生成、不出主机；模板必须允许在请求中提供主体与 SAN。
- 内部 mTLS 证书由部署总入口用两个相互独立的本地 CA 签发，不经过 AD CS；其 CRL 有效期很长，过期前必须轮换。
- DNS 应使入口与三个门户的主机名指向批准入口；身份源的主机名须能被用户浏览器、核心容器所在主机和本机解析。
  部署方负责 DNS、终端 CA 信任、证书签发与轮换；工具不会签发对外证书或修改 DNS。
- 门户可能发布在非 443 端口：渲染后的转发配置把浏览器的原始 Host（含端口）交给核心，回调地址因此与登记值一致。
- 验证浏览器和核心都能访问并信任身份源的 HTTPS 地址。仅在身份源中配置企业目录联邦，并用真实企业账号做验收。
- YARA 文件及规则来源须经安全审查。部署默认使用 ClamAV 与 YARA，只有应答文件里 `SFSS_ALLOW_CLAMAV_DISABLE=yes`
  的部署才能由管理员在管理台关闭 ClamAV（操作记审计；页面上没有提示）；ClamAV 病毒库需监控更新、加载状态和更新失败。
  扫描超时、最大文件和临时空间要结合数据规模验证。扫描失败不能被视为放行。

## 上线前检查

1. 将答案文件放在仓库外并设为 `0600`；核对所有必填项已替换、目录绝对规范且状态/秘密/工作目录分离。
2. 核验端口、宿主机绑定 IP、来源 CIDR、DNS、子网路由、防火墙及组织要求的实际网络分区；确认未与本机或 VPN 网络冲突。
3. 验证 TLS/CRL、SAN/CN、证书有效期和私钥匹配；检查身份源 issuer、回调地址、客户端密钥文件、管理员标识、YARA 规则与秘密文件权限。
   不要在日志或交接中暴露秘密。
4. 由组织批准镜像来源和版本，运行 `lock-images`（及 `lock-s3`）后审阅不可变 digest；确认磁盘容量涵盖数据、上传组装、
   扫描临时空间和备份。
5. 依次执行 `stack.sh` 的 check-host、bootstrap、certs request/import、pki init、deploy；不要用 prepare 修复已有目录权限。
6. 上线前实测管理入口 CIDR 拒绝行为、统一入口从真实区域网段的跳转、真实企业账号登录、完整上传/扫描/隔离/放行/下载路径、
   扫描器健康和告警；验证备份、恢复演练、日志审计、证书/CRL/规则/病毒库轮换及故障处置流程。
7. 记录配置指纹、镜像 digest、验收结果、容量和恢复 SLO。配置或证书轮换须按停机、更新指纹、严格预检和启动流程进行；
   不得绕过生产门禁。
