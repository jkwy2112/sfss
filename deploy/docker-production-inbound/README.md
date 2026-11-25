# 单机入站生产模式 Docker 部署包

> SFSS 通过 Keycloak OIDC 登录，不直接访问 LDAP。企业 LDAP 联邦仍在 Keycloak 内配置。

本包运行独立入站系统：绿区上传 → 隔离 → ClamAV/YARA → 放行 → 同一身份红区下载。SFSS 使用 `production + inbound + ldap`，保留配置指纹、精确运行时版本、可信网关、秘密文件、私有数据目录等生产门禁。

单台机器上的 Docker 网络用于模拟区域入口。实际绿/蓝/红分区、目标 AD、PKI、负载与恢复 SLO 仍按 [生产验收清单](../../docs/PRODUCTION_ACCEPTANCE.md) 验证。SQLite/本地存储仍是单节点候选架构。

## 容器与入口

| 容器 | 用途 | 宿主机发布 |
|---|---|---|
| core | 非 root SFSS，Unix socket | 无 |
| blue | mTLS 入口，连接共享 Unix socket | 无 |
| clamav | 内部扫描服务，只读病毒库 | 无 |
| green | 上传门户与 multipart API | 默认 `127.0.0.1:8443` |
| red | 本人放行文件下载门户 | 默认 `127.0.0.1:8444` |
| admin | 来源 CIDR 受限的管理入口 | 默认 `127.0.0.1:8445` |

核心和 Nginx 使用 UID/GID `10001:10001`。每个网关只挂载自己的服务端/客户端证书及蓝区信任材料。核心挂载 YARA 规则、自己的凭据和数据，使用只读根文件系统；数据和 socket 是显式可写挂载。

门户使用不同主机名，避免 host-only cookie 在同一主机名不同端口之间冲突：

```text
127.0.0.1 green-in.sfss.example.internal red-in.sfss.example.internal admin-in.sfss.example.internal
```

这是本机测试的 hosts 映射。远程访问时应使用实际 DNS/IP，并明确配置 `BIND_ADDRESS`、来源 CIDR 和宿主机防火墙。

## 先跑隔离验证

需要 Linux 容器模式的 Docker/Compose、宿主机 Python 3、OpenSSL 和足够的内存、磁盘。第一次构建需要访问批准的镜像/软件源；Docker Desktop 可用于验证。

```bash
cd deploy/docker-production-inbound
./smoke.sh
```

测试生成两天有效的独立 PKI、临时 Keycloak realm 和专用状态目录，运行真实 OIDC 授权码登录、ClamAV/YARA 和生产 cookie/CSRF 流程。不涉及真实企业目录、现有 Keycloak 数据或病毒库刷新操作。

如需保留容器并在浏览器上传下载：

```bash
./smoke.sh --keep
```

镜像站不可达时，可以显式使用已缓存且保留 registry digest 的镜像，例如本次验证使用：

```bash
./smoke.sh --keep --offline-images \
  --python-image python:3.12.12-slim-bookworm \
  --nginx-image nginx:1.27-alpine \
  --clamav-image docker.m.daocloud.io/clamav/clamav:1.5.4
```

这些示例版本不能代替正式发布的镜像审查。`--offline-images` 只省略基础镜像拉取；首次构建仍需访问软件源获取 YARA 等依赖。Keycloak 镜像可用 `--sso-image` 指定经批准的来源。

以脚本输出为准：它会显示实际端口、状态目录、测试 CA 和私密账号文件的位置。冒烟登录在隔离网络内执行；宿主机浏览器打开门户时需导入测试 CA 并设置各自的主机名，不能直接访问容器内部的测试 issuer。测试结束按输出清理该专用项目；普通停止不会删除持久化数据。

## 配置 Keycloak 和正式 PKI

1. 将 `answers.env.example` 复制到仓库外的私密应答文件，权限 `0600`。这是 literal `KEY=value` 文件，管理工具不会把它作为 shell 执行。
2. 填写 OIDC issuer、客户端 ID、各门户精确 HTTPS 回调地址、引导管理员、管理来源 CIDR、发布标识和存储容量。仅在隔离测试网络中允许明文 issuer；正式环境应提供浏览器和核心都信任的 HTTPS issuer，并关闭 `SFSS_SSO_ALLOW_INSECURE_ENDPOINT`。
3. 准备经过审查的 YARA 规则，以及下表的 TLS 文件。输入文件位于 `HOST_TLS_DIR`；准备工具将所需文件分别复制到组件挂载目录。

| 输入子目录 | 文件 |
|---|---|
| blue | `server.pem`、`server-key.pem`、`client-ca.pem`、`client-ca.crl.pem` |
| green / red / admin | 各自的 `server.pem`、`server-key.pem`、`client.pem`、`client-key.pem`、`blue-ca.pem`、`blue-ca.crl.pem` |

蓝区服务端 SAN 必须含 `blue-in-sfss.internal`，门户证书 SAN 必须包含对应入口主机名；三个网关客户端 CN 分别为 `sfss-green-gateway`、`sfss-red-gateway`、`sfss-admin-gateway`。

状态与凭据必须在两个独立的仓库外目录。准备工具只处理全新状态目录；已有数据库和权限异常不能通过再次 prepare 自动修复。

```bash
./manage.sh --env /path/to/inbound.answers.env lock-images
./manage.sh --env /path/to/inbound.answers.env lock-sso
./manage.sh --env /path/to/inbound.answers.env prepare
./manage.sh --env /path/to/inbound.answers.env build
./manage.sh --env /path/to/inbound.answers.env initialize
./manage.sh --env /path/to/inbound.answers.env preflight
./manage.sh --env /path/to/inbound.answers.env up
./manage.sh --env /path/to/inbound.answers.env status
```

`lock-images` 将输入镜像源解析并记录为不可变摘要，构建后核心也以镜像内容 ID 运行。`initialize` 仅接受新数据库并记录配置指纹；`up` 在离线严格预检通过后启动。需要 Docker daemon 权限；正式 `/srv`、`/etc` 路径的创建需相应宿主机权限。

首次 `prepare` 为内置 Keycloak 生成机密客户端及导入文件。Keycloak 启动时不会覆盖已有 realm；请通过 Keycloak 管理界面配置企业联邦、变更回调或轮换密钥。将导入文件视同密钥保管。

默认上传最大 2 GiB、分片 32 MiB、磁盘保留 100 GiB。测试环境显式使用至少 1 GiB 保留空间；正式值需要按数据量、组装副本、扫描临时空间和备份容量测量。

启动后，管理员需在 `/admin` 配置实际绿区上传 CIDR，默认仅允许本机。配置变更或凭据/规则轮换后停止业务，记录批准的新指纹、运行预检再启动。不要手工关闭门禁让容器继续服务。

## 停止、备份与审计

```bash
./manage.sh --env /path/to/inbound.answers.env down
./manage.sh --env /path/to/inbound.answers.env backup --output /new/export-dir/inbound.tar
./manage.sh --env /path/to/inbound.answers.env export-audit --output /new/audit-dir/inbound.jsonl
```

使用独立保留的备份摘要进行恢复演练，输出父目录必须不存在：

```bash
./manage.sh --env /path/to/inbound.answers.env restore \
  --archive /new/export-dir/inbound.tar \
  --expected-sha256 <独立记录的备份SHA256> \
  --output /new/restore-drill
```

恢复结果位于 `/new/restore-drill/sfss-inbound`，会再运行完整性校验；原数据目录保持保留。恢复操作在容器内保持 `/srv/sfss-inbound` 路径，因此历史数据库路径与正常数据挂载一致。正式切换前还需按升级流程配置新状态目录、凭据、指纹和预检。

离线操作需要核心停止，并验证原数据目录后执行。备份和导出输出必须是新文件，保存于数据目录之外。独立保留输出摘要/审计链头，再加密并异机保留；数据备份不包含外部 PKI、密钥和外部凭据文件。

病毒库更新由管理员手动触发：在后台“系统配置 → ClamAV 病毒库管理”查看当前已加载的病毒库版本、日期，点击“检查并更新病毒库”。更新由独立 updater 服务执行，仅此服务可写病毒库，核心通过只读挂载目录中的 Unix socket 请求固定更新操作。updater 不挂载 Docker socket，使用独立出口网络及封存的官方更新源配置。后台显示进度、结果与更新日志；ClamAV 每 30 秒检查并加载已更新库，点击“刷新版本”确认实际加载版本。更新超过 10 分钟或下载失败会显示失败原因，保留可用的旧库。

离线维护仍可使用管理工具的显式 `refresh-signatures` 命令，它先停止扫描和 updater，再从批准镜像站更新；后续执行预检、启动。记录更新来源和版本。CRL、证书、规则与密钥也需要独立的轮换监控。

ClamAV 使用独立的磁盘临时目录 `scanner-tmp`，权限 `0700`，不依赖小容量 tmpfs 存放整文件。需要为并发扫描和解包留出磁盘空间。核心及网关的默认停止宽限为 3700 秒，与 3600 秒请求窗口配合；仅用于空闲测试的强制短超时不能作为正式停止策略。

## 验收与限制

测试场景、实际结果和独立 QA 见 [Docker 验收记录](../../docs/DOCKER_INBOUND_ACCEPTANCE.md)。本地测试证明这套生产模式容器可运行，不替代真实 AD、正式 PKI、物理分区、浏览器兼容、最大文件/负载和灾难恢复验收。

### 扫描失败与隔离原因

上传页和管理后台的隔离/拒绝状态下显示原因，可点“扫描详情”；安全事件与审计事件提供“查看原因 / 详情”。上传传输失败保留在表单下方，文件列表首页每 5 分钟刷新异步扫描结果。已加载多页时使用手动刷新，避免重置正在浏览的历史记录。

ClamAV 连接超时为 15 秒，健康检查保持短超时；`SFSS_CLAMAV_SCAN_TIMEOUT_SECONDS` 默认 1860 秒，为整个文件传输和等待结果的总时限。`SFSS_SCAN_TIMEOUT_SECONDS` 默认 2100 秒，生产配置要求至少多留 60 秒。修改运行配置后需停机、更新指纹并执行严格预检。超时仍会隔离，不能因为延长时限而跳过扫描。

容器日志中的 `scan_disposition` 包含 `object_id`、`direction`、`state` 和 `reason`；持久审计的状态变化事件也记录相同的扫描详情。历史记录中的 `unavailable: TimeoutError` 会原样展示，新的超时记录会标明连接、传输或等待结果阶段。历史审计不会被改写。

扫描器组合使用选择器：生产环境可选 ClamAV 或 ClamAV + YARA；开发测试环境另提供 Mock/YARA 组合。更新期间后台每 5 秒查询进度，红绿区文件列表自动刷新间隔为 5 分钟，其他时间使用手动刷新。


### 离线病毒库上传

后台“系统配置 → ClamAV 病毒库管理”可选择官方签名的 `main.cvd`、`daily.cvd` 或 `bytecode.cvd`，单文件最多 512 MiB；选择相应库类型后点“上传并验证更新”。只接受官方签名 CVD，不接受没有可验证签名的自定义库或 CLD。上传通过管理入口流式转发到 updater，无需让核心写入病毒库目录。

安装前验证签名与完整性、归档中的库类型、版本不回退，以及 ClamAV 实际加载结果。在线更新与上传更新互斥；失败会显示原因并保留旧库，成功后 30 秒内自动重载。点击“刷新版本”核对扫描器实际加载版本。成功扫描的文件也可点击“扫描详情”查看每个扫描器结果。


### 后台调整 ClamAV 扫描文件数上限

“安全、扫描与大文件传输策略”显示当前部署配置中的 `MaxFiles` 和已保存的待生效值，可输入 1–200000；0（无限制）不接受。该项修改需要重启 ClamAV，病毒库自动重载不会重新读取扫描限制。

保存仅暂存到数据库并审计，应用核心不能直接写扫描器配置。生产配置变更会关闭数据面。在业务停止后执行 `fingerprint`，工具将待生效值写入受控 `clamd.conf`，再记录配置指纹和封存配置；`preflight` 强制重新创建 ClamAV，验证新配置与扫描依赖，最后启动服务。示例：

后台保存后可用一条命令完成变更流程：

```bash
./manage.sh --env /path/to/inbound.answers.env apply-clamav
```

该命令保存变更前配置到状态目录的 `changes/clamav-<id>/config`，停止核心、应用待生效扫描上限、更新指纹、严格预检、启动扫描器/updater、重新创建核心以加载新指纹，最后启动入口并等待容器健康。它不构建镜像、不删除持久数据、不修改后台保存的策略值；配置快照不代替业务数据备份。普通策略和其他配置也会纳入新指纹，执行前应确认所有已保存变更。

预检或启动失败时停止核心并报告原因和配置快照位置；不自动回退数据库策略，不通过关闭门禁恢复服务。修复后可再次执行。停止操作按现有宽限时间等待请求结束，执行期间业务暂停。

当前保留的隔离测试实例需要显式携带 QA override：

```bash
./deploy/docker-production-inbound/manage.sh \
  --env /tmp/sfss-production-qa-i1bs5se2/answers.env \
  apply-clamav \
  --compose-override /tmp/sfss-production-qa-i1bs5se2/qa-compose.json
```

`--compose-override` 可用于 `apply-clamav` 和 `update-domain`，允许增加测试网络与辅助服务，不允许覆盖正式组件的镜像、挂载、命令、环境、权限或基础网络配置。既有测试身份服务和客户端保持保留，该命令不会删除容器网络。

也可分步执行：

```bash
./manage.sh --env /path/to/inbound.answers.env down
./manage.sh --env /path/to/inbound.answers.env fingerprint
./manage.sh --env /path/to/inbound.answers.env up
```

`up` 包含严格预检。隔离 Keycloak 测试实例需保留其 QA override，启动仍使用 smoke 输出的完整 Compose 命令。修改其他应用策略通常需要生产核心的指纹/预检/重启流程，只有扫描器本身的配置变更才要求读取新的 ClamAV 配置；预检流程会重新创建扫描器确保配置加载。

其他部署方式可用 `SFSS_CLAMAV_CONFIG_FILE` 指向只读挂载的 ClamAV 配置，以显示当前值；未提供配置文件时字段禁用，不能假称已修改远端扫描器。配置暂存值与部署配置不一致时，生产运行门禁和预检都会拒绝放行。

### 一键更新入口域名和证书

先由公司 CA 签发覆盖新域名 SAN 的服务端证书，准备 PEM 证书链及匹配的未加密私钥，再执行：

```bash
./manage.sh --env /path/to/inbound.answers.env update-domain \
  --zone admin --domain admin-in.company.internal \
  --certificate /secure-staging/admin-fullchain.pem \
  --private-key /secure-staging/admin-key.pem
```

`--zone` 支持 admin、green、red，仅修改所选入口；当前隔离测试实例追加 `--compose-override /tmp/sfss-production-qa-i1bs5se2/qa-compose.json`。该功能适用于本部署包的单机 Docker 拓扑，不用于远端网关或宿主机 Nginx。

脚本在停机前验证域名格式、证书 SAN/域名匹配、有效期及私钥匹配；不生成 CA 或自行签发正式证书，也不修改 DNS 或终端信任库。CA 链是否受目标客户端信任需由部署方确认。脚本保存原配置和证书/私钥到 `changes/domain-<id>`，停止核心，写入所选入口证书、私钥和 `server_name`，设置容器要求的 UID/GID 10001、0444/0400 权限，然后执行指纹、严格预检、启动和 Nginx reload。镜像、数据库、网关客户端证书 CN 及 blue 上游域名保持保留。

失败时停止核心并报告快照位置，保留现场供排查，不自动切回旧配置。此流程同样会确认其他已保存的应用策略，包括待生效扫描上限；运行前核对变更范围。证书轮换后更新部署方保留的原始 TLS 输入材料，避免以后新部署仍使用旧证书。更新成功后从新域名重新登录；旧域名的 host-only cookie 不会自动转移。

## 统一入口分发（可选，严格模式）

用户只需记住一个域名（如 `sfss.example.internal`）。入口网关只做一件事：按**来源网段**把访客 `302` 到所属区域的门户。

- 无后端、不设 Cookie、不处理登录、不代理任何 `/v1` 或静态资源——被攻破的最坏结果只是把人导向某个门户；门户自身的 mTLS 身份、会话区域绑定、路由面默认拒绝不受影响。
- 区域由 `$remote_addr` 决定，不接受 Host/路径/请求头自报；绿区与红区来源网段不得重叠（`manage.py` 校验）。
- 来源不在任一区域网段 → **403**（不提供选择页，不泄露门户地址）；`/admin` 仅管理面白名单网段可见，其他来源与任意路径同样 **404**。
- 非 GET/HEAD → 405（请求体从不被读取）；未携带入口 SNI 的 TLS 握手直接拒绝（`ssl_reject_handshake`）；Host 与 SNI 不匹配 → 404。
- 若入口前方确有可信负载均衡器，必须在 `deploy/nginx/landing-inbound.conf` 显式配置 `set_real_ip_from` + `real_ip_header`；默认不读 `X-Forwarded-For`。

启用：在 `answers.env` 设置 `LANDING_DOMAIN` 及 `LANDING_*`（见 `answers.env.example`），提供 `HOST_TLS_DIR/landing/` 证书，重新 `prepare`（新部署）或按配置变更流程重渲染。

QA 中三个隔离网段的客户端容器（`qa-green`/`qa-red`/`qa-admin`）可分别验证“来源 → 门户”的映射与拒绝分支。
