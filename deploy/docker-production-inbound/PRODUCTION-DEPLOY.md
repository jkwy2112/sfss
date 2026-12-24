# SFSS V1 入站生产部署：从裸机到部署完成

本手册覆盖一台裸机从零到**可用的入站系统**（绿区上传 → 隔离扫描 → 放行 → 红区下载）的完整过程。
每个阶段一条命令，每个参数在 `answers.production.env.example` 里都有功能说明。

## 适用范围

| 本流程交付 | 不在本流程内 |
|---|---|
| 入站传输、管理台、统一入口、对象存储、病毒扫描、只换核心镜像的原地升级 | 外发方向、高可用；基础镜像、容器编排或数据库结构有变化的版本升级（这类仍走全新部署） |
| 对接独立部署的身份服务（Keycloak，标准 OIDC） | 身份服务本身（见 [keycloak-standalone](../keycloak-standalone/README.md)） |
| 证书申请材料、证书校验与安装、证书更换 | 在 AD CS 上审批；主机防火墙规则；DNS 记录 |
| 只读体检、部署后验证、停机备份与恢复演练 | 监控告警系统、渗透测试、各方签字 |

交付的是**生产候选版本**：目标环境的最终验收仍按 [PRODUCTION_ACCEPTANCE.md](../../docs/PRODUCTION_ACCEPTANCE.md) 执行。

## 全流程一览

| 步骤 | 命令 | 做什么 | 产出 |
|---|---|---|---|
| 0 | （手工） | 准备主机、域名、防火墙、身份源对接信息、规则文件 | 一份应答文件和几个私有文件 |
| 1 | `check-host` | 只读体检；首次裸机检查若仅缺 Docker，可进入初始化 | 初检报告 |
| 2 | `bootstrap` → `check-host` | 安装 Docker 与 Compose，创建目录，再次体检；仍有 FAIL 则停止 | 可用的 Docker 与目录结构 |
| 3 | `certs request` → AD CS → `certs import` | 生成私钥与 CSR，校验并安装签发的证书 | 四张对外证书 |
| 4 | `pki init` | 生成内部 mTLS 证书 | 蓝区入口与网关之间的信任 |
| 5 | `deploy` | 锁定镜像、准备、构建、初始化、预检、启动、验证 | 运行中的系统 |
| 6 | `admin-password` + 浏览器 | 在主机上创建管理员 `admin` 并设置口令；用它登录管理台 | 可登录的管理员 |
| 7 | 管理台 | 配置允许上传的来源网段 | 可以开始上传 |
| 8 | （手工） | 目标环境验收 | 验收证据 |

所有命令的调用形式相同：

```bash
cd deploy/docker-production-inbound
./stack.sh --env /root/sfss-answers.env <命令>
```

## 第 0 步：准备

### 0.1 主机与网络

| 项目 | 要求 |
|---|---|
| 主机 | Ubuntu 24.04（参考目标）、16 GiB 内存（最低 8 GiB）、按数据量规划的磁盘、root 权限 |
| 地址 | 一个专用的宿主机 IPv4 地址（应答文件的 `BIND_ADDRESS`） |
| DNS | 四条记录指向该地址：`sfss.cddk.cn`（统一入口）、`public.sfss.cddk.cn`（绿区门户）、`ic.sfss.cddk.cn`（红区门户）、`admin.sfss.cddk.cn`（管理台） |
| 入站防火墙 | 对绿区网段放行绿区门户端口；对红区网段放行红区门户端口；对**所有需要登录的网段**放行统一入口的 443；仅对管理网段放行管理台端口 |
| 出站防火墙 | 核心容器 → 身份服务的 HTTPS 端口；更新器 → 病毒库镜像站 |

四个入口的端口都在应答文件里配置。推荐统一入口用 443，三个门户用 8443/8444/8445——用户只需要记住一个域名。

### 0.2 身份服务

SFSS 不运行身份服务。已有企业 Keycloak 时，向 IAM 团队申请一个**机密 OIDC 客户端**：启用标准授权码流、
PKCE S256 和客户端密钥表单认证；请求 `openid` 时 UserInfo 须返回 `preferred_username`。分别登记绿区、红区、
管理台的精确 HTTPS 回调地址（含非默认端口和 `/v1/auth/sso/callback`，不用通配符）。浏览器和核心必须能解析、
访问同一个 issuer 并信任其证书。无需在 SFSS 主机安装 Keycloak。若 IAM 使用仓库提供的
[独立部署包](../keycloak-standalone/README.md)，可用其 `sfss-client` 命令开通。两种方式均交付以下参数：

| 应答文件里的参数 | 来源 |
|---|---|
| `SFSS_SSO_ISSUER_URL` | Keycloak 打印的 issuer |
| `SFSS_SSO_CLIENT_ID` | Keycloak 应答文件里的 `SFSS_CLIENT_ID` |
| `SFSS_SSO_REDIRECT_URIS` | Keycloak 应答文件里的 `SFSS_REDIRECT_URIS` |
| `SFSS_SSO_CLIENT_SECRET_SOURCE` | Keycloak 导出的客户端密钥文件（拷到本机，权限 0600） |

### 0.3 文件清单

| 放在哪里 | 是什么 | 权限 |
|---|---|---|
| `/root/sfss-answers.env` | 应答文件：由 `answers.production.env.example` 复制并逐项填写 | 0600 |
| `/root/sfss-provision/sso-client-secret` | 身份服务导出的客户端密钥（至少 32 位） | 0600 |
| `/etc/sfss-inbound-production/enterprise-ca.pem` | 企业 CA 证书包：中间 CA 在前，根 CA 在后 | 0644 |
| `/root/sfss-provision/rules/production.yar` | 经安全审查的 YARA 规则 | 0644 |
| 完整版本源码归档、镜像归档、构建锁及独立批准的摘要 | 见下节；不要只复制 `deploy/`。保留 `src/`、`requirements-production.txt`、`deploy/` 和 `docs/` 的相对位置 | — |

### 0.4 AD CS 证书模板

向 PKI 管理员确认有满足以下条件的模板（名字填在 `ADCS_SERVER_TEMPLATE`）：

- 用途包含**服务器身份验证**；
- 主体和 SAN 都允许**在请求中提供**；
- 不需要导出私钥（私钥在本机生成，不出主机）。

没有的话，请 PKI 管理员从“Web 服务器”模板复制一份并启用上述两项。缺少 SAN 的证书在导入时会被拒绝。

### 0.5 镜像

**推荐交付预构建镜像**：[发布方制包与目标机收件步骤](RELEASE-HANDOFF.md)。目标机不需要 Git、镜像仓库、
APT/APK/PyPI 构建源，也不需要开发者的工作区。完全离线安装 Docker 时仍需随包提供与目标系统/架构匹配的
Docker、Compose 及其依赖 `.deb`；基础 OS 需已有 Bash、Python 3（参考 Ubuntu 24.04 自带版本）、OpenSSL 和 coreutils。
这里的离线指不连接公网；正式服务仍需内网 DNS、NTP、Keycloak，以及批准的病毒库维护渠道。

仅当目标机构建器可访问批准的软件源时才选现场构建：`deploy` 会拉取镜像并构建；
`deploy --offline-images` 仅跳过基础镜像拉取，仍要求 Python/Nginx/ClamAV 有 registry digest 且可访问构建软件源。

## 第 1 步：体检

```bash
./stack.sh --env /root/sfss-answers.env check-host
```

只读，不修改任何东西。检查应答文件、操作系统、Docker、目录与磁盘、时间同步、端口占用、DNS 解析，
以及客户端密钥文件、企业 CA 证书包、YARA 规则文件。输出里每一行标 PASS / WARN / FAIL：
除首次裸机尚未安装/启动 Docker 而准备执行 `bootstrap` 外，FAIL 必须解决。WARN 须逐项核实，
尤其是端口占用与 DNS；正式部署前从主机、客户端分别验证解析。身份源应解析到独立的 IAM 地址。

## 第 2 步：初始化主机

```bash
./stack.sh --env /root/sfss-answers.env bootstrap
./stack.sh --env /root/sfss-answers.env check-host
```

需要 root，可重复执行。按应答文件 `DOCKER_INSTALL_MODE` 安装 Docker Engine 与 Compose 插件
（`none` 表示组织已装好；`distro` / `docker-repo` / `offline` 见应答文件说明），然后创建状态、
TLS 输入和工具工作目录。秘密目录不在这里创建，由部署时的 `prepare` 创建并直接交给服务账号。
它不修改主机防火墙——结束时会把需要放行的端口打印出来。

## 第 3 步：证书

```bash
./stack.sh --env /root/sfss-answers.env certs request
```

在本机为四个入口各生成一把私钥（保存在 `STACK_DIR/keystore`，不出主机）和一份 CSR，并生成：

- `STACK_DIR/enrollment/outbox/submit.cmd`：在能访问 CA 的加域 Windows 主机上运行的提交脚本；
- `STACK_DIR/enrollment/outbox/README-ADCS.md`：模板要求、提交方式、取回方式。

把 CSR 交给 AD CS（运行 `submit.cmd`，或把 `.req` 文件交给 PKI 团队）。CA 要求审批时，
按 README 里的 `certreq -retrieve` 命令取回。把签发的证书放进一个目录，按角色命名
（`green.cer`、`red.cer`、`admin.cer`、`landing.cer`；也接受 `.crt` / `.pem` / `.p7b`），然后导入：

```bash
./stack.sh --env /root/sfss-answers.env certs import --inbox /root/inbox
```

导入时逐张校验：与本地私钥匹配、SAN 含对应主机名、用途为服务器身份验证、剩余有效期不少于 `MIN_CERT_DAYS`、
证书链能被企业 CA 证书包验证。任何一项不满足都不会安装，并说明原因。

## 第 4 步：内部证书

```bash
./stack.sh --env /root/sfss-answers.env pki init
```

蓝区入口与三个区域网关之间的 mTLS 证书只在容器之间使用，由本机两个相互独立的 CA 签发，不经过 AD CS。
CA 私钥保存在 `STACK_DIR/keystore/internal`，**必须随部署秘密一起备份**。

## 第 5 步：部署

```bash
# 预构建交付：先按 RELEASE-HANDOFF.md 校验、解包和 docker load
./stack.sh --env /root/sfss-answers.env deploy \
  --image-lock /root/sfss-release/images.lock.json --expected-sha256 "$LOCK_SHA256"
# 或选择现场构建（不要两种都运行）：./stack.sh --env /root/sfss-answers.env deploy
```

依次执行并逐项检查：

1. 锁定镜像：来源解析为不可变摘要，之后任何替换都会被拒绝；
2. `prepare`：全新的状态目录——渲染配置、复制证书、生成核心的信任包（镜像系统根证书加企业 CA）、生成秘密并复制客户端密钥；
3. 现场构建时执行 `build`；预构建路径先核对构建锁、源码、版本与镜像来源，再按内容指纹核对全部已加载的镜像，跳过构建；
4. `initialize`：新数据库、配置指纹、创建对象存储的功能桶；
5. 严格预检通过后启动；
6. 等待全部容器健康；
7. 自动执行一遍 `verify`（见下）。

失败时保留输出并停止切流。`verify` 在容器启动后运行，失败不表示服务已停止；必要时用 `stop` 隔离。
`prepare` 和 `deploy` 仅用于新状态目录，不要删除已有数据后重试。若已完成初始化，排除 DNS、证书、路由等原因后用
`start` / `verify` 复验；若首次初始化未完成，保留失败目录和日志，由变更负责人批准使用新的空目录重新部署。

## 第 6 步：管理员与首次登录

平台管理员**只有本地账号 `admin`**。域用户经企业 SSO 登录后一律是普通用户，不能成为管理员。

1. 在服务器上创建管理员并设置口令：

```bash
./stack.sh --env /root/sfss-answers.env admin-password
```

   该命令只能在主机上执行：本地账号 `admin` 不存在时创建它并设为平台管理员，在终端里提示输入口令
   （至少 8 位，建议 16 位以上），然后自动重新封存配置指纹、恢复服务并验证。再次执行即重置口令。

2. 打开管理台 `https://admin.sfss.cddk.cn:<管理台端口>`（页面在它自己域名的根路径上，不带 `/admin`）。管理台用点“应急登录（仅本机管理员）”后出现的输入框，
   输入 `admin` 和刚才的口令；域用户则点“使用企业 SSO 登录”。身份服务不可用时，管理员也用这个输入框登录。

关于账号的规则：

- **域用户不是管理员。** 应答文件里 `SFSS_BOOTSTRAP_ADMINS` 留空时，没有任何域用户会自动成为平台管理员，
  网页上也不能把域用户设为平台管理员（改角色或勾选管理员标志都会被拒绝）。域用户首次登录时自动创建，
  默认角色是“普通用户”，平台管理员可以在「用户管理」里调整它的角色和启停。
  只有应答文件里明确列出的引导账号才会经 SSO 登录成为管理员；本部署留空，不使用这种方式。
- **绿区和红区门户只引导 SSO**，页面上没有账号口令输入。管理台入口才有“应急登录（仅本机管理员）”：点开后出现的
  输入框只接受 `admin`，填写域用户的账号会被拒绝并提示改用 SSO。
- **本地账号和口令只能在主机上管理。** 网页上不能创建本地账号，也不能设置或修改任何口令（包括 `admin` 自己的）；
  管理员不能在网页上被停用、降级或删除。
- **撤销某个账号的本地口令**（例如旧部署里引导管理员曾被设过应急口令；撤销后它只能经 SSO 登录）：

  ```bash
  ./stack.sh --env /root/sfss-answers.env revoke-local-password --username <账号>
  ```

  至少保留一个持有本地口令的平台管理员，否则命令拒绝执行。

## 第 7 步：允许上传

在管理台的「传输配置」里填写**允许上传的绿区来源网段**。默认只允许本机，配置之前任何人无法上传。
内容类型白名单也在这里维护，只有平台管理员可见、可改。

两者的后果不同：**上传来源网段**保存在独立的策略表里，保存后立即生效，不需要停机。
**内容类型白名单**和「系统配置」里的 ClamAV 文件数上限计入配置指纹，保存后系统进入“配置未接受”状态
（就绪检查失败），必须走“停机 → `manage.sh fingerprint` → 启动”重新封存。建议把这类设置一次改完，再封存一次。

## 第 8 步：目标环境验收

以下必须人工执行并留存证据，本工具不代替：

在工单记录发布 ID、主机、执行时间、实际来源网段、操作人和结果；在管理主机保存 `check-host`、`deploy`、
`verify` 输出（Bash 用 `set -o pipefail` 再 `命令 2>&1 | tee 日志`，避免忽略失败）。不要截取令牌、Cookie 或口令。
准备本地管理员 `admin` 及两个普通账号 A/B（经企业 SSO 登录），两个客户端分别位于真实绿区、红区。按以下顺序执行：

| 操作 | 通过标准及留证 |
|---|---|
| 管理网段登录管理台，设置实际绿区上传 CIDR，核对文件类型策略、病毒库版本与更新时间 | 保存策略、扫描引擎/规则版本；绿区、红区不能访问管理面 |
| 绿区 A 登录；选用策略允许的无敏感内容文件（大小超过一个分片且不超过上限），执行 `sha256sum 文件名`；从绿区门户上传 | 记录原始 SHA-256、大小、对象 ID；观察扫描完成变为 `released`。上传完成或 HTTP 202 只表示排队 |
| 红区以 A 重新登录并下载，执行 `sha256sum 下载文件名`；再用 B 登录查看 | 两端摘要逐字相同；B 无法查看或下载 A 的对象。红区无上传入口，绿区不能下载放行文件 |
| 在批准的测试窗口，从绿区上传安全团队提供的 EICAR 测试样本；用红区 A 核查 | 扫描详情表明由扫描器拒绝，红区取不到文件；仅前端扩展名拦截不算通过。记录对象 ID、时间与对应审计事件 |
| 在绿区中断多分片传输并恢复；在不允许的来源尝试上传；在隔离验收环境模拟扫描器不可用 | 续传后的全文件摘要不变；来源策略拒绝；扫描未成功的对象不能下载。记录策略判定和最终对象状态 |

任何预期不符，记为未通过，不开放业务流量。继续完成下列现场项目：

- 用真实企业账号（经身份服务的目录联邦）从**真实的绿区网段**打开 `https://sfss.cddk.cn`，确认被跳转到绿区门户；
  从红区网段打开，确认被跳转到红区门户；从其它网段打开，确认得到 403。
- 完成一次上传 → 扫描 → 放行 → 红区下载，核对 SHA-256；上传 EICAR 测试文件，确认被拒绝且不可下载。
- 按批准的最大文件大小和并发做负载测试；验证断点续传、慢客户端、存储写满等场景。
- 备份并离站保存；在隔离环境做一次恢复演练。
- 配置监控告警（容器健康、证书到期、病毒库更新、磁盘余量、`/ready`）。
- 按 [PRODUCTION_ACCEPTANCE.md](../../docs/PRODUCTION_ACCEPTANCE.md) 完成其余各项与签字。

## 部署后验证

```bash
./stack.sh --env /root/sfss-answers.env verify
```

从本机检查：容器状态、四个入口的证书链（按主机名校验、剩余有效期）、管理台就绪与配置指纹被接受、
三个门户可访问、身份服务的发现文档可达且证书受信任、每个门户的登录入口都跳转到身份服务并携带**登记过的**回调地址
（这一步同时证明核心容器能经 HTTPS 访问身份服务）、统一入口对来源网段的处理、区域路由隔离。

注意：验证过程中会对每个门户发起一次登录入口请求，审计里会留下三条“登录跳转”记录，属正常现象。

## 运行维护

| 命令 | 作用 |
|---|---|
| `status` | 容器状态 |
| `verify` | 部署后验证 |
| `stop` / `start` | 停止（保留数据；`--grace` 秒，默认等待 300 秒让在途传输结束）/ 预检后启动并验证 |
| `backup --output 文件` | 停止服务后导出停机备份；完成后保持停止，需 `start` 恢复 |
| `export-audit --output 文件` | 停止服务后导出审计；完成后保持停止 |
| `restore-drill --archive 备份 --expected-sha256 摘要 --output 新目录` | 恢复演练到全新目录并校验 |
| `renew --role green\|red\|admin\|landing --certificate 文件 --private-key 文件` | 更换一张企业 CA 证书（停机） |
| `pki rotate [--renew-ca]` | 轮换内部 mTLS 证书（停机）；`--renew-ca` 同时更换两个内部 CA |
| `admin-password` | 设置或重置本地应急管理员 `admin` 的口令（只能在主机上执行） |
| `revoke-local-password --username <账号>` | 撤销一个账号的本地口令（此后只能经企业 SSO 登录） |
| `smtp-password` | 设置或更换审批邮件的 SMTP 口令（只能在主机上执行；不停服） |
| `access-policy` | 显示数据库里记录的网络访问白名单（管理台与统一入口的来源网段、各门户允许访问的来源；网页只读） |
| `access` | 查看和修改网络访问白名单（`show` / `add` / `remove` / `set`；修改只能以 root 在主机上执行）：写入数据库、重新渲染并重启，见下文 |
| `set-access-policy` | 修改网络访问白名单的长选项写法（留给已有脚本；日常用 `access`） |
| `upgrade-release --image-lock 文件 --expected-sha256 摘要` | 更换发布包而不重置数据（原地升级，只能以 root 在主机上执行）：停机备份、换核心镜像、重新渲染封存、启动并验证；没有通过验证自动回退，见下文 |

### 修改网络访问白名单

谁能打开管理台、统一入口把访客导向哪个门户、哪些来源能直接打开绿区与红区门户，由一条**保存在数据库里**的记录决定，
共五个名单：管理来源网段、导向绿区的来源网段、导向红区的来源网段、绿区门户允许访问的来源、红区门户允许访问的来源
（后两个见下文“导向名单与门户名单是两回事”）。
部署时（`deploy` → `initialize`）把应答文件里的值记入数据库作为初始值；此后**以数据库记录为准**，再改应答文件里的这几项不会生效。

- 管理台「系统」→「传输配置」里的“访问来源”卡片只读显示这条记录，网页上没有任何修改入口。
- 修改只能在服务器上以 root 执行，每次修改都记入审计日志。日常用短写法 `access`：**操作在前、名单居中、网段在后**，
  一行写得下，一眼看得出哪一段是操作、哪一段是名单、哪一段是网段（2026-12-24 起；原来的长选项写法见本节末尾）。

  - 操作：`show` 查看、`add` 加网段、`remove` 减网段、`set` 整体替换（给出的网段就是这个名单的全部内容）。
  - 名单：`admin` 管理台，以及统一入口的 `/admin`（不能为空）；`landing-green` 统一入口首页导向绿区门户；
    `landing-red` 统一入口首页导向红区门户；`portal-green` 绿区门户允许访问的来源；`portal-red` 红区门户允许访问的来源。

  ```bash
  ./stack.sh --env /root/sfss-answers.env access show                    # 查看五个名单
  ./stack.sh --env /root/sfss-answers.env access add admin 10.13.13.156   # 管理来源加一个地址
  ./stack.sh --env /root/sfss-answers.env access remove landing-red 10.11.15.0/24
  ./stack.sh --env /root/sfss-answers.env access set portal-red 10.13.24.0/24 10.11.24.0/24 10.20.24.0/24
  ./stack.sh --env /root/sfss-answers.env access set portal-green ""      # 取消绿区门户的来源限制
  ```

  几段修改写在同一条命令里，服务只重启一次；名单用 `+` 连起来，是把同一些网段加到（或减自）每一个名单：

  ```bash
  ./stack.sh --env /root/sfss-answers.env access add landing-green+portal-green 10.11.16.0/24
  ./stack.sh --env /root/sfss-answers.env access remove landing-red 10.11.15.0/24 \
      add landing-red 10.13.15.0/24
  ```

  完整的说明和示例看 `./stack.sh --env <应答文件> access --help`。

- 没给出的名单保持不变。命令先列出修改前后的值（带 `*` 的是本次要改的，加了什么、去了什么各占一行）并要求输入 `yes` 确认
  （脚本里加 `--yes`），然后停服、写入数据库、用数据库记录重新渲染网关与核心配置、重新封存配置指纹、启动并等待容器健康，
  **服务中断约 1 到 2 分钟**。渲染失败会自动回滚。命令结束后再执行一次 `verify` 留证（它自己不跑完整验证）。
- 名单怎么写：

  - 网段可以写 CIDR，也可以只写单个地址（按 /32 处理）；带主机位的写法会被规范化成所在网段（`10.11.13.5/24` 即
    `10.11.13.0/24`）。`access` 里多个网段用空格隔开（逗号也行），每项最多 100 个，任何名单都不能是 `/0`。
  - 五个名单（`admin`、`landing-green`、`landing-red`、`portal-green`、`portal-red`）**可以分别修改**，没给出的保持不变；
    写在同一条命令里时服务只重启一次。
  - `set` 给出的是该名单的**全部内容**（整体替换，不是追加）：例：现在的管理来源是 `10.11.70.0/24,10.13.70.0/24`，
    想加一个网段却写 `access set admin 10.11.13.0/24`，原来两个会被去掉。只加减几个网段时用 `add` / `remove`，不用重写
    整个名单；要减的网段不在名单里，命令直接报错，加的已经在名单里则提示没有变化，都不重启。
    同一个名单不能既 `set` 又 `add` / `remove`。
  - 管理来源名单至少一项。改它之前确认自己所在的网段仍在名单里，否则改完管理台就打不开了，
    只能回到主机上再用本命令改回来。
  - 绿区、红区两个**导向**名单都不能为空；合并后同一个地址不能同时出现在两者里（统一入口按来源网段决定把访客送到哪个门户）。
  - 两个**门户**名单可以为空，空表示不限制；要取消对一个门户的限制，给一个空值：`access set portal-red ""`。
    同一个网段可以同时出现在绿区门户和红区门户的名单里。
    所有校验都在停服之前完成。
- **长选项写法**（2026-12-21 起，留给已有的脚本）：`set-access-policy --add-<名单>-cidrs` / `--remove-<名单>-cidrs` 加减网段，
  `--management-cidrs` / `--landing-green-cidrs` / `--landing-red-cidrs` / `--green-portal-cidrs` / `--red-portal-cidrs` 整体替换，
  与 `access` 落到同一段代码；全部选项和示例看 `./stack.sh --env <应答文件> set-access-policy --help`。
- 这条命令只管“谁能打开管理台、统一入口把访客送到哪个门户、哪些来源能直接打开门户”，不管上传权限。哪些网段能在绿区门户上传，
  由平台管理员在管理台「传输配置」里的“上传来源白名单”设置。

#### 导向名单与门户名单是两回事

- **导向名单**（绿区来源、红区来源）只决定一件事：访客打开统一入口地址（`LANDING_DOMAIN`）时，按来源网段被 302 送到绿区还是红区门户。
  它**不限制**访客直接打开门户地址（`GREEN_HOSTNAME:GREEN_PORT`、`RED_HOSTNAME:RED_PORT`）——名单之外的网段只是不会被统一入口
  导向这个门户，直接打开门户地址照样能进。
- **门户名单**（`portal-green` / `portal-red`，长选项 `--green-portal-cidrs` / `--red-portal-cidrs`）限制的是直接打开门户本身：名单不为空时，只有名单里的来源能打开这个门户的
  页面和接口，其余来源在区域网关得到 403（TLS 握手照常完成，拒绝发生在 HTTP 层）。名单为空的门户不限制。
  所以“只有某几个网段能打开红区门户”要改的是 `portal-red`，不是 `landing-red`。
- 门户名单由区域网关执行。服务器自己的地址（发布地址 `BIND_ADDRESS`、网桥网关地址、`127.0.0.1`）始终放行，供健康检查、
  部署验证（`verify`）和本机的 `status` 使用；它们是服务器自己，不是用户网络。
- 企业 SSO 的回调也是浏览器带着凭证直接访问门户地址，来源与打开页面时相同，不受影响。
  两类名单要配合着设：某网段会被统一入口导向红区、却不在红区门户名单里，访客被跳转到红区后得到 403。

### 关闭病毒扫描（需要主机授权）

默认情况下生产部署**不能关闭病毒扫描**：管理台「系统」→「传输配置」的“扫描器组合”里，去掉 ClamAV 的选项是灰的。
这是刻意的——病毒查杀是文件放行的前提。

如果这个部署确实需要（例如只传内部可信文件，或由别的系统负责查杀），由主机上的 root 在应答文件里授权：

```
SFSS_ALLOW_CLAMAV_DISABLE=yes
```

这一项属于封存配置，只能由主机上的 root 修改：

- **新部署**：直接写进应答文件，随 `deploy` 一起渲染和封存。
- **已有部署**（追加或收回授权）：已渲染的配置不会跟着应答文件变，而部署工具里没有单独的“重新渲染”命令。唯一会在已有部署上
  重新渲染并封存的是 `set-access-policy`，它只在名单确有变化时执行，所以借它触发（每一步约 1–2 分钟，各重启一次）：

  1. 编辑 `/root/sfss-answers.env`，加上或删去这一行。
  2. `./stack.sh --env /root/sfss-answers.env set-access-policy --management-cidrs <管理来源名单，再加一个贵单位网络里不会用到的网段> --yes`
  3. `./stack.sh --env /root/sfss-answers.env set-access-policy --management-cidrs <原来的管理来源名单> --yes`
  4. `./stack.sh --env /root/sfss-answers.env verify`

  管理来源名单以 `./stack.sh --env /root/sfss-answers.env access-policy` 显示的为准。名单本来就要改的话，只做第 2 步。
  这两步都会在审计日志里留下访问白名单变更记录。做法已在隔离环境里用同一个部署包演练过（`smoke.sh`）。

授权之后，平台管理员这样关闭：

1. 管理台「系统」→「传输配置」，把“扫描器组合”改成“关闭病毒扫描（只运行 YARA 规则）”，保存。
2. 停机重新封存并启动（同第 7 步）：`./stack.sh --env /root/sfss-answers.env stop` → `./manage.sh --env /root/sfss-answers.env fingerprint` → `./stack.sh --env /root/sfss-answers.env start`。

关闭之后：

- 上传的文件只经 YARA 规则检查即放行，不再经过 ClamAV。
- **页面上没有任何提示**：门户不显示“病毒扫描已关闭”，下载的人看不出文件有没有经过查杀；是否另行告知，由管理方自己决定。
- 这次操作记入审计日志（`admin.config.update`，详情里有新的扫描器组合）。
- 「扫描器」页不再提供病毒库更新。

恢复病毒扫描：把“扫描器组合”改回“ClamAV + YARA”，同样停机重新封存并启动。

收回授权：由主机上的 root 按上面“已有部署”的步骤，把这一行从应答文件里去掉。**先在管理台把 ClamAV 加回去，再收回**：
如果收回时“扫描器组合”里仍没有 ClamAV，核心会拒绝启动，预检也不通过。

### 更换发布包（原地升级）

新发布包与已部署的发布包之间**只有核心镜像和更新器镜像不同**时，不必全新部署：数据目录、秘密与证书原地保留，
账号、会话、文件和数据库里的配置（网络访问白名单、上传来源白名单、审批流程等）都还是原来的。中断时间主要花在
停机备份、数据校验和预检上：命令的确认提示按 2 到 3 分钟估计，隔离冒烟的小数据集上实测约 70 秒。
下面任何一项与已部署的发布包不同，仍然要按「迁移到全新的主机（重新部署）」处理；工具在改动任何东西之前把不能原地
安装的原因全部列出来并拒绝：

- 基础镜像（Python、Nginx、ClamAV，以及启用对象存储时的镜像）；
- `compose.yaml`；
- 数据库结构版本（新核心镜像里的 `Store.SCHEMA_VERSION`）。

全程在本机以 root 执行：

1. 把新发布包放到主机上并核对摘要（与[发布制包与目标机收件](RELEASE-HANDOFF.md)相同），解到一个**新的目录**并导入镜像：

   ```bash
   cd /root/sfss-release && sha256sum --check --strict SHA256SUMS
   LOCK_SHA256=$(sha256sum images.lock.json | cut -d' ' -f1)
   mkdir -m 700 /opt/sfss-release.new && tar -xzf source.tar.gz -C /opt/sfss-release.new
   docker load --input images.tar
   ```

2. **从新发布包自己的工具目录**执行（源码摘要要与新的镜像锁一致；用旧目录 `/opt/sfss-release` 执行会被拒绝）：

   ```bash
   cd /opt/sfss-release.new/sfss/deploy/docker-production-inbound
   ./stack.sh --env /root/sfss-answers.env upgrade-release \
     --image-lock /root/sfss-release/images.lock.json --expected-sha256 "$LOCK_SHA256"
   ```

   命令打印“当前发布包 → 新发布包”，要求输入 `yes` 确认（脚本里加 `--yes` 跳过），然后依次：停止服务 → 停机备份 →
   换上新发布包的镜像、重新渲染并封存配置 → 生产预检 → 启动 → 等待容器健康 → `verify` 的检查 → 核对运行中的核心
   报告的是新的发布编号。

3. 成功后把目录换过来，之后的命令仍按本手册从 `/opt/sfss-release` 执行；再执行一次 `verify` 留证：

   ```bash
   mv /opt/sfss-release /opt/sfss-release.before-<原发布编号>
   mv /opt/sfss-release.new /opt/sfss-release
   ./stack.sh --env /root/sfss-answers.env verify
   ```

几点说明：

- **停机备份**先于任何改动，默认写到 `/var/backups/sfss-inbound/upgrade-<原发布编号>-<新发布编号>-<UTC时间>.tar`，
  摘要打印在命令输出里并记入审计；要放到别处加 `--backup-output <新文件的绝对路径>`。备份照常异机保留。
- **配置快照**：升级前的配置目录和应答文件另存在状态目录的 `changes/upgrade-<编号>/`，自动回退用它恢复。
- **应答文件**只改写 `SFSS_RELEASE_ID` 一行，其余内容和权限不变。
- **被拒绝**（例如这个发布包改了基础镜像）：核对在服务停止之后进行，此时什么都没有改动，命令会把上一个发布包
  重新启动，再以错误退出并列出全部原因。重新启动也失败时服务保持停止，按提示处理后执行 `start`。
- **自动回退**：新版本没有通过验证（容器不健康、`verify` 不通过、运行中的核心报告的不是新发布编号）时，命令恢复
  升级前的镜像锁、配置和应答文件，重新启动并验证上一个发布包，然后以错误退出并说明原因。核心进程一启动就退出的
  发布包，启动命令在十几秒内就失败，随即回退。回退本身也失败时服务保持停止，错误里给出快照目录和停机备份的位置。
- **中途失败**（备份之后、启动之前有任何一步没过）：命令同样恢复升级前的配置和应答文件、重新启动上一个发布包，再以
  错误退出；原因写在报错的最前面（`Cause:` 之后的第一行），其后的 `Container …` 行只是 Docker 的进度，不是原因。
  在主机上改过网络访问白名单之后再升级是可以的：网关和核心配置照常按数据库里的记录重新渲染。
- **审计**：升级和回退都记入审计日志，操作人是 `system`——“升级发布包（原地升级）”的详情里有原发布编号、新发布
  编号和停机备份的摘要，“回退发布包”记录回到哪个发布包。
- **验证通过之后再回到上一个发布包**（运行了一段时间才发现新版本有问题）：`rollback-release` 是 `manage.sh` 的命令，
  **`stack.sh` 没有这个子命令**——`stack.sh` 只在升级没有通过验证时在内部调用它。手工回退分三步，都以 root 执行：
  1. `manage.sh --env <应答文件> rollback-release --snapshot <配置快照目录>`：停掉核心、记一条回退审计、恢复升级前的
     镜像锁、配置目录和应答文件。**到此为止，不启动服务。** 配置快照目录是 `stack.sh upgrade-release` 成功时最后打印的
     那一个（状态目录 `changes/` 下的 `upgrade-<编号>`）；`REL-2026.12.24-01` 之前的版本成功时不打印，取修改时间最新的那个。
  2. 把上一个发布包的工具目录换回：`mv /opt/sfss-release /opt/sfss-release.rel-<当前编号> &&
     mv /opt/sfss-release.before-<当前编号> /opt/sfss-release`。
  3. 用换回来的工具目录执行 `stack.sh --env <应答文件> start`：启动、等容器健康、验证。

  **前提是升级之后没有重新封存、没有改过网络访问白名单和应答文件**：快照恢复的是升级前的配置和应答文件，之后的变更会让它
  与数据库里的记录不一致（先查审计：升级之后没有 `platform.configuration.resealed`、`admin.config.update`、
  `admin.content_types.update`、`admin.storage_config.update`，也没有执行过 `set-access-policy`）。有这类变更时不要用快照
  回退，按备份恢复流程处理，也不要手工去改快照目录。原地升级不改数据库结构，所以上一个发布包可以直接接管数据目录。
  2026-12-24 把 `REL-2026.12.23-02` 回退到 `REL-2026.12.23-01` 走的就是这三步（升级约 16 小时之后，期间没有配置变更，
  中断约 1 分钟，验证 35 项通过）。
- **从更早的版本升上来**：这一版之前，统一入口的三个跳转目标带着 `/green`、`/red`、`/admin` 路径；现在每个门户的页面在它
  自己域名加端口的根路径上。升级前把应答文件里的 `LANDING_GREEN_URL`、`LANDING_RED_URL`、`LANDING_ADMIN_URL` 去掉路径
  （写成 `https://<门户域名>:<端口>`），并同步修改已渲染的 `<状态目录>/config/compose.env` 里同名的三行——与「更换宿主机
  地址」第 3 步同理：只改应答文件不改这一份，命令会报 `compose.env differs from the reviewed answers and immutable image lock`
  并拒绝执行。升级按应答文件重新渲染统一入口；不改这三项的话，访客会被统一入口跳到 404。
- 这条流程在隔离环境里用同一个部署包完整演练过（`smoke.sh` 的 `smoke-test/release_upgrade.py`），演练用的发布包
  只有一行源码不同，另一个发布包的核心起不来，用来验证自动回退。

### 更换宿主机地址（迁移虚拟机）

门户与统一入口发布在应答文件的 `BIND_ADDRESS` 上；管理来源名单里通常还有一项本机地址 `<BIND_ADDRESS>/32`。部署工具没有单独改
`BIND_ADDRESS` 的命令：已渲染的配置不会跟着应答文件变，而每条变更命令执行前都会校验“应答文件与已渲染的配置一致”。
所以顺序是固定的，下面每一步都在隔离环境里用同一个部署包演练过（`127.0.0.1` → `127.0.0.2`）。

前提：虚拟机在新位置已经配好新地址；`public.sfss.cddk.cn`、`ic.sfss.cddk.cn`、`admin.sfss.cddk.cn`、`sfss.cddk.cn`
的解析指向新地址（证书是按域名签发的，不用换）；新位置能访问身份服务。全程在本机以 root 执行，数据和管理台里的配置都保留。

1. 停服：`./stack.sh --env /root/sfss-answers.env stop`。迁移后容器可能因为旧地址不存在而起不来，停掉即可。
2. 备份并修改应答文件 `/root/sfss-answers.env`：`BIND_ADDRESS=<新地址>`；`SFSS_ADMIN_SOURCE_CIDRS` 里如果列着
   `<旧地址>/32`，改成 `<新地址>/32`（这一项部署后以数据库为准，改它只是为了让应答文件与实际一致）。
3. 同步修改已渲染的 `/srv/sfss-inbound-production/config/compose.env`：把 `BIND_ADDRESS=` 那一行改成新地址。
   **只做第 2 步不做这一步，第 4 步的命令会报 `compose.env differs from the reviewed answers and immutable image lock`
   并拒绝执行**，那时服务已经停了。命令随后会重新生成全部配置，这一行只是为了让校验通过。
4. 触发重新渲染、重新封存并启动（名单里本机地址换了，所以一定有变化）：

   ```bash
   ./stack.sh --env /root/sfss-answers.env set-access-policy \
       --management-cidrs <完整的管理来源名单，其中 <旧地址>/32 换成 <新地址>/32>
   ```

5. `./stack.sh --env /root/sfss-answers.env verify`，并确认入口只在新地址上监听：`ss -ltn | grep <新地址>`。

迁移后第一次 `verify` 如果证书检查失败，先确认域名解析是否已指向新地址。

### 迁移到全新的主机（重新部署）

目标是一台全新磁盘、不联网的主机（与原主机相同的 Ubuntu 26.04 x86_64）。数据不随迁，部署完成后在管理台重新设置
管理员口令和上传来源白名单。旧主机在整个过程中照常服务，最后一步才切换域名，基本没有中断。

新主机的前提：固定的 IPv4 地址；时钟同步；能解析身份服务的域名并访问其 443 端口；装有 `python3`、`openssl`、
`ca-certificates`（Ubuntu Server 默认都有）；状态目录所在的文件系统至少有 102 GiB 可用（`CHECK_MIN_FREE_BYTES`）；
应答文件里的四个 Docker 网段（默认 172.29.10.0/24–172.29.13.0/24）在新网络里不与现有网段冲突。

要带过去两样东西，都不需要联网获取：

1. **Docker 安装包和发布包**（不含密钥）。安装包是 `docker-ce`、`docker-ce-cli`、`containerd.io`、`docker-compose-plugin`、
   `docker-buildx-plugin` 五个包，加上服务器基础安装里可能没有的九个依赖库（`iptables`、`nftables`、`libip4tc2`、
   `libip6tc2`、`libjansson4`、`libnetfilter-conntrack3`、`libnfnetlink0`、`libnftables1`、`libnftnl11`）的 `.deb`，
   与原主机上安装的版本一致。不要把基础系统库放进去：新装的主机上这些库可能更新，带过去会造成降级。
   这 14 个包在没有网络、没有软件源列表的 Ubuntu 26.04 上验证过能独立装好 Docker 29.7.2 与 Compose 5.5.0。
   发布包就是 `/root/sfss-release`（`images.tar` 含全部六个镜像，不需要逐个拉取）。
2. **部署输入**（含私钥和密钥，经受控渠道传输，用完删除）。在原主机上以 root 打包，**不要带上秘密目录**：

   ```bash
   tar --numeric-owner -czpf /root/sfss-migration-inputs.tar.gz \
       --exclude=/etc/sfss-inbound-production/secrets \
       -C / etc/sfss-inbound-production root/sfss-provision root/sfss-answers.env
   ```

   秘密目录（`HOST_SECRETS_DIR`）由全新部署的 `prepare` 重新生成；事先以 root 建好的目录会被判为元数据异常而拒绝部署。
   `/etc/sfss-inbound-production` 里是企业 CA、门户证书和内部 PKI，所以不需要重做 `certs import` 和 `pki init`。

新主机上以 root 执行：

```bash
# 1. Docker
apt-get install -y /root/sfss-offline-bundle/docker-debs/*.deb
# 2. 发布包：校验、解包、导入镜像
cd /root/sfss-offline-bundle && sha256sum --check --strict SHA256SUMS
mv sfss-release /root/sfss-release && cd /root/sfss-release && sha256sum --check --strict SHA256SUMS
LOCK_SHA256=$(sha256sum images.lock.json | cut -d' ' -f1)
mkdir -m 700 /opt/sfss-release && tar -xzf source.tar.gz -C /opt/sfss-release
docker load --input images.tar
# 3. 部署输入
tar --numeric-owner -xzpf /root/sfss-migration-inputs.tar.gz -C /
# 4. 应答文件：BIND_ADDRESS 改成新地址；SFSS_ADMIN_SOURCE_CIDRS 里原主机的 /32 改成新地址的 /32（办公网段变了也在这里加）
vi /root/sfss-answers.env
# 5. 检查、部署、设置管理员口令
cd /opt/sfss-release/sfss/deploy/docker-production-inbound
./stack.sh --env /root/sfss-answers.env bootstrap        # DOCKER_INSTALL_MODE=none：确认 Docker 可用并创建目录
./stack.sh --env /root/sfss-answers.env check-host       # 域名此时仍指向原地址，这里只是警告
./stack.sh --env /root/sfss-answers.env deploy --image-lock /root/sfss-release/images.lock.json --expected-sha256 "$LOCK_SHA256"
./stack.sh --env /root/sfss-answers.env admin-password
```

部署自带的验证直接按绑定地址连接，不依赖域名，所以可以在切换之前做完。切换时按这个顺序：把四个域名的解析指向新地址 →
用 `admin` 登录新主机的管理台填写上传来源白名单 → 在原主机上 `./stack.sh --env /root/sfss-answers.env stop`。
原主机的数据和部署先保留，确认新主机稳定后再清理。
- 生产预检要求这条记录存在，并且与渲染进配置的值一致。不一致（例如改完没有重新渲染）会拒绝启动，
  重新执行一次 `set-access-policy` 即可。

### 外发审批与审批邮件

外发审批可以在平台内完成，不依赖企业微信：

1. 平台管理员在管理台「系统」→「审批流程」里配置流程：从上到下逐级审批，每一级指定审批人，同级多人任一人处理即通过；
   最后一级批准后文件放行到绿区。流程保存在数据库里；每份申请在发起时保存当时的流程，之后修改流程不影响进行中的申请。
2. 在「区域与策略」→「通道策略」里把外发的审批方式选为“审批流程”并保存。审批方式指向一个没启用的流程时，
   策略表会提示“外发申请会被隔离”——这时提交的外发文件不会等人，直接进隔离区。
3. 审批人是域用户：登录**绿区门户**，在「文件传输」→「待我审批」里处理（导航上的数字是等你处理的数量）。
   只有外发文件批准后落地的那一侧（绿区门户）可以处理审批；红区门户是提交外发的一侧，不允许处理审批，没有开关。
   管理员可以在「审批流程」页「审批入口与通知渠道」的「区域门户」里关掉或重新打开绿区门户（要同时开着企业微信 /
   飞书通知才关得掉），保存即生效，不用停机，也不用改网关。审批人所在的网络要能打开绿区门户（来源网段见「访问来源」）。
   申请人被驳回后，在「提交外发」里对那条记录点“修改后重新提交”。

以下规则由核心判定，不依赖网络位置：只有当前级别的审批人能处理；**申请人不能审批自己的申请**（流程里某一级只有申请人
本人时，他的申请不进入审批，直接隔离并写明原因）；同一人不能出现在两个级别；服务账号不能作为审批人。

**邮件通知是可选的。** “待我审批”本身就是通知；开启邮件后，审批人与申请人会收到待办、超时提醒和结果邮件。
在「审批流程」页的“邮件通知”里填写企业邮件服务器、发件人和审批人门户地址。收件地址是账号的邮箱：经企业 SSO 登录的
账号以身份服务带回的邮箱为准，本地账号由管理员在「用户管理」里维护。邮件发不出去不影响审批本身——原因列在同一页
“未送到的邮件”里，按退避重试，最多六次。

邮件账号的口令**不进数据库、不进应答文件**，只能在服务器上设置：

```bash
./stack.sh --env /root/sfss-answers.env smtp-password
```

在终端里输入两遍（1–256 个可打印 ASCII 字符，不含空格）。口令经一次性容器以服务账号写进本部署的私有目录
（`secrets/smtp-password`，权限 0400），不出现在命令行参数、日志或审计里。核心只在真的要发信时才读这个文件：
不停服、不重启；这个文件不计入配置封存，换口令不需要 `fingerprint`。页面上“邮件口令文件已就绪 / 尚未就绪”如实反映
文件是否存在。

**口令只发给设置它时管理台里配置的那一台邮件服务器。** 先在「审批流程」页填好邮件服务器再执行这个命令：文件的第一行
记下这台服务器（主机和端口，命令从数据库里读出当时页面上的设置）。之后在管理台里把邮件服务器改成别的地址或端口，
邮件不会发出，“未送到的邮件”里写明原因，要为新服务器重新执行一次 `smtp-password`。这样，能在管理台里改配置的人
拿不到这个只属于主机的口令。早先版本写的口令文件（只有口令、没有记服务器）不再使用，同样重新执行一次即可。

## 证书与密钥一览

| 名称 | 谁签发 / 谁持有 | 有效期 | 到期前怎么换 |
|---|---|---|---|
| 门户与统一入口证书（4 张） | 企业 CA（AD CS）；私钥在本机 | 由 CA 策略决定 | 再次 `certs request`（或沿用私钥重新生成 CSR）→ 签发 → `renew` |
| 内部 CA（2 个）与内部证书 | 本机 `pki init`；私钥在 `STACK_DIR` | CA 3650 天、证书 825 天、CRL 3650 天 | `pki rotate`；CA 到期前 `pki rotate --renew-ca` |
| 身份服务客户端密钥 | 身份服务导出；本机秘密目录 | 不过期 | 在身份服务侧轮换 → 更换本机的密钥文件 → 按配置变更流程重新部署 |
| 清单 HMAC、对象存储凭据 | 部署时随机生成；秘密目录 | 不过期 | 随恢复演练和密钥管理流程轮换 |
| 审批邮件的 SMTP 口令 | 企业邮件系统；管理员在主机上设置，秘密目录（不计入配置封存） | 由邮件系统决定 | `smtp-password`（不停服） |

**证书到期必须有告警。** 症状是入口无法访问、或网关到蓝区的内部校验失败（表现为门户 502），
而容器健康检查仍然全部通过——只看容器状态发现不了。

## 已知边界

- **单主机**：所有组件在一台机器上，主机故障即服务不可用；SQLite 与单节点对象存储不是高可用架构。
- **Docker 网络不是物理分区**：区域隔离依赖 mTLS 身份、来源网段和主机防火墙，须按验收清单实测。
- **核心到对象存储未加密**：MinIO 在隔离的内部网络上以 HTTP 服务。
- **对象存储的备份边界**：启用 S3 后，`backup` 归档的是数据库与本地状态，载荷仍在对象存储中；
  必须另行备份对象存储（MinIO 数据目录或桶复制），否则恢复后无法下载已放行的文件。
  `restore-drill` 在 S3 部署上会启动当前对象存储一起校验，只能证明“元数据 + 现存载荷”一致，
  不能替代对离站对象存储备份的恢复演练。
  演练时归档先暂存在 `state/restore-inputs/<编号>/` 下：目录只有 root 能进，归档一创建就只有属主可读，演练成功或失败
  之后都删掉，不会在主机上留下一份全局可读的数据库副本。
- **没有监控告警**：本工具只提供 `verify`，需要自行接入巡检与告警。
- **区域健康状态来自网关心跳**：三个区域网关容器各有一个每 30 秒一次的心跳，经蓝区入口到达核心；管理台「区域总览」显示
  “在线”，超过三个周期收不到显示“心跳超时”。心跳只用于显示，不参与转发判定，也不替代巡检与告警。
- **管理台对本机开放**：为了能在本机执行验证，应答文件示例把本机的来源地址加进了管理来源网段；
  如果不需要在本机访问管理台，把 `SFSS_ADMIN_SOURCE_CIDRS` 里的 `172.29.10.1/32` 和 `127.0.0.1/32` 删掉，
  但那样 `verify` 里管理台相关的检查在 本机会失败，需要改从管理网段的机器执行。
  本机访问时管理网关看到的来源地址取决于 Docker 版本：Docker 29 实测是 `BIND_ADDRESS` 本身而不是网桥地址，
  此时还要把 `<BIND_ADDRESS>/32` 加进去，否则管理面的检查得到 403。管理来源网段在部署时记入数据库并渲染进网关配置；
  部署后用 `access` 修改（见上文「修改网络访问白名单」），不需要改应答文件。
- **更换证书需要停机**：`renew` 和 `pki rotate` 都会停止全部服务，预检通过后再恢复，约 3–5 分钟。
- **配置变更流程**：任何影响配置指纹的变更都要走“停机 → `manage.sh fingerprint` → 预检 → 启动”，没有在线变更。
  指纹覆盖核心配置和 `system_config` 表的全部内容。除了应答文件和配置文件，管理台里的内容类型白名单、ClamAV 文件数上限
  也在其中（`admin-password` 已自行重新封存）。网络访问白名单（`access-policy` 显示的那条记录）同样在其中
  （`set-access-policy` 已自行重新封存）。上传来源网段不在其中。

## 出站部署：同一个部署包，方向写在应答文件里

出站系统（红区上传 → 隔离 → 扫描 → 审批 → 放行到绿区下载）与入站用**同一个部署包、同一套命令**（`stack.sh`），区别只在应答文件：

- 以 `answers.outbound.env.example` 为模板，其中 `SFSS_DEPLOYMENT_MODE=outbound`。不写这一项时按入站处理，已有的入站应答文件不必改动。
- 方向决定容器内的路径（`/srv/sfss-outbound`、`/run/sfss-outbound`、`/run/credentials/sfss-outbound`）、蓝区内部主机名
  （`blue-out-sfss.internal`）、网关模板（`*-outbound.conf` 与 `sfss-out-*-proxy.inc`）、默认项目名（`sfss-outbound-production`）、
  镜像前缀与备份目录（`/var/backups/sfss-outbound/`）。写成别的值直接拒绝。
- 证书、身份（Keycloak）、网络与镜像各步与入站完全相同；三个门户的主机名与端口按实际填写。`verify` 的路由隔离检查按方向
  反过来：上传区（红区）边缘没有下载接口，下载区（绿区）边缘没有上传接口。
- 核心在生产模式下只接受本方向的数据：出站数据库里一旦出现入站记录（或反过来），启动即拒绝。不要把入站的状态目录给出去站使用。

**审批连接器（可选）**：审批人可以只在门户里处理待办（管理台「审批流程」配置级别与审批人）。要让他们在企业微信、飞书或邮件里的
处理页上批准 / 驳回，需要：

1. 按 `deploy/approval-connector/README.md` 在出网区部署连接器；
2. 在应答文件里一起填写 `SFSS_APPROVAL_RELAY_URL`、`APPROVAL_RELAY_CA_FILE`、`APPROVAL_RELAY_CLIENT_CERT`、
   `APPROVAL_RELAY_CLIENT_KEY`（四个要么都填，要么都不填）。部署时三个 PEM 被复制进秘密目录（属主变为服务账号、0400），
   两把 HMAC 密钥自动生成，证书摘要写进核心配置并在启动时核对；原始密钥值与自带路径不能写在应答里；
3. 把连接器的出网地址加进 `SFSS_ADMIN_SOURCE_CIDRS`（全新部署）或 `stack.sh set-access-policy`（已有部署）——它的回传经管理面网关到达核心；
4. 部署完成后在管理台「审批流程」里启用企业微信 / 飞书或填写处理页地址；邮件里的处理链接还需要 SMTP（`stack.sh smtp-password`）。

**验证状态**：这条路径的单元测试覆盖了按方向渲染的全部产物（核心配置、网关与代理片段、compose 变量、连接器材料的准备与校验），
出站的网关模板与入站对齐了心跳、Host 透传、病毒库离线上传与“停止扫描”。Docker 冒烟（`smoke.sh`）可以按方向运行：
`./smoke.sh --direction outbound` 用同一组阶段跑出站部署（红区上传 → 平台内审批 → 绿区下载，以及按方向的策略、
原地升级），随方向变化的命名只在 `smoke-test/direction.py` 一处。出站冒烟 2026-12-15 在真实 Docker 上跑通
（123 项，约 11 分钟；本机缺镜像时用 `--python-image` / `--nginx-image` / `--clamav-image` 指定已有的同款镜像）。
冒烟不覆盖对象存储、目标企业自己的身份服务和真实的企业微信 / 飞书：第一次出站部署之后，仍要按
`docs/DOCKER_INBOUND_ACCEPTANCE.md` 的验收项把门户上的操作人工走一遍。
## 双向部署：同一个部署包，方向写成 bidirectional

一个核心同时承载两个方向：绿区上传 → 隔离 → 扫描 → 红区下载，以及红区提交 → 隔离 → 扫描 → 分类 → 审批 → 绿区下载。
与入站、出站用**同一个部署包、同一套命令**，区别只在应答文件（以 `answers.bidirectional.env.example` 为模板）：

- `SFSS_DEPLOYMENT_MODE=bidirectional`，并且**必须**写 `SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN=yes`：两个方向共用一个核心、扫描器、
  队列和数据库，核心出问题时两个方向同时受影响，单容器失陷意味着双向的数据与审批凭据同时暴露。这是相对“入站、出站各一套
  系统”放弃的东西，要由变更决定明确接受；它属于封存配置，没有它时部署工具在渲染阶段就拒绝，核心启动时再查一遍。
- 容器内的路径不带方向后缀（`/srv/sfss`、`/run/sfss`、`/run/credentials/sfss`——核心要求这一模式的套接字直接位于
  `/run/sfss`），蓝区内部主机名是 `blue-bi-sfss.internal`，默认项目名 `sfss-bidirectional-production`，备份目录
  `/var/backups/sfss-bidirectional/`。
- 门户同时提供两个方向的操作：**绿区**可以上传传入、下载本人已放行的外发文件，并在「待我审批」里处理申请（绿区是外发文件
  落地的一侧，只有它能审批）；**红区**可以下载已放行的传入文件、提交外发。哪个区域能提交哪个方向由核心按区域能力判定
  （在绿区提交外发、在红区上传传入都是 403），红区不能处理审批同样是核心的规则。
- 审批连接器可以接（它承载的是外发申请的通知），填法与出站部署相同。

`verify` 在双向下是 34 项（启用对象存储时 35 项），比单向多 4 项：路由隔离是 8 项——两个数据区边缘都转发上传会话接口和
审批人的待办（未登录 401）、管理接口在两个边缘都没有、各方向只在文件落地的那一侧有下载接口（绿区没有传入下载，红区没有
外发下载）。

Docker 冒烟加 `--direction bidirectional`：同一套部署上把两条链路各跑一遍（先传入、后外发审批），以及按方向的策略、
访问白名单和原地升级，2026-12-17 首次跑通 151 项（身份流程与两条链路 113 项，其余 27 项，原地升级 11 项）。

**把一台主机上已有的入站系统换成双向系统**（全新部署，不迁移数据）：双向系统用自己的状态、秘密、TLS 与工作目录和另一个
项目名（如 `/srv/sfss-bidirectional-production`、`/etc/sfss-bidirectional-production/…`、`sfss-bidirectional-production`），
门户的域名、端口和证书可以沿用。切换前可以在入站系统运行时完成的：建目录（`bootstrap`）、装证书（沿用已有的四个角色的
服务器证书与私钥，`pki init` 另行生成新的内部证书）、`check-host`（只读，端口被占用只是提醒）。切换时：确认没有上传或
扫描在进行 → `stack.sh stop` 入站系统 → **用入站系统的工具和应答执行 `manage.sh down`**（两个项目用的是同一组内部网段，
只停不清网络的话新项目建不了网络）→ 换上双向的应答文件 → `check-host` → `deploy --image-lock … --expected-sha256 …` →
`admin-password` → 在管理台恢复各项设置 → `verify`。回退：`down` 双向系统 → 换回入站的应答文件 → 用入站系统的工具 `start`，
入站系统的数据目录全程原样保留。逐条的脚本与记录见 `docs/DOCKER_INBOUND_ACCEPTANCE.md`。

**验证边界**：双向下两个方向共用扫描与队列，两个方向同时高峰时的容量表现没有数据；首次切换后仍要按本文档的验收项在门户上
人工走一遍两个方向。

