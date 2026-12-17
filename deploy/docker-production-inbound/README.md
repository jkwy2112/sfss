# 单机入站生产模式 Docker 部署包

> 登录对接**独立部署**的 Keycloak（标准 OIDC）；本部署包不运行身份服务，也不直接访问 LDAP。
> Keycloak 的部署物料见 [deploy/keycloak-standalone](../keycloak-standalone/README.md)。

本包在一台主机上运行入站系统：绿区上传 → 隔离 → ClamAV/YARA → 放行 → 同一身份红区下载。
SFSS 以 `production + inbound` 运行，保留配置指纹、精确运行时版本、可信网关、秘密文件、私有数据目录等生产门禁。

**从裸机到部署完成，按 [PRODUCTION-DEPLOY.md](PRODUCTION-DEPLOY.md) 操作**（总入口 `stack.sh`）；
本文档说明包的组成、底层命令与日常维护。
向运维交付完整版本源码、预构建镜像与已批准的摘要，按[发布制包与目标机收件](RELEASE-HANDOFF.md)办理。

## 组成

| 文件 | 作用 |
|---|---|
| `stack.sh` / `stack.py` | 部署总入口：体检、主机初始化、AD CS 证书、内部证书、部署、验证与维护 |
| `answers.production.env.example` | 生产应答文件模板，**每个参数都有功能说明** |
| `manage.sh` / `manage.py` | 底层受审操作（锁定镜像、prepare、build、初始化、预检、启停、备份），`stack.sh` 的每一步都调用它 |
| `compose.yaml` | 容器编排定义 |
| `smoke.sh` / `smoke-test/` | 隔离冒烟测试：用一次性的身份源验证整条链路，入站、出站、双向各按自己的方向跑（`--direction`） |
| `PRODUCTION-PARAMS.md` | 应答参数的补充约束 |

## 容器与入口

| 容器 | 用途 | 宿主机发布 |
|---|---|---|
| core | 非 root SFSS，Unix socket | 无 |
| blue | mTLS 入口，连接共享 Unix socket | 无 |
| green | 上传门户与 multipart API | `BIND_ADDRESS:GREEN_PORT` |
| red | 本人放行文件下载门户 | `BIND_ADDRESS:RED_PORT` |
| admin | 来源 CIDR 受限的管理入口 | `BIND_ADDRESS:ADMIN_PORT` |
| landing | 统一入口：按来源网段把访客跳转到所属门户 | `BIND_ADDRESS:LANDING_PORT`（生产用 443） |
| clamav / updater | 内部扫描服务与独立的病毒库更新器 | 无 |
| minio | 对象存储（可选），隔离的内部网络 | 无 |

核心和 Nginx 使用 UID/GID `10001:10001`，只读根文件系统、移除全部能力。每个网关只挂载自己的证书及蓝区信任材料。
核心挂载 YARA 规则、自己的凭据、数据，以及**唯一的一份 TLS 信任包**（锁定镜像的系统根证书加运维批准的企业 CA，
核心据此信任身份源的 HTTPS 证书）。

门户使用不同主机名，避免 host-only cookie 在同一主机名不同端口之间冲突。用户只需记住统一入口的域名；
三个门户的域名与端口写入 DNS 和应答文件即可。每个门户的页面在它自己域名加端口的根路径上（`https://public…:端口`），
不再带 `/green`、`/red`、`/admin` 这样的路径；登录成功后也回到根路径。

## 先跑隔离验证

需要 Linux 容器模式的 Docker/Compose、宿主机 Python 3、OpenSSL 和足够的内存、磁盘。第一次构建需要访问批准的镜像/软件源。

```bash
cd deploy/docker-production-inbound
./smoke.sh
```

冒烟按生产的对接方式验证整条链路：部署里没有身份服务，夹具自己拉起一个**一次性的 Keycloak**（HTTPS、只读根、
严格域名）作为身份源，并把客户端密钥以文件形式交给部署；核心通过信任包信任它的证书。覆盖登录、统一入口的来源网段路由、
ClamAV/YARA、cookie/CSRF、路由隔离、核心重启后的会话保持，宿主机入口、离线备份恢复、访问白名单命令、审批流程配置与
邮件口令，以及主机授权的病毒扫描开关（默认不能关；主机授权后能关能开；收回授权后恢复默认，结束时夹具复原）。
最后是**原地更换发布包**：冒烟从本源码造出两个只有核心镜像不同的发布包，用其中一个升级并核对账号、会话、文件、
访问白名单和审计都还在；另一个的核心起不来，用来验证自动回退。这一段排在最后，夹具最后运行的是冒烟自己造的
发布包（`--keep` 的提示里写着它的工具目录）。完整冒烟约 11 到 15 分钟（取决于机器负载），其中这一段 4 到 7 分半钟
（要构建并导出两个发布包，再停机、启动三次）。
不涉及真实企业目录、现有 Keycloak 数据或病毒库刷新。

```bash
./smoke.sh --keep --offline-images \
  --python-image python:3.12.12-slim-bookworm \
  --nginx-image nginx:1.27-alpine \
  --clamav-image docker.m.daocloud.io/clamav/clamav:1.5.4
```

不需要验证单点登录时（例如身份服务已另行集成验证），加 `--skip-identity`：不构建、不启动一次性的 Keycloak，
也不跑登录流程，只验证部署、生产预检、宿主机入口、离线备份恢复、访问白名单命令、病毒扫描开关和原地更换发布包，
约 11 分钟（病毒扫描开关一段要改应答文件，并经历四次停机、重新封存、启动；原地升级一段再停机、启动三次）。

```bash
./smoke.sh --offline-images --skip-identity --python-image python:3.12.12-slim-bookworm
```

出站部署用同一个冒烟、同一组阶段，加 `--direction outbound`：夹具的应答文件写 `SFSS_DEPLOYMENT_MODE=outbound`，
门户、身份源与蓝区内部的主机名随之变成 `-out.` / `blue-out-sfss.internal`（都取自 `smoke-test/direction.py`，
与 `manage.py` 的 `direction_profile` 一致）。身份流程那一段换成出站的链路：`qa-admin` 经单点登录进管理台配置
上传来源、平台内审批流程（审批人 `qa-bob`）与外发策略；`qa-alice` 在红区带用途上传 → 真实 ClamAV/YARA 扫描 →
分类 → `qa-bob` 在区域门户的待办里批准 → `qa-alice` 在绿区下载并核对 SHA-256；申请人不能自批；上传接口在绿区边缘、
入站下载接口在红区边缘都是 404，“停止扫描”只在红区可达。其余阶段按方向取值（容器内数据目录、上传来源的键、
服务令牌的权限、两个 QA 发布包的镜像标签），原地升级那一段里管理员在管理台批准自己用服务身份提交的文件。

```bash
./smoke.sh --direction outbound --offline-images \
  --python-image python:3.12.12-slim-bookworm \
  --nginx-image nginx:1.27-alpine \
  --clamav-image docker.m.daocloud.io/clamav/clamav:1.5.4
```

双向部署（一个核心同时承载两个方向）加 `--direction bidirectional`：夹具的应答文件写 `SFSS_DEPLOYMENT_MODE=bidirectional`
和 `SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN=yes`，主机名是 `-bi.` / `blue-bi-sfss.internal`，容器内的数据目录是不带方向后缀的
`/srv/sfss`。身份流程那一段把**两条链路各跑一遍**（`direction.py` 的 `legs()`：一条链路就是一个方向的传输从头到尾）——
先绿区上传 → 扫描 → 红区下载，再红区带用途提交 → 分类 → `qa-bob` 在绿区门户的待办里批准 → `qa-alice` 在绿区下载——外加两项
只有双向才有的检查：绿区不能提交外发、红区不能上传传入，这两条由核心按区域能力判定（403），两个边缘都有上传路由。
审批流程配置那一段核对生效策略里两个方向都已部署；`verify` 的路由隔离在双向下是 8 项（两个边缘都转发上传会话接口和
审批人的待办，管理接口两边都没有，各方向只在文件落地的那一侧有下载接口）。其余阶段与单向相同，原地升级那一段的探测文件
走传入这条链路。

```bash
./smoke.sh --direction bidirectional --offline-images \
  --python-image python:3.12.12-slim-bookworm \
  --nginx-image nginx:1.27-alpine \
  --clamav-image docker.m.daocloud.io/clamav/clamav:1.5.4
```

`--keep` 保留容器以便在浏览器里操作（脚本输出地址、测试 CA 与账号文件位置）。保留的实例里，浏览器经宿主机端口也能
单点登录：夹具的身份服务同时登记了容器端口和发布端口的回调地址。应急登录只接受本机管理员 `admin`，口令在夹具目录的
`qa-admin-password`（它装的是 `admin` 的口令，不是 `qa-admin` 的）；域账号一律走单点登录。`--offline-images` 省略基础镜像拉取，
首次构建仍需访问软件源。这些示例版本不能代替正式发布的镜像审查。测试证书只有两天有效期。
冒烟不包含对象存储；启用 S3 的发布须在交付演练中另验首次建桶、上传/下载和包含载荷的恢复。

## 底层命令

日常使用 `stack.sh` 即可。下面的 `manage.sh` 命令是它调用的底层受审操作，供排障和脚本化使用：

```bash
./manage.sh --env /path/to/answers.env lock-images     # 输入镜像源 → 不可变摘要
./manage.sh --env /path/to/answers.env lock-s3         # 可选：锁定对象存储镜像
./manage.sh --env /path/to/answers.env prepare         # 全新的状态目录：渲染配置、复制证书与信任包、生成秘密
./manage.sh --env /path/to/answers.env build           # 构建核心与更新器镜像
./manage.sh --env /path/to/answers.env initialize      # 新数据库 + 配置指纹（对象存储：并创建功能桶）
./manage.sh --env /path/to/answers.env up              # 严格预检通过后启动
./manage.sh --env /path/to/answers.env status
```

`prepare` 只接受全新的状态目录；已有数据库和权限异常不能通过再次 `prepare` 自动修复。需要 Docker 权限；
正式 `/srv`、`/etc` 路径的创建需要相应宿主机权限。

启动后，管理员需在管理台配置实际绿区上传 CIDR，默认仅允许本机。配置变更或凭据/规则轮换后停止业务，
记录批准的新指纹、运行预检再启动。不要手工关闭门禁让容器继续服务。

默认上传最大 2 GiB、分片 32 MiB、磁盘保留 100 GiB。正式值需要按数据量、组装副本、扫描临时空间和备份容量测量。

## 只能在主机上执行的运维命令

下面的 `stack.sh` 命令都要求在本机以 root 执行；网页上没有对应的入口。逐参数说明见
[PRODUCTION-DEPLOY.md](PRODUCTION-DEPLOY.md) 的「运行维护」。

```bash
./stack.sh --env /root/sfss-answers.env admin-password            # 创建或重置本机管理员 admin 的口令（交互输入；重新封存并重启）
./stack.sh --env /root/sfss-answers.env revoke-local-password --username <账号>   # 撤销某账号的本地口令（此后只能经 SSO）
./stack.sh --env /root/sfss-answers.env access-policy             # 查看数据库里记录的网络访问白名单
./stack.sh --env /root/sfss-answers.env set-access-policy \
    --management-cidrs <网段,网段>                                   # 谁能打开管理台；整体替换现有名单
./stack.sh --env /root/sfss-answers.env set-access-policy \
    --landing-green-cidrs <网段,网段> --landing-red-cidrs <网段,网段>   # 统一入口把哪些来源送到绿区、红区门户
./stack.sh --env /root/sfss-answers.env set-access-policy \
    --red-portal-cidrs <网段,网段>                                    # 哪些来源能直接打开红区门户（空 = 不限制）
./stack.sh --env /root/sfss-answers.env smtp-password              # 设置审批邮件的 SMTP 口令（交互输入；不用重启）
./stack.sh --env /root/sfss-answers.env upgrade-release \
    --image-lock /root/sfss-release/images.lock.json --expected-sha256 <摘要>   # 更换发布包而不重置数据（原地升级）
```

网络访问白名单保存在数据库里，部署后以数据库记录为准；应答文件里对应的三项只是全新部署的初始值。

### 管理台保存配置之后：重新封存指纹

生产模式下，计入配置指纹的设置（「传输配置」里的各项、内容类型白名单、ClamAV 文件数上限，关闭病毒扫描也在内）在管理台
保存后只是暂存：核心随即报告“配置未接受”，就绪检查失败、上传下载关闭，直到主机上接受新配置。以 root 在本机执行这三步，
服务中断约 1–2 分钟：

```bash
sudo -i
cd /opt/sfss-release/sfss/deploy/docker-production-inbound
./stack.sh   --env /root/sfss-answers.env stop          # 停掉全部容器，数据保留
./manage.sh  --env /root/sfss-answers.env fingerprint   # 把当前配置的指纹记为“已接受”并重新封存；核心必须已停止
./stack.sh   --env /root/sfss-answers.env start         # 生产预检 → 启动 → 等待健康 → 验证；预检不通过就不会启动
```

`stack.sh` 没有 fingerprint 子命令，封存用的是 `manage.sh`。建议把要改的配置一次改完，只封存一次。不需要封存的有：上传来源
白名单（保存即生效）、区域显示名、SMTP 口令；`admin-password` 和 `set-access-policy` 会自己重新封存。

### 更换发布包（原地升级）

新发布包与已部署的发布包之间只有核心镜像和更新器镜像不同时，不用全新部署，数据和各项配置原地保留。先按
[发布制包与目标机收件](RELEASE-HANDOFF.md)核对摘要、导入镜像，再**从新发布包自己的工具目录**执行：

```bash
./stack.sh --env /root/sfss-answers.env upgrade-release \
  --image-lock /root/sfss-release/images.lock.json --expected-sha256 "$LOCK_SHA256"
```

命令先做停机备份，再换镜像、重新渲染并封存、预检、启动和验证；新版本没有通过验证时自动回到上一个发布包。
基础镜像、容器编排或数据库结构有变化的发布包不能原地安装（工具会列出全部原因），仍要全新部署。完整步骤、备份与
快照的位置、被拒绝和回退时的行为见 [PRODUCTION-DEPLOY.md](PRODUCTION-DEPLOY.md) 的「更换发布包（原地升级）」。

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

### 关闭病毒扫描（需要主机授权）

生产部署默认不能关闭病毒扫描。确有需要时，在应答文件里设 `SFSS_ALLOW_CLAMAV_DISABLE=yes`（属于封存配置，只能由主机上的
root 修改），平台管理员才能在管理台「传输配置」里选择“关闭病毒扫描”。关闭期间上传的文件只经 YARA 规则检查即放行，
操作记入审计日志；页面上不显示提示。步骤见 [PRODUCTION-DEPLOY.md](PRODUCTION-DEPLOY.md) 的「关闭病毒扫描」。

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

`--compose-override` 可用于 `apply-clamav`、`enable-s3` 和 `update-domain`，允许增加测试网络与辅助服务（例如冒烟夹具的一次性身份源与客户端容器），不允许覆盖正式组件的镜像、挂载、命令、环境、权限或基础网络配置。该命令不会删除容器网络。

也可分步执行：

```bash
./manage.sh --env /path/to/inbound.answers.env down
./manage.sh --env /path/to/inbound.answers.env fingerprint
./manage.sh --env /path/to/inbound.answers.env up
```

`up` 包含严格预检。对冒烟保留的实例操作时需携带其 QA override，启动仍使用 smoke 输出的完整 Compose 命令。修改其他应用策略通常需要生产核心的指纹/预检/重启流程，只有扫描器本身的配置变更才要求读取新的 ClamAV 配置；预检流程会重新创建扫描器确保配置加载。

其他部署方式可用 `SFSS_CLAMAV_CONFIG_FILE` 指向只读挂载的 ClamAV 配置，以显示当前值；未提供配置文件时字段禁用，不能假称已修改远端扫描器。配置暂存值与部署配置不一致时，生产运行门禁和预检都会拒绝放行。

### 一键更新入口域名和证书

先由公司 CA 签发覆盖新域名 SAN 的服务端证书，准备 PEM 证书链及匹配的未加密私钥，再执行（只更换证书、不换域名时用 `stack.sh renew`）：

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
