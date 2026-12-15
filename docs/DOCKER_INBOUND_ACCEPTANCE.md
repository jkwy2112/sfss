# 单机入站 Docker 验收记录

> **注意（schema v13）**：LDAP 认证与 LDAP 目录同步已从 SFSS 移除，登录统一经 Keycloak SSO（`SFSS_AUTH_BACKEND=oidc`）。本文中涉及 LDAPS/LDAP 的配置步骤已失效，待按 SSO 改写；历史记录部分保持原样。

本部署包用于 `green upload -> isolation -> ClamAV/YARA -> released -> red download`，应用使用 `production` 与 `inbound` 模式。单台 Docker 主机模拟三个入口；目标绿/蓝/红网络的物理隔离、实际 AD、PKI 和负载验收仍需另行执行。

## 交付范围

- 专用 SFSS 非 root 镜像，LDAP 依赖哈希锁定，包含 YARA。
- 独立核心、蓝区 Nginx、扫描器、绿区/红侧/管理网关；应用只监听 Unix socket，核心、蓝区入口和扫描端口不发布到宿主机。
- 基础镜像摘要锁定、配置与凭据只读挂载、数据持久化、资源约束和优雅停止。
- 显式准备、离线初始化、配置指纹、严格预检、启动、停止、备份和审计导出流程。
- 隔离测试 LDAP、测试 PKI 和专用测试数据；真实 LDAPS bind、mTLS 与真实 ClamAV 验证，应用不降级到本地认证或 mock 扫描。

## 验收矩阵

| 场景 | 通过条件 |
|---|---|
| 配置/镜像 | 生产模式、独立入站、摘要锁定、精确 Python 版本、禁用开发令牌/Basic/本地审批 |
| 身份与会话 | LDAPS 真实 bind；生产登录返回安全 cookie，不向 JS 返回人类 token；独立入口登录 |
| 上传与下载 | multipart 接受每片 SHA-256；最终对象 released；同身份红区下载长度和摘要匹配 |
| 越权 | 他人不可读取；数据入口不可访问管理面；错误区域不能上传/下载 |
| 非干净结果 | EICAR 拒绝或隔离，红区不可下载；损坏分片拒绝 |
| 恢复 | 重启保持已注册对象；停止不丢失已确认分片/状态，不能误放行 |
| 凭据 | 外部私密文件、按组件挂载、数据备份不携带测试 LDAP/网关私钥 |
| 运维 | 严格 preflight 成功、管理 readiness/metrics 可用、停机备份/恢复校验成功 |

## 实际结果

2026-10-13 在本机 Docker Desktop 完成以下验证：

- `scripts/check.sh`：270 项测试通过；29 个 Python 文件和前端 JavaScript 语法检查通过。部署包 Python 与 shell 另行完成语法检查。
- 完整 `smoke.sh`：37 项应用链路检查通过，另有 3 个宿主机 HTTPS 入口和 1 组备份/审计/恢复检查通过。入口访问验证 CA 与域名，未跳过证书验证。
- 真实 LDAPS 登录、错误密码拒绝、安全 cookie、CSRF、管理来源限制、跨入口会话拒绝与他人文件访问拒绝均通过。
- 3,300,000 字节文件分 4 片上传，红区下载摘要一致；错误分片摘要返回 422 且收到字节仍为零；EICAR 与 YARA 标记被拒绝，原上传者下载返回 409，不返回文件内容。
- 核心重启后原会话和已放行文件可用。
- 停机备份为 3,573,760 字节；恢复到全新目录后验证 3 个对象、3,300,093 字节载荷和 47 条审计记录，审计链头与原库一致。原数据目录保留。
- 实际 inspect 确认 6 个生产服务均为 UID/GID 10001、只读根文件系统、移除全部 capabilities。只有绿/红/管理网关发布宿主机端口，且绑定 127.0.0.1；核心、蓝区和 ClamAV 没有发布端口。
- GPT-6.1-sol 完成部署实现，Astra 完成静态审查和当时的 13 项针对性测试；随后因模型额度限制，最终容器问题修复及实测由主代理完成，未宣称 Astra 对最终版本再次验收。

本次完整命令：

```bash
./deploy/docker-production-inbound/smoke.sh --keep --keep-on-failure --offline-images \
  --python-image python:3.12.12-slim-bookworm \
  --nginx-image nginx:1.27-alpine \
  --clamav-image docker.m.daocloud.io/clamav/clamav:1.5.4
```

这里使用本机已缓存且具有摘要的镜像；默认入口仍使用应答文件中的官方镜像源。验收日志 `/tmp/sfss-production-docker-smoke.log`，回归日志 `/tmp/sfss-final-check.log`，运维结果 `/tmp/sfss-production-qa-i1bs5se2/operations-result.json`。

保留实例项目名 `sfss-prod-qa-4851be2000`，目录 `/tmp/sfss-production-qa-i1bs5se2`。测试 CA 和私密密码分别在 `tls/clients/edge-ca.pem`、`credentials.json`，不收入交付包。测试证书有效期仅两天，可重新运行 smoke 生成新实例。

已知验证边界：目标 AD、正式 PKI/CRL 轮换、实际物理分区、2 GiB 极限文件与并发负载、浏览器交互操作仍未验收。当前缓存病毒库为 ClamAV 1.5.4 / 28087（2026-08-09），仅用于隔离功能测试；正式启用前需更新批准的病毒库和镜像版本并重新预检。离线恢复已验证数据完整性，未演练正式流量切换。测试 PKI、目录账号和测试扫描库均不能作为正式环境证据。


## 2026-10-14 隔离原因与超时修复

- 全量 275 项测试通过，覆盖扫描 deadline、超时阶段、类型策略原因、日志与审计一致性，以及管理总览扫描详情字段。
- Astra 静态 QA 发现并复核修复了管理字段遗漏与外发客户端原因展示问题；前端原因格式化、旧记录和重扫状态的 Node 验证通过。
- 原测试实例保留地址、凭据与数据；升级前备份校验 4 个对象和 256 条审计事件，新配置严格 preflight 通过后替换核心镜像。
- 真实未知二进制上传得到 `quarantined`，上传者 API 返回 `type-policy: unknown file content type`，容器日志同时输出带对象 ID 的 `scan_disposition.reason`。
- 原 gzip 超时对象重扫完成，ClamAV 返回 `Heuristics.Limits.Exceeded.MaxFiles FOUND`，最终 `rejected`；命中扫描文件数量上限 10000，未将此策略告警误称为确认病毒。完整浏览器自动化尚未执行，已验证部署静态资源与真实 API。


## 后台病毒库管理与离线上传

- 红绿区刷新间隔为 300000 毫秒，手动刷新保留；成功与非干净对象均提供扫描详情。
- 扫描器组合改为选择器，生产只提供 ClamAV、ClamAV + YARA。后台显示引擎、病毒库版本/日期与在线/上传更新日志。
- 全量 284 项测试、JavaScript 语法与前端行为测试通过。实际 Nginx 配置测试通过。
- 真实管理员手动在线更新成功：daily 28087 → 28152，扫描器自动重载后 API 显示 28152（2026-10-13）。最终 updater 使用同版锁定 ClamAV 1.5.4 镜像。
- 离线上传实测：非 CVD 文件拒绝；篡改官方 bytecode.cvd 的字节后签名完整性验证失败；原始官方 bytecode.cvd 验证加载后安装成功（339）。失败保留已安装库。
- 单文件流式上传上限 512 MiB，管理员与 CSRF 门禁、互斥更新、断连清理、版本回退拒绝和失败保留均有测试。核心无病毒库写权限和 Docker socket，updater 独立出口网络及最小构建上下文。
- Astra 已复核在线更新/独立镜像的实现；离线上传扩展时其额度耗尽，最终扩展由主代理审查并完成上述自动化与容器实测。尚未对 512 MiB 极限文件、所有浏览器和长期故障恢复做压力验收。


## 后台扫描文件数上限

288 项回归测试和前端测试通过。当前实例实测显示 `MaxFiles=10000`；通过管理员保存 50000 后 API 仍显示当前 10000、待生效 50000，并明确要求 ClamAV 重启。测试后恢复原上限 10000，执行部署工具 fingerprint/严格 preflight 后恢复服务。新增测试覆盖非法整数、禁止无限制、暂存不直接覆盖配置、离线停止扫描器后应用配置，以及待生效值不匹配时的生产门禁。

## 2026-10-14 当前代码部署复验

- 保留实例 `sfss-prod-qa-4851be2000` 完成当前工作区代码部署；核心镜像 `sha256:13725084dd83f6f3acdda691a387f0f68d6cb1b1e3a3506684d5b1830e14b974`，updater 镜像 `sha256:1d1a288e8032f633e2449a56a7d7ec96263075e2a14ea99015d34e886c1b3611`。保留旧镜像与升级前配置供回退评估。
- 升级前完整性验证、171233280 字节备份及新版本隔离恢复演练通过：9 个文件载荷、170729013 字节载荷、668 条审计事件，审计链头一致。证据目录 `/tmp/sfss-production-qa-i1bs5se2/upgrade-resume-20261014-133453`。
- 重新生成配置指纹，四个 Nginx 配置检查及严格生产预检通过。核心、ClamAV、updater 启动且健康。
- 当前本地检查 289 项测试通过。部署后真实 LDAPS/mTLS/ClamAV/YARA 的 37 项链路检查通过，包括分片摘要、本人下载、越权拒绝、非干净文件拒绝，以及核心重启后会话和下载保持可用。
- 实际 HTTPS 返回的 `app.js`、`styles.css` 与当前工作区逐字节一致；管理页包含扫描文件数上限控件，病毒库 API 显示 ClamAV 1.5.4 / daily 28152，updater 可用。三个宿主机入口均验证 CA 和域名后返回 200。
- 入口保留为绿区 `47077`、红区 `34303`、管理 `35659`，均绑定 `127.0.0.1`。本轮未触发病毒库更新或改变扫描上限。
- 日志：`/tmp/sfss-resume-check.log`、`/tmp/sfss-resume-deploy.log`、`/tmp/sfss-resume-flow.log`、`/tmp/sfss-resume-runtime.log`。仍为隔离测试实例，正式 AD/PKI、浏览器交互与极限负载的验证边界保持不变。

## 一键配置变更管理命令复验

- 新增 `manage.sh apply-clamav` 和 `update-domain`，支持受限的显式 QA Compose override；覆盖核心先停机、预检失败禁止启动、启动失败停止核心、配置快照、域名/证书/私钥匹配及 override 禁止修改正式组件和基础网络等行为。
- 最终 `scripts/check.sh` 全部 300 项测试通过，Python/JavaScript 语法及前端行为检查通过，`git diff --check` 通过。
- 当前 Docker 实例实际执行 `apply-clamav` 成功，严格预检通过并恢复服务，未构建镜像或删除数据。
- 实际执行 `update-domain` 的证书安装、权限设置、配置封存、预检、核心重新创建与 Nginx reload 流程成功；本轮使用现有 admin 域名和证书，保留当前访问地址。新域名写入及错误证书/私钥拒绝由自动化测试覆盖，未宣称完成真实新域名 DNS 切换。
- 流程结束后真实管理 LDAPS 登录、readiness、ClamAV/updater API 和三个验证 CA/域名的宿主机 HTTPS 入口均通过，前端静态资源与当前代码一致。
- 日志：`/tmp/sfss-domain-check.log`、`/tmp/sfss-apply-clamav-runtime.log`、`/tmp/sfss-domain-runtime.log`、`/tmp/sfss-domain-https.log`。配置与 TLS 快照保留在当前状态目录的 `changes/` 下。

## 2026-12-10 主机授权的病毒扫描开关

- 生产模式默认必须启用 ClamAV。规则只有一处判定（`scanner_policy.required_scanner_errors`），启动校验、管理台保存、服务启动时读取数据库里保存的扫描器组合、离线预检四处共用；管理台只有在本部署的应答文件写了 `SFSS_ALLOW_CLAMAV_DISABLE=yes`（封存配置，只能由主机上的 root 修改）时才能去掉 ClamAV；mock 在生产中始终禁止，至少保留一个扫描器。
- 新增 `tests/test_scanner_disable.py` 10 项。`scripts/check.sh` 810 项通过（跳过 240 项为未安装的可选依赖），Python/JavaScript 语法与 10 项前端行为检查通过。
- 隔离冒烟新增 `smoke-test/scanner_policy.py`，在真实的生产模式部署上按运维的实际步骤走完整条链路，结束时把授权和访问白名单恢复原样：
  - 完整 `smoke.sh --offline-images`（一次性 Keycloak）全程 419 秒：身份服务流程 68 项，宿主机入口、离线备份恢复、访问白名单命令、审批流程配置 18 项，病毒扫描开关 7 项；部署时严格预检的 10 个子项全部通过。
  - `--skip-identity` 全程 385 秒，共 25 项。
  - 应答文件没有授权：管理台保存 `yara` 与 `mock,yara` 都被拒绝（400），数据库里的组合和运行中的扫描链不变。
  - 主机在应答文件里授权，经一次名单确有变化的 `set-access-policy` 重新渲染、`fingerprint` 封存并重启：`core.env` 含 `SFSS_ALLOW_CLAMAV_DISABLE=yes` 且与封存记录一致，`/v1/admin/config` 的 `allow_clamav_disable` 为 true。
  - 管理台把扫描器组合改成 `yara`：返回 `staged` 与 `restart_required`；`/v1/me` 报告 `virus_scanning.enabled=false` 并下发提示文字；`/ready` 返回 503、`configuration.status=drifted`，`/metrics` 为 `sfss_runtime_accepted 0`。
  - 主机停机导出审计、`fingerprint`、预检、启动：扫描链只有 YARA，严格预检通过（`policy_errors` 为空）；审计导出里恰有一条扫描器组合为 `yara` 的 `admin.config.update`（操作人 admin，success）；绿区、红区、管理区三个门户的页面与 `app.js` 都含提示元素。
  - 管理台改回 `clamav,yara` 并重新封存：扫描链恢复为 ClamAV + YARA。
  - 主机收回授权并恢复访问白名单：`core.env` 不再含该项且封存一致，管理台再次拒绝关闭。
- 验证边界：提示条在浏览器里的实际显示、「扫描器」页停用病毒库更新由前端行为测试覆盖（`tests/test_web_admin.js`），没有做浏览器自动化；病毒扫描关闭状态下的真实上传没有演练（上传流程在开启状态下验证）。冒烟使用的 ClamAV 镜像仍为 `docker.1ms.run/clamav/clamav:1.5.4`，仅用于隔离功能测试。
- 日志在本机 `/tmp/opencode/smoke-full.out` 与 `/tmp/opencode/smoke-skip-identity.out`（不入交付包）。

## 2026-12-11 去掉页面顶部的“病毒扫描已关闭”提示

- 产品决定：病毒扫描关闭时页面顶部不再显示提示条（所有门户）。管理台「扫描器」页只用一句中性状态说明病毒库更新为什么不可用
  （`labels.virus_scanning.scanner_status`）；接口 `/v1/me` 的 `virus_scanning` 状态不变。
- `scripts/check.sh` 810 项通过（跳过 240 项为未安装的可选依赖），JavaScript 语法与 10 项前端行为检查通过；前端行为测试新增
  “页面与脚本都不含提示条”的断言。
- 完整 `smoke.sh --offline-images`（一次性 Keycloak）全程 421 秒：身份服务流程 68 项，宿主机入口、离线备份恢复、访问白名单命令、
  审批流程配置 18 项，病毒扫描开关 7 项。其中一项改为核对绿区、红区、管理区三个门户的页面与 `app.js` 都不含提示元素。
- 同一天早些时候的一次冒烟因工作站 I/O 过慢（相邻两次一次性容器相隔 7 分半钟）在 `access_policy.py` 恢复名单一步失败，
  与本改动无关；机器空闲后重跑通过。
- 验证边界不变：没有做浏览器自动化；“页面上没有提示条”由行为测试和对实际下发页面内容的核对证明。

## 2026-12-11 原地更换发布包（upgrade-release）

- `stack.sh upgrade-release --image-lock <新发布包的 images.lock.json> --expected-sha256 <摘要>`（仅 root）：只换核心与更新器镜像，
  数据、账号、会话、文件、证书、秘密和数据库里的配置原地保留。基础镜像、`compose.yaml` 或数据库结构版本不同的发布包被拒绝
  并列出全部原因（这类仍走全新部署）。必须从新发布包自己的工具目录执行。顺序：核对 → 停机备份 → 配置快照 → 换镜像锁并
  改写应答里的发布编号 → 重新渲染 → 重新封存 → 审计 → 预检 → 启动 → 验证；新版本没有通过验证时自动回退。审计动作
  `platform.release.upgraded` / `platform.release.rolled_back` 的名称在 `labels.py`。
- 隔离冒烟的第一轮发现两个缺陷，当时的单元测试都没有发现，已修复并补了用例：
  - `image_schema_version` 按模块级名字导入 `SCHEMA_VERSION`，而它是 `Store` 的类属性：真实镜像上每次升级都在核对这一步
    失败，报的是一条看不懂的 `docker run` 非零退出。测试把探测命令整个替换掉了。现在表达式是 `Store.SCHEMA_VERSION`，
    新用例在真实源码上执行它（把表达式改回去，用例报出同一个 `ImportError`）；读不出结构版本时作为一条原因与其余原因一起列出。
  - `stack.sh upgrade-release` 先停服再核对，核对被拒绝时服务留在停止状态。现在 `manage.sh upgrade-release` 失败后把上一个
    发布包启动回来再报错；重新启动也失败时说明服务已停止、需要 `start`。
- `scripts/check.sh` 820 项通过（跳过 240 项为未安装的可选依赖），94 个 Python 文件编译通过，JavaScript 语法与 12 项前端行为
  检查通过。原地升级相关的三个文件（`test_docker_production.py`、`test_deploy_kits.py`、`test_operations.py`）共 120 项。
- 隔离冒烟新增 `smoke-test/release_upgrade.py`，排在最后（升级之后的操作都要用新发布包自己的工具目录）：
  - 完整 `smoke.sh --offline-images`（一次性 Keycloak）全程 652 秒：身份服务流程 68 项，宿主机入口、离线备份恢复、访问
    白名单命令、审批流程配置 18 项，病毒扫描开关 7 项，原地升级 11 项（262 秒）。部署时严格预检的 10 个子项全部通过。
  - `--skip-identity --keep` 全程 638 秒，共 36 项（25 + 11），原地升级一段 251 秒。
  - 冒烟从本源码的两份副本各造一个发布包（`lock-images` → `build` → `export-release`）：可用版只改 `__version__`（运行中的
    核心在 `/metrics` 的 `sfss_build_info` 里报告它），坏版本再让服务进程启动即退出。两个发布包的更新器镜像和基础镜像与
    已部署的相同，只有核心镜像不同。
  - 用已部署发布包的工具目录执行、摘要不对：都被拒绝，镜像锁、已渲染配置和应答文件一个字节都没有变。
  - 升级前先把管理来源名单改成一个应答文件里没有的值并封存。升级后数据库记录、重新渲染的网关与核心配置、封存记录、
    控制台显示四处一致。
  - 升级后：`/ready` 的发布编号（来自配置）和 `sfss_build_info` 的版本（来自镜像里的代码）都是新发布包，核心容器用的就是
    新镜像；账号、会话、文件、上传来源白名单与升级前逐项相同，升级前签发的管理员会话 cookie 和服务令牌仍然有效，下载的
    文件 SHA-256 不变；审计里升级前的事件原样保留，新增一条 `platform.release.upgraded`，详情里的备份摘要与停机备份文件
    一致；控制台有这两个审计动作的名称。
  - 坏发布包：离线核对全部通过（同一镜像里的 `sfss-admin` 不受影响），启动后 `compose up` 以非零退出（两次分别是 12 秒后
    3 次重启、20 秒后 5 次重启）。`rollback-release` 把配置目录和应答文件恢复成与升级前快照逐字节相同，上一个发布包重新
    提供服务，账号、会话、文件、两个白名单和审计与升级前相同，审计里依次是“升级、升级、回退”三条。
  - 最后用升级后发布包自己的工具目录把管理来源名单改回原值并重新封存。
  - 耗时（夹具的小数据集）：停服 3 秒，`upgrade-release` 24 秒，预检、启动到就绪 42 秒。
- 在保留的夹具上另做的两项检查（不在 `smoke.sh` 里）：把运行中发布包的工具目录改名后，从新位置 `status`、停服后的
  `preflight`（通过）、`show-access-policy`、启动和 `/ready` 都正常，手册里升级后更换目录的步骤据此成立；用真正的
  `stack.sh verify` 检查升级后的部署，13 项通过（8 个容器运行、就绪、运行配置被接受、三个门户带 HSTS 返回 200），4 项
  证书检查因夹具证书只剩 1 天而失败（`verify` 要求不少于 30 天），随后在身份源域名解析处中止（夹具的 Keycloak 域名在
  宿主机上不解析）。
- 验证边界：`stack.sh upgrade-release` 只能以 root 执行且有交互确认，冒烟以普通用户用 `manage.sh` 按相同顺序复现它的步骤，
  没有以 root 实际运行这条命令；它等待容器健康的逻辑和 `verify` 的 30 项检查由带替身的单元测试覆盖，冒烟里没有复现。
  冒烟里两个发布包的镜像是在本机构建的，没有执行 `docker load`。启用对象存储的部署、带真实数据量的升级（停机备份和
  数据校验的耗时）没有演练。生产服务器上的 REL-2026.12.11-01 按全新部署切换（过程记录在主机上的
  `/root/sfss-deploy-logs/README-REL-2026.12.11-01.txt`），据该记录没有使用原地升级；本次工作没有在生产主机上执行原地升级。
- 日志在本机 `/tmp/opencode/smoke-full-upgrade-1.log`、`/tmp/opencode/smoke-skip-upgrade-1.log`、
  `/tmp/opencode/verify-moved-kit.log`、`/tmp/opencode/check-1.log`（不入交付包）。

## 2026-12-11 门户页面改到各门户域名的根路径

- 三个门户（`public`、`ic`、`admin` 各自的域名加端口）的页面在根路径上，不再带 `/green`、`/red`、`/admin`。
  每个区域网关模板加一行精确匹配的 `location = /`，门户名从静态资源的白名单里去掉：入站包 3 份、早期部署包 6 份、
  没有引用的 `blue-admin-inbound.conf`、单核包的 3 份路由模板，共 13 份。蓝区入口不变（它本来就转发全部路径）。
- 核心下发 `GET /` 时，把可信网关断言的门户写进页面的 `<meta name="sfss-portal">`（数据区按 `X-SFSS-Zone`，管理区按
  `X-SFSS-Gateway-Role`）；`app.js` 的 `portal` 先读这个标记，标记为空才按路径判断。带网关时核心对
  `/green`、`/red`、`/admin` 返回 404，登录成功后回到根路径；管理台网关的根路径属于管理面，受管理来源网段限制。
  不经网关的本机开发模式（`SFSS_REQUIRE_TRUSTED_PROXY=false`）仍按路径区分门户，行为不变。统一入口的三个跳转目标
  不再带路径。
- `scripts/check.sh` 822 项通过（跳过 240 项为未安装的可选依赖），94 个 Python 文件编译通过，JavaScript 语法与 13 项
  前端行为检查通过（新增“门户标记守卫”：页面有且只有一个空标记，脚本先读标记；把脚本里的读取去掉，该守卫会失败）。
  新增或更新的用例：`test_http.py`（带网关时根路径带门户标记、旧路径 404、管理台根路径的来源限制；开发模式按路径）、
  `test_sso.py`（带网关的回调回到根路径，开发模式回到 `/green`）、三份部署测试（模板与渲染结果）、
  `test_web_admin.js`。
- 隔离冒烟（原地升级一段的数字见上一节）：
  - 完整 `smoke.sh --offline-images`（一次性 Keycloak）全程 677 秒，104 项检查全部通过。
  - `--skip-identity --keep` 全程 637 秒，36 项检查全部通过。
  - `operations.py` 改为核对三个门户的根路径页面带着各自的门户标记、`/green`、`/red`、`/admin` 返回 404；
    `flow.py` 的统一入口检查按不带路径的新地址通过；`release_upgrade.py` 在升级后做同样的核对。
- 已有部署升到这一版时，统一入口的三个跳转目标要去掉路径，并且应答文件和已渲染的 `compose.env` 里同名的三行都要改。
  在保留的夹具上实测：只改应答文件时 `preflight` 被拒（`compose.env differs from the reviewed answers and immutable
  image lock`）；同步 `compose.env` 之后命令通过，重新渲染出的统一入口用的是应答文件里的地址。
- 验证边界：没有浏览器自动化——门户标记和脚本读取由守卫测试与对下发 HTML 的核对证明，没有在真实浏览器里走一遍
  登录。早期部署包（`deploy/docker-test`、`deploy/docker-test-outbound`）、单核包（`deploy/docker-unified`）和
  区域门户静态页（`deploy/docker-zone-portal`）只改了模板、页面和单元测试，没有用真实容器验证。
  `scripts/browser_e2e.py` 是早已失效的早期脚本（引用的页面元素已不存在），没有改。生产服务器还没有部署这一版。
- 日志在本机 `/tmp/opencode/smoke-full-portal-1.log`、`/tmp/opencode/smoke-skip-portal-1.log`、
  `/tmp/opencode/verify-answers-mirror.log`、`/tmp/opencode/check-6.log`（不入交付包）。

## 2026-12-12 至 12-14：冒烟夹具的修正、中文文本的类型判定缺陷、“修改后重新提交”的界面

机器在 12-14 重启过，`/tmp` 是内存盘，此前各节引用的本机日志和保留的实例都已不存在；那些结论以各节的记录为准。
本节的日志在 `/tmp/opencode/` 下，同样不入交付包。

- 冒烟夹具（`--keep` 保留的实例）的三处修正：
  - 经宿主机发布端口在浏览器里登录被身份服务拒绝（`Invalid parameter: redirect_uri`）。夹具的身份服务客户端只登记了
    容器端口 8443 的回调地址，而冒烟自己的登录流程在容器网络里正好走这个端口，所以一直发现不了；人在浏览器里经
    发布端口访问时，核心按浏览器带来的地址生成回调，不在登记之列。现在两边的回调地址都登记，`flow.py` 增加一条检查
    （用当前实例的 realm 文件核对过：只登记 8443 时这条检查不通过，补上之后通过）。2026-12-12 在一个保留实例上经
    身份服务的管理接口补登记后，用脚本按浏览器的方式从宿主机经发布端口完整登录了三个门户，都落在门户根路径。
  - 命令超时时脚本报错里没有已输出的内容。2026-12-12 一次带 `--keep` 的冒烟在 `release_upgrade.py` 的最后一步
    （恢复访问来源名单后的 `preflight`）卡满 900 秒后失败：前 10 项检查通过，卡住时全部容器已停止、ClamAV 还没被
    启动。输出被丢掉，事后无法判断卡在哪一条命令；同一夹具上原样重跑这一步 16 秒通过，其余步骤手动补完并逐项核对
    （访问来源名单已恢复、配置封存一致、发布包正确、就绪、三个门户的根路径页面带门户标记、旧路径 404、管理员能登录）。
    **原因未查明**，同一序列在之前之后的冒烟里都正常。现在超时会保留已输出的内容。这个函数是从真实文件里取出来
    直接执行的（有输出的超时、无输出的超时、普通失败、正常四条路径）；第一版把超时异常里的输出当成字符串拼接，
    实际是字节，是这个直接执行发现的。
  - 保留实例的提示里写明本机管理员的口令位置：`qa-admin-password` 装的是 `admin` 的口令，不是 `qa-admin` 的。
    应急登录只接受持有本地口令的 `admin`，域账号会被拒绝并提示改用单点登录，这是设计如此。
- 中文文本被误判成二进制的缺陷（入站和外发共用这段代码）：`types.py` 的 `detect_content` 取文件开头 8192 字节做严格
  UTF-8 解码来判定纯文本，前缀正好截断在多字节字符中间时解码失败，文本被当成 `application/octet-stream`，再因
  “文件扩展名与检测到的内容类型冲突”被隔离。用检测函数直接验证：一份每行 55 字节的中文文本在 8192、16384、32768、
  65536、131072 字节处截断全部被判成二进制（只有恰好截在行尾才认出是文本），等长的英文文本全部正确；一段普通的
  中文说明在 1892 个截断位置里 66.1% 被判成二进制。受影响的是超过 8 KB、含中文的 `.txt`、`.csv`、`.json`。
  修法是改用增量解码：结尾一个不完整的字符不算二进制，其余字节必须都是合法的 UTF-8；非法字节、空字节、空内容、
  内置签名优先的判定都不变。新增两个用例（`tests/test_service.py`）：直接调用检测函数，以及整条上传流程——165000
  字节、第 8192 字节落在汉字中间的文本照常放行，同样的内容冒充 `.pdf` 仍然被隔离。把检测函数临时改回旧写法，两个
  用例都失败。开发模式的实例上，修复后同一份文件正常放行。
- “修改后重新提交”的界面。2026-12-13 在浏览器里点击该按钮后“没有看到哪里可以重新提交”。用无头 Chromium 复现
  （本机的 Chromium 缺 `libasound.so.2`，借用 snap 包里现成的这个库，不安装任何东西）：点击后表单可见、焦点在
  文件选择框上——此前“被吸顶的顶栏盖住”的推断**不对**。真正的原因是表单的标题、按钮、用途框和新建申请时完全
  一样，唯一的提示在表单下方，本身没有任何可操作的内容；列表一长，表单还在视野之外。现在进入该状态时：标题变为
  “重新提交：<文件名>”，说明文字写明它会取代被驳回的那次，表单里显示“上次由某某 拒绝：原因”（决定用接口下发的
  名称），预填上次的用途，按钮变为“提交修改版”，卡片加边框并滚到顶栏下方；提交或取消后恢复。前端行为测试增加
  对应用例；无头浏览器里实测 1366×768 和 1366×560 两种窗口，点击后卡片顶部停在 76 像素处（顶栏高 60），字段值与
  预填内容与预期一致，并核对了截图。颜色只用主题里错误语义的令牌（与“审批拒绝”状态标签一致）。
- 验证：`scripts/check.sh` 824 项通过（跳过 240 项为未安装的可选依赖），94 个 Python 文件编译通过，JavaScript 语法与 13 项
  前端行为检查通过。完整 `smoke.sh --offline-images`（一次性 Keycloak）全程 866 秒，105 项检查全部通过：身份服务流程
  69 项（含新增的回调地址检查），宿主机入口、离线备份恢复、访问白名单命令、审批流程配置与病毒扫描开关 25 项，原地升级
  11 项（437 秒）。这次比之前的 677 秒慢，原地升级一段也比之前的约 255 秒多了七成，前半段的耗时与以前相同（停服 3 秒、
  `upgrade-release` 23 秒、预检启动到就绪 42 秒）；跑的时候 Docker Desktop 刚启动，慢在哪一步没有计时，原因没有查明。
- 验证边界：Docker 冒烟没有上传超过 8 KB 的中文文本，类型判定的修复由单元测试和开发模式实例上的真实上传证明；
  界面调整由前端行为测试和无头浏览器证明，没有覆盖手机等小屏幕和深色主题；`release_upgrade.py` 卡住 900 秒的那次失败
  没有复现，也没有查明原因。日志在本机 `/tmp/opencode/smoke-full-20261214.log`、`/tmp/opencode/check-11.log`、
  `/tmp/opencode/resubmit-new-1366x768-after.png`（不入交付包）。

## 2026-12-15：审批通知的渠道（企业微信 / 飞书 / 处理页）、文件结构摘要、部署包按方向渲染

- 审批级别名称改为管理台维护的可选列表（`approval_level_names` 表，结构版本 15 → 16；旧库里的级别名称自动补进列表）。
  **结构版本一变，已有的部署就不能原地升级到这一代发布包**，要走全新部署。
- 通知与待办带上申请编号（`SFSS-日期-UUID 前 12 位`，由现有 UUID 与创建时间推导）、文件类型与结构摘要
  （`src/sfss/structure.py`）。摘要只有“形状”：GDS / FPGA 元数据、PDF 页数与加密 / 嵌入文件 / 脚本、ZIP 条目与
  宏 / 可执行文件 / 嵌套压缩包、图片尺寸与尾部多余数据、文本行列与 JSON / CSV 结构；不输出正文、单元格或
  十六进制转储，读取有上限，解析失败只报类型。管理台的证据预览与它共用 GDSII / FPGA 的头部解析。
- 审批通知有三条渠道（`approval_notify.py`）：邮件由核心自己发；企业微信、飞书经新的**审批连接器**
  （`deploy/approval-connector/`，协议 `docs/APPROVAL_CONNECTOR.md`）。连接器只主动外连 IM 平台、不监听公网端口
  （处理页监听可选），与核心之间沿用中继协议的 mTLS + HMAC。带决定的通知有一次性令牌，核心只在申请仍停在令牌
  对应的那一级时接受决定；连接器报告的操作者只进审计，不参与授权。IM 账号靠一次性绑定码对上人。
- 部署包按方向渲染：应答文件里的 `SFSS_DEPLOYMENT_MODE`（缺省 inbound）决定容器内路径、蓝区主机名、网关模板、
  项目名、镜像前缀与备份目录（`manage.py` 的 `direction_profile`）；出站应答样例 `answers.outbound.env.example`；
  接审批连接器时三个 PEM 进秘密目录、两把 HMAC 密钥自动生成。出站网关模板补齐了区域心跳、Host 透传、病毒库
  离线上传与“停止扫描”。
- 验证：`scripts/check.sh` 875 项通过（跳过 240 项为未安装的可选依赖），102 个 Python 文件编译通过，JavaScript 语法与
  13 项前端行为检查通过。本机联调用真实进程走通了整条链路（核心 8080 ↔ 连接器 8443 / 8444 ↔ 邮件接收器 2625）：
  alice 提交外发 → bob 在邮件里的处理链接上批准（进入第二级）→ carol 在处理页上驳回并写原因 → 核心记下两级历史，
  邮件与处理页上有编号、类型与结构摘要，没有文件内容；不带客户端证书的连接在握手阶段被拒绝；驳回不写原因被拒；
  同一链接处理一次后失效。无头浏览器里核对了“通知渠道”一节、账号的“审批通知设置”对话框与待办的“证据”对话框。
- 联调中发现并修复：`notify_email._tls_context` 在同一进程里第二次调用必然失败——此前每一封邮件之后的那封都发不出去
  （单测把 `send` 整个替换掉，所以从未暴露）。现在有对着进程内 SMTP 服务器真实握手连发两封的用例。
- Docker 冒烟：前两次都没跑起来——第一次 `docker` 命令读不出来（Docker Desktop 的集成目录报 Input/output error，
  重启后恢复），第二次到 `initialize` 失败，暴露出 `compose.yaml` 的两处错误（已修复，见下）。本机缺冒烟默认的三个基础
  镜像标签（Docker Hub 直连拉不下来），第三次用冒烟自带的参数指定本机已有的同款镜像：
  `smoke.sh --offline-images --python-image python:3.12.12-slim-bookworm --nginx-image nginx:1.27-alpine
  --clamav-image docker.1ms.run/clamav/clamav:1.5.4`。与以前几次相比基础镜像的标签不同（代码路径相同）。
- 冒烟中发现并修复（`compose.yaml`，单元测试用假数据比对挂载、不用真解析器读这个文件，所以都没拦住）：
  `aliases: [${BLUE_COMMON_NAME:-…}]` 不是合法 YAML——行内序列里的裸标量不能含 `{`，`docker compose` 解析失败；
  核心与蓝区的套接字目录挂载缺省值被写成数据目录的路径，入站部署下数据目录会被盖住。两条静态检查已钉住（行内序列里的
  变量必须在引号内；每个变量的缺省值必须等于入站 profile 的值、出现次数固定），并用真正的 `docker compose config`
  按入站（只用缺省值）与出站（compose.env 覆盖）各核对了一遍挂载目标。
- 完整冒烟结果：105 项检查全部通过，约 11.5 分钟——身份服务流程 69 项，宿主机入口、离线备份恢复、访问白名单命令、
  审批流程配置与病毒扫描开关 25 项，原地升级 11 项（267 秒；停服 3 秒、`upgrade-release` 25 秒、预检启动到就绪 43 秒）。
  这次冒烟跑的是按方向渲染之后的部署包在入站方向上的路径：产物与以前的入站部署一致。
- 验证边界：企业微信、飞书的细节来自开放文档，**没有在真实租户上跑过**（连接器 README 列了上线前必须逐条确认的事项）。
  出站部署路径已在真实 Docker 上跑通，见下一节。

## 2026-12-15：Docker 冒烟按方向运行

- `smoke.sh --direction outbound`（缺省 `inbound`，不带参数时与以前完全一样）用同一组阶段、同一个夹具跑出站部署：
  夹具的应答文件写 `SFSS_DEPLOYMENT_MODE=outbound`，门户、身份源的主机名是 `-out.sfss.example.internal`，蓝区内部证书的
  CN 是 `blue-out-sfss.internal`，`qa.json` 记下方向，上传来源是红区网段加宿主机与回环（键是 `outbound_upload_cidrs`）。
- 随方向变化的命名（模式、门户与身份源的主机名、蓝区名称、容器内数据目录、镜像前缀、上传区 / 下载区、上传来源的键、
  服务令牌的权限）只在 `smoke-test/direction.py` 一处；各阶段从夹具的 `qa.json` 读它，不再出现写死的 `-in.` /
  `blue-in` / `sfss-inbound`。`tests/test_docker_production.py` 里 `direction.py` 与 `manage.direction_profile`、
  网关模板逐一比对，并用真的 OpenSSL 检查 `prepare.py` 两个方向签出的证书；另有静态检查禁止阶段脚本写死方向的命名，
  以及阶段顺序（原地升级排在最后）。
- 各阶段按方向取值：`gateway_health.py` 的 `init-admin --data-dir`、`operations.py` / `access_policy.py` /
  `scanner_policy.py` 的门户主机名、`approval_workflow.py` 对区域网关的预期（出站的绿区、红区网关把待办与审批决定转给
  核心，未登录是 401；管理路径仍是 404）和管理台里 flow.py 留下的那条已批准申请、`release_upgrade.py` 的上传 / 下载
  门户、令牌权限、上传来源的键与两个 QA 发布包的镜像标签（`sfss-outbound-production` / `sfss-outbound-updater`）。
- 身份流程（`flow.py`）在出站夹具上的链路：`qa-admin` 经单点登录进管理台，写入上传来源、平台内审批流程（一级，
  审批人 `qa-bob`）与外发策略（`workflow`），并核对生效策略只部署了出站；`qa-alice` 在红区带用途上传
  （3.2 MB，4 片）→ 真实 ClamAV/YARA → 分类为 GENERAL → `pending_approval`；`qa-bob` 在红区、绿区的待办里都看到这份
  申请并取到证据；`qa-alice` 自批被拒（403），批准前绿区下载被拒（409）；`qa-bob` 在红区批准 → `released_to_green`；
  `qa-alice` 在绿区下载并核对 SHA-256，`qa-bob` 下载是 404。路由隔离反过来：上传接口在绿区边缘、入站下载接口在红区
  边缘都是 404，`cancel-scan` 在红区到达核心（已放行的文件是 409）、在绿区是 404。EICAR 与 YARA 标记在出站都落到
  `quarantined`、没有绿区下载；核心重启后绿区仍能下载。不带身份服务（`--skip-identity`）时这些都不跑，后面的阶段按
  “没有这条申请”预期。
- 原地升级那一段在出站部署上多做一步：出站的文件要有人批准才能下载，而从宿主机能登录的只有本机管理员 `admin`，所以
  这一段先经管理台保存一个一级审批人是 `admin` 的流程、把外发策略指向它，再用服务身份在红区上传，等它进入
  `pending_approval` 后由 `admin` 在管理台批准，之后才核对绿区下载。夹具最后留着这个流程。
- 以上链路是按核心的处理器与网关模板写出来的，写的时候没有跑过。本机第一次真跑（上面的命令）就全部通过：
  **123 项检查，约 11 分钟**——身份流程与出站审批链路 86 项，宿主机入口、离线备份恢复、访问白名单命令、审批流程配置与
  病毒扫描开关 26 项，原地升级 11 项（249 秒）。没有发现需要修正的问题。合并到主线之后入站方向重跑一遍：105 项全部通过，
  与合并前相同，说明按方向的改动没有改变入站的行为。两次的基础镜像仍是本机已有的同款（参数指定）。

  ```sh
  cd deploy/docker-production-inbound
  ./smoke.sh --direction outbound --offline-images \
    --python-image python:3.12.12-slim-bookworm \
    --nginx-image nginx:1.27-alpine \
    --clamav-image docker.1ms.run/clamav/clamav:1.5.4
  ```

- 验证边界：冒烟不覆盖对象存储、目标企业自己的身份服务，以及真实的企业微信 / 飞书；第一次出站部署之后，仍要按本文档
  的验收项把门户上的操作人工走一遍。
