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
