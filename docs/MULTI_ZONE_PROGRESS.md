# 多区域平台实施进度

记录日期：2026-11-15。

## 已执行并验证

- 工作区检查完成；开始时已有大量修改和未跟踪文件，未清理、重置或提交。
- 根据企业微信官方长连接文档完成机器人订阅认证；收到用户的私聊确认后，发送测试消息和开发进度消息，均收到服务端 `errcode: 0`。
- 凭据文件实际为单行 Secret，而非此前交接中约定的环境变量格式；文件权限为 `0600`。凭据内容未输出、未复制入仓库。
- 架构基线见 `MULTI_ZONE_ARCHITECTURE.md`，API、实体约束、状态与事务契约见 `MULTI_ZONE_API_CONTRACT.md`。
- 修订 `REMEDIATION_PLAN.md` E3：实例复制为可选部署模式，明确多区域授权改造要求。
- 新增 `src/sfss/zone_policy.py`：网关区域映射、来源会话、通道授权、服务令牌范围、上传会话绑定、目标区域下载、释放证据及审批绑定规则。
- 新增 `tests/test_zone_policy.py`：9 项测试，覆盖相同 AD 身份跨区访问、跨区会话、通道停用、状态和有效期、服务令牌范围、上传会话串用、审批重放绑定、扫描失败关闭等。
- `bash scripts/check.sh`：309 项 Python 测试通过；35 个 Python 文件语法检查通过；JavaScript 语法与管理界面测试通过。
- 交接遗留的生产参数任务已完成：补充 `deploy/docker-production-inbound/answers.env.example` 注释，新增同目录 `PRODUCTION-PARAMS.md`；审查纠正可选参数和同步凭据的描述。使用 unittest 运行部署专项测试，28 项通过（不依赖 pytest）。

## 第二阶段已执行（2026-11-14）

- 双向企业微信指令桥 `scripts/wecom_bridge.py` 已启动并完成真实链路验证：用户私聊“继续”成功进入本 OpenCode 会话。支持帮助、状态、继续、指令文字及主会话暂停。说明见 `WECOM_DEVELOPMENT_BRIDGE.md`。
- 新增独立 PostgreSQL 初始迁移 `deploy/postgresql/001_multi_zone.sql`，审查补充了文件摘要、扫描证据、审批及不可变传输绑定约束。
- 新增 `src/sfss/pg_jobs.py`：业务事务内 Job/Outbox 入队、幂等键冲突检查、并发领取、租约 owner/generation/expiry 校验，以及发布数据库变更与任务确认的原子提交。
- 在仓库外使用 Python 3.12.13、pgserver 0.1.4、psycopg 3.3.9 启动临时 PostgreSQL 16.2，真实验证迁移和队列；测试后关闭并清理临时数据库。
- `PATH=/tmp/opencode/sfss-v2-pg-venv/bin:$PATH bash scripts/check.sh`：329 项测试全部通过（含 11 项真实 PostgreSQL 测试、9 项机器人桥测试），39 个 Python 文件语法及前端检查通过。该结果不是生产 PostgreSQL/HA 验收。
- Sol 已完成 `pg_transfers.py`、迁移 `002_transfer_creation.sql` 和传输专项测试；Astra 审查发现列表与创建所需的接收授权不一致，已由 Sol 修复。

## 第三阶段：会话与元数据 API

- `pg_sessions.py` / `003_zone_sessions.sql`：哈希令牌、区域与身份后端绑定、绝对/空闲过期、并发登录上限、撤销及事务审计。Astra 审查推动区分撤销操作者与目标，28 项真实 PostgreSQL 专项测试通过。
- `api_v2.py`：context、channels、创建传输三个接口，默认拒绝缺少可信网关适配器的请求；严格请求字段、Cookie Origin/CSRF、统一安全错误。13 项适配层测试通过。
- HTTP 服务端请求 ID 已关联到创建审计，幂等重放保留原始创建审计；Repository 专项测试增至 15 项。
- `test_v2_metadata_flow.py`：应用 001→002→003，使用真实 PostgreSQL、会话和 Repository 联合验证 API，9 项通过。网关解析器是服务端测试注入，未验证真实 mTLS 或 AD/OIDC。
- 完整开发环境依赖见 `deploy/postgresql/requirements-v2-dev.txt`，限定独立 Python 3.12 环境；现有核心依赖基线未改。
- 本阶段全量回归：`PATH=/tmp/opencode/sfss-v2-pg-venv/bin:$PATH bash scripts/check.sh` 通过，**394 项测试全部成功**（含 63 项真实 PostgreSQL 测试），46 个 Python 文件语法及前端检查通过；没有将缺依赖跳过当作数据库验证。
- 测试环境产生 Starlette 关于 httpx TestClient 的弃用提示，当前固定依赖下用例通过；后续测试依赖升级需评估 httpx2 兼容性。日志中的认证拒绝和故障注入是对应失败关闭用例的预期输出。

## 实现边界与后续工作

### 第四阶段：上传内容（曾受 Sol 用量限制，已恢复执行）

- Sol 的上传服务子任务返回 `subscription_sharing_usage_limit_exceeded`，并非实现完成回执。按用户指定，未自动改用其他模型填充代码。
- `v2_storage.py` / `test_v2_storage.py` 已完成；Astra 在独立 Python 3.12 环境复验 19 项存储测试通过。
- 中断任务留下 `pg_uploads.py` / `test_pg_uploads.py` 草稿，文件已保留。Astra 运行其 26 项真实 PostgreSQL 事务测试通过，但存储为 FakeStorage，不能视作真实文件集成通过。
- Astra 已复现集成阻塞：上传模块构造自己的 `pg_uploads.StoredBlob`，真实存储 `LocalBlobStore.assemble` 要求 `isinstance(..., v2_storage.StoredBlob)`；两者不是同一类型，正常完成上传会失败。原生存储对象的对照组组装成功。
- 恢复前记录的修复清单包括统一元数据类型、真实存储联合回归、StorageError 分类和完成上传幂等状态；这些问题后续已修复，见下。
- 上述中断时产物当时未接入 API、未验收、未部署；没有以假存储测试通过替代真实链路通过。
- 用户再次要求继续后，重试指定 Sol 已成功完成修复任务；未切换其他模型。已统一 StoredBlob 类型，完成上传幂等响应改为返回真实传输状态；真实文件＋PostgreSQL 联合测试 8 项通过，上传 28 项、存储 19 项通过（合计 55 项专项）。
- Astra 继续审查发现 StorageError 被整体映射为 422，会误分类磁盘/IO 故障，已由 Sol 修复并审查：StorageIntegrityError 为 422，其他存储故障为 503，62 项专项测试通过。
- 上传 API 已增加 describe/put part/complete，API 专项合计 24 项通过；Astra 已审查先授权后读流、4 MiB 上限及临时文件关闭逻辑。
- `test_v2_http_file_flow.py` 的 7 项真实 HTTP 适配器＋文件＋PostgreSQL 联合测试通过，验证分片、完成上传、隔离对象内容、幂等、审计关联、跨区/他人拒绝、停用通道、摘要/篡改拒绝和数据库回滚。完成状态仅 pending_scan，不代表扫描通过或已发布下载。
- 本阶段全量回归 `PATH=/tmp/opencode/sfss-v2-pg-venv/bin:$PATH bash scripts/check.sh` 通过：**474 项测试全部成功**，53 个 Python 文件语法及前端检查通过。`git diff --check` 和新 V2 文件专项空白检查通过。此为独立 Python 3.12 / PostgreSQL 16.2 开发环境结果，不是实际部署验收。

区域授权规则已用于新 PostgreSQL Repository，并接入可组合的 V2 元数据和内容上传 ASGI 适配器；现有 `/v1` 运行路径没有迁移。上传阶段已验证隔离文件与 pending_scan 任务；后续扫描编排进展见下。生产可信网关接入、真实 AD/OIDC 登录和新服务令牌认证仍未完成。

## 第五阶段：扫描任务编排（2026-11-15）

- 续接时发现工作区已有 `pg_scan_worker.py`，但进度文档未登记且缺少专项测试与其引用的契约文档；本阶段继续补齐验证，保留其他既有修改。
- 原 `/tmp/opencode/sfss-v2-pg-venv` 已不存在。已恢复 `/tmp/sfss-v2-venv`，使用 Python 3.12.13 和 `requirements-v2-dev.txt` 固定依赖；测试仍使用临时 PostgreSQL 16.2，不代表目标部署验收。
- 按用户本次明确要求，自动委派 `gpt-6-astra` 做架构审视、`gpt-6.1-sol` 填充代码与集成测试；不声称主会话模型已切换。
- 扫描编排边界：租约领取，扫描前后完整大小/摘要和文件身份校验，当前授权复查；扫描证据、状态、后续任务/Outbox、审计和 ack 同事务。扫描通过只进入 `pending_approval` 或 `pending_release`，不设置 released，也不提供下载。
- 扫描器仍为受信、同步、有运行时上限约定的适配回调，尚未接真实扫描沙箱、审批执行器或释放执行器。
- Sol 新增 `tests/test_pg_scan_worker.py`，16 项真实 PostgreSQL＋上传服务＋LocalBlobStore 专项通过，覆盖多扫描器、策略快照、篡改、授权撤销、错误耗尽、租约回收、最终 ack 失租、审计回滚及崩溃耗尽协调；上传测试拆出无测试方法的共享 fixture，避免重复继承执行原测试。
- 新增 [V2_SCAN_WORKER.md](V2_SCAN_WORKER.md)，明确回调信任、超时与续租责任、最终发布事务和繁忙队列可能延迟耗尽任务协调的限制。
- Astra 最终复审通过，无本阶段新增阻塞；复核了真实集成测试、fixture 抽取、策略快照、多扫描器与最终 ack 失租回滚。通道禁用与发布锁等待的真实并发验收仍未覆盖，生产扫描与释放链路仍需后续验收。
- 最终全量回归：`PATH=/tmp/sfss-v2-venv/bin:$PATH timeout 240 bash scripts/check.sh`，**511 项测试全部成功**，57 个 Python 文件语法与 JavaScript/管理界面检查通过；`git diff --check` 通过。真实数据库测试未跳过。受限环境内首轮测试挂起后已终止，成功结果来自获准的沙箱外执行，日志为 `/tmp/sfss-v2-full-check.log`。

## 第六阶段：释放与目标区域下载（已完成开发验收，2026-11-15）

- 用户要求持续自动推进，无需逐步确认；继续由 Astra 审视，Sol 实现。
- 目标闭环为无需审批策略下的上传 → 测试适配器扫描 → 独立释放副本 → 目标区域本人授权下载。需要审批的策略保持失败关闭，不能用已存在的数据库审批行冒充审批运行时验收。
- 释放以独立候选文件先落盘，最终授权、完整扫描证据、租约 fencing、released_ref/状态、审计及 ack 同事务；失败候选不通过内容接口可见。
- 下载需校验同一已打开文件描述符的完整性，并保持最终授权锁直到 ASGI 响应头启动；授权审计提交后才发送内容。真实扫描沙箱、审批运行时、生产接入与部署不属于该开发闭环验收。
- 新增 `pg_release_worker.py`、released 独立副本存储支持、`pg_downloads.py` 和下载 ASGI 路由；相关工作区实现已落盘。
- 代码填充和架构审查执行器均返回明确用量限制。按用户已授权规则，保留 Astra/Sol 分工，限额后等待 5 小时重试；期间仅做只读审查及可独立完成的进度记录，不切换模型填代码。
- 用户确认额度重置后，Sol 完成释放和下载实现，Astra 最终架构复审通过。释放/存储专项 50 项、下载专项 10 项通过；根会话联合 release+HTTP 专项 32 项通过。覆盖无审批上传→扫描→释放→目标下载、证据/审批失败关闭、TTL、独立候选、审计回滚、过期租约、通道停用锁顺序、响应启动提交失败零正文、文件篡改/长度/断连和安全响应头。
- 新增 `pg_release_worker.py`、`pg_downloads.py`、released 独立对象能力及 [V2_RELEASE_WORKER.md](V2_RELEASE_WORKER.md)、[V2_DOWNLOADS.md](V2_DOWNLOADS.md)。API 契约和生命周期文档已更新；审批运行时仍未实现，approval_required 策略失败关闭。
- 首次全量检查发现 7 项旧 HTTP 流程测试将未配置下载服务误断言为 404；更新为契约规定的 503 后，最终 `PATH=/tmp/sfss-v2-venv/bin:$PATH timeout 240 bash scripts/check.sh` **568 项测试全部通过**，61 个 Python 文件语法检查、JavaScript 检查和管理界面测试通过。PostgreSQL 16.2 集成测试未跳过；`git diff --check` 与本阶段新增文件尾随空白检查通过。
- Astra 最终复审通过，无阻塞。结论限于开发适配层和本地集成测试：真实网络代理行为、部署环境、生产身份认证、恶意文件沙箱和真实扫描器仍需验收。

## 第七阶段：V2 受信审批回调（开发适配器验收，2026-11-17）

- 新增 `004_approval_relay.sql`、`pg_approvals.py` 和 `POST /v2/integrations/approval/callback`。内部请求登记、事件/nonce 防重放、审批身份及当前通道 `approve` 授权、request/receipt/decision 绑定和不可变保护均由 PostgreSQL 事务保证；审批决策、审批 Job 终结、release Outbox 与审计原子提交。
- ReleaseWorker 与 DownloadService 对 `approval_required` 策略均要求匹配可信 request/receipt；仅手工插入审批行不能授权发布或下载。V1 `/v1/integrations/wecom/callback` 保持不变。
- [V2_APPROVAL_RELAY.md](V2_APPROVAL_RELAY.md) 记录回调格式、内部登记边界和部署角色权限。当前没有企业审批单提交线路、mTLS 生产接入或生产密钥装载；未登记时 fail closed，因此本阶段是签名回调及持久化闭环验收，不代表真实企业审批端到端验收。
- 审批专项 17 项通过，使用真实 PostgreSQL 16.2 和文件存储；覆盖 HMAC/时间戳/身份、重复与冲突事件、并发幂等、授权撤销、TTL、事务故障回滚、不可变 provenance、release 和目标区下载。全量 `PATH=/tmp/sfss-v2-venv/bin:$PATH timeout 300 bash scripts/check.sh` **585 项测试全部通过**；63 个 Python 文件语法检查及 JavaScript/管理界面检查通过。首次沙箱内运行因 pgserver 需在 `/run/user/1000` 创建锁而失败；通过授权的沙箱外运行得到上述结果。
- Astra 最终代码审查未发现剩余安全阻塞。真实企业 relay 提交、mTLS、生产密钥/角色配置仍需单独接入与验收。

后续工作：

1. 在真实部署环境确认 PostgreSQL/FastAPI/Python 版本与运行权限，接入真实网关和身份认证。当前已验证独立 Python 3.12 / PostgreSQL 16.2 开发环境与版本化迁移。
2. 接入真实企业 relay 的审批单提交、mTLS 与生产密钥/数据库角色，再完成 office → lab 端到端审批验收；当前已验收 V2 签名回调适配器，但尚未接企业提交端。
3. 补齐取消/清理、磁盘配额/空间预留、上传并发与超时及完整接入上下文；补全服务令牌、Cookie 签发/注销和限流。
4. 实施 React 门户、管理面、多网口部署和显式旧数据迁移；完成目标环境验收。

## 开发通知运行方式

最初使用临时测试工具 `/tmp/opencode/sfss-wecom-connect.py`；随后升级为 `scripts/wecom_bridge.py` 双向桥，依赖仍隔离放在 `/tmp/opencode/sfss-notify-deps`，未加入 SFSS 生产运行依赖。接收方会话和桥接数据库只保存在仓库外。

初始一次性通知连接已关闭；当前双向桥在限定时段内保持连接（本次最多 4 小时），通知通过其队列发送，不要同时重启旧的一次性连接。这不是开机常驻服务。官方文档：<https://developer.work.weixin.qq.com/document/path/101463>。机器人同一时刻仅支持一个有效连接。

## 委派与审查

Astra 负责架构、授权/事务契约和最终审查。前期 Luna 完成文档整理和初始迁移草案。

用户最新要求：**从代码填充阶段起自动使用 Sol**。已通过模型目录确认 `openai/gpt-6.1-sol`，后续明确模块委派该模型实现；不再默认使用 Luna。主会话保留 Astra 做架构与审查，不声称主会话模型已切换。目录未返回价格，未验证具体成本差额。

用户进一步授权：**遇到明确用量限制，等待 5 小时后自动重试**，仍保持指定模型。如果重试再次遇到新的用量限制，则重新计时；普通网络错误不按配额事件处理。计时不代表服务商额度必然已经恢复。

Sol 已完成本机持久化重试监视器 `scripts/quota_retry.py`、`tests/test_quota_retry.py` 和 `QUOTA_RETRY.md`；本会话 Astra 独立复验 21 项测试通过。支持限额事件去重、五小时截止时间持久化、手动恢复取消旧重试、倒计时及主动取消；提交结果未知时不自动重放。采用 CLI API 驱动的独立后台工具，非原生 schedule。

2026-11-15 本会话已启动后台监视，绑定父会话 `ses_e22f50724ffeB2kN4YMVFhh4o9`，状态库 `/tmp/opencode/sfss-quota-current/retry.db`；启动后状态查询为 `enabled: true`、重试队列为空，仅接管启用后的新事件。只重试绑定范围内 Sol 会话，不切换 Astra 模型；未验证真实限额到期重试。未安装系统服务，未连接企业微信通知队列。机器/WSL/OpenCode 服务须可用，停机期间不保证准点执行，enabled 不代表进程存活。V2 API 无条件提交能力，手动操作与最终 POST 存在竞态；操作前可用 `--cancel` 禁用监视。

## 本会话补充验证（2026-11-15）

- Sol 完成扫描 Worker 补充验证，`test_pg_scan_worker.py` 共 34 项真实 PostgreSQL＋LocalBlobStore 测试；扫描器仍为测试适配器。
- 本会话 Astra 审查扫描前后完整性、当前授权复核、证据/后续任务/审计/ack 的事务边界，并运行 `PATH=/tmp/opencode/sfss-v2-pg-venv/bin:$PATH bash scripts/check.sh`：**529 项测试全部成功**，57 个 Python 文件语法与前端检查通过，无跳过报告。
- 上述结果对应本会话运行时的工作区快照，不代表并行实施中的释放/下载阶段已完成验收，也不代表真实扫描引擎或生产部署验收。前文其他环境和轮次记录予以保留。

## 第六阶段：P4 V2 生产入口接线（2026-11-21）

- `src/sfss/v2_ingress.py`：受信入口适配器——blue 覆盖写入的 `X-SFSS-Gateway-CN` 解析（CN 格式校验 + `X-Forwarded-Proto=https` 要求 + 非受信传输拒绝），生产启动前置校验（仅 `/run/sfss-v2/*.sock` Unix socket），LDAP 绑定与本地开发身份适配器。
- `api_v2.py`：`POST /v2/sessions` 登录（服务端口令验证 → `ensure_human_principal` JIT 供给 → 区域绑定会话 → HttpOnly Cookie，明文令牌不进响应体）与 `DELETE /v2/sessions` 登出（Origin+CSRF）；修复同步路由未 await 的 `run_in_threadpool` 协程丢失撤销的真缺陷。
- 服务令牌：迁移 `005_service_tokens.sql`（令牌绑定服务主体+区域，作用域不落令牌）+ `pg_service_tokens.py`（签发/撤销/认证；channel_grant 实时作用域；令牌区域必须匹配受信网关区域，跨区重放拒绝）；`api_v2` Bearer 优先服务令牌认证。
- Worker 启动器：`sfss-v2-scan-worker` / `sfss-v2-release-worker`（`v2_workers.py`）——受信扫描适配器模块装载校验、生产禁 mock、SIGTERM 友好退出；pyproject `sfss[v2]` 依赖组与三个入口。
- 部署件：`deploy/nginx/blue-v2.conf.example` + `v2-proxy.inc.example`（CN 提取、身份头恒覆盖、登录 5r/m）；`docs/V2_INGRESS.md` 部署步骤与上线验收清单。
- 验证：V2 环境（Python 3.12 + 固定版 fastapi/uvicorn/psycopg/pgserver）全量 **682 项测试通过**，含全部真实 PostgreSQL 16.2 仓储/文件流集成与新专项（ingress 11、sessions API 6、service tokens PG 9 + API 5、workers 8）。主环境 682 项通过（239 项可选依赖跳过）。
- 仍未完成：真实企业 mTLS/LDAP/PostgreSQL-HA 目标环境验收；服务令牌签发/撤销的管理 HTTP 入口；扫描沙箱与审批执行器的目标环境联调。
