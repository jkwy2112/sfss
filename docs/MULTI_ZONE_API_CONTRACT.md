# 多区域平台 API 与事务契约（设计 v0.1）

日期：2026-11-14。状态：实施契约。V2 ASGI 元数据、上传、扫描/释放编排和可选下载适配器已有开发集成验证；生产可信入口或登录适配器尚未接入，未部署。审批运行时未实现且必需审批策略保持失败关闭。现有 `/v1` 保持原有区域与方向语义。

## 1. 请求上下文与身份

- 新接口前缀 `/v2`。业务入口与管理入口分离。
- 网关通过 mTLS 认证；受控接入层从已验证的证书身份查 Gateway，再查 Zone。浏览器提交的 `source_zone`、`gateway_id` 和身份头不可信，应拒绝来源字段或由接入层清除并重建。
- Context 包含 `principal_id, principal_type, gateway_id, zone_id, session_id, request_id`。管理角色单独表达，不能把 `admin` 当作业务区域。
- 人类会话绑定区域；同域名跨区时拒绝旧区域会话并重新认证。服务令牌额外绑定区域、动作和通道，不能凭个人身份扩大授权。
- Cookie 使用 Secure、HttpOnly、明确 SameSite；所有写操作验证 CSRF/Origin。统一域名需实测跨网切换及 Cookie 行为。
- 来源/目标区域停用、网关撤销、用户停用、通道停用即时影响后续授权。权限从当前数据库读取，不能仅依赖签发时快照。

## 2. 第一阶段接口

| 方法与路径 | 输入/结果 | 授权与约束 |
|---|---|---|
| GET `/v2/context` | 当前身份、区域、网关显示名、动作能力 | 不返回令牌、证书、内部存储路径 |
| GET `/v2/channels` | 当前来源可发送的目标、策略版本、限制 | 仅返回当前身份有发送授权且启用的通道 |
| POST `/v2/transfers` | `destination_zone_id, filename, size_bytes, purpose`；返回 `{transfer, upload}` | 来源由 Context 固定；服务端选择启用通道及当前不可变策略；本人为接收人 |
| PUT `/v2/uploads/{id}/parts/{number}` | 二进制分片及分片摘要 | 绑定本人、来源区域、传输；限制分片数/大小/总大小；同编号同摘要重试幂等，不同内容 409 |
| GET `/v2/uploads/{id}` | 已完成分片与有效期 | 同上传授权，禁止跨区恢复 |
| POST `/v2/uploads/{id}/complete` | `{"sha256":"完整摘要"}`；总大小绑定创建时声明 | 校验服务端组装摘要、字节数；幂等封存隔离文件；事务写待扫描状态及 Outbox |
| DELETE `/v2/uploads/{id}` | 取消上传 | 同上传授权；已完成则 409 |
| GET `/v2/transfers` | `view=sent/receivable, state, cursor, limit` | 本人记录；sent 仅当前来源；receivable 仅当前目标且已释放、未过期且当前可接收 |
| GET `/v2/transfers/{id}` | 元数据、状态时间线 | 来源本人或目标本人可看授权字段；其他情况 404 |
| GET `/v2/transfers/{id}/content` | 内容与摘要 | 仅本人、当前目标区域、released、未过期、通道和用户仍获授权；文件缺失或完整性失败拒绝 |
| GET `/v2/approvals` | 待审批列表 | 独立审批能力与通道范围；不可从下载权限推导 |
| POST `/v2/approvals/{id}/decision` | `decision, expected_version, comment` | 绑定传输/摘要/目标/策略；禁止本人审批；冲突 409；回调另有认证、防重放契约 |
| POST `/v2/integrations/approval/callback` | signed relay event | 仅受信 relay resolver、原始 body HMAC、时间窗和 nonce 校验；事件绑定内部登记的不可变 request 与当前审批权限；精确重放幂等、冲突 409；不是浏览器审批入口 |

当前 V2 开发适配器提供上述签名回调，但不实现企业系统的审批单提交、mTLS 接线或生产密钥管理。`ApprovalService.register_request()` 仅供已认证的内部提交适配器调用，不能由客户端直接登记信任。未登记请求始终失败关闭。见 [V2_APPROVAL_RELAY.md](V2_APPROVAL_RELAY.md)。

创建传输要求 `Idempotency-Key`，按身份、来源区域、操作作用域唯一，并绑定规范化请求摘要；重复同请求返回原结果，异参 409。分片/完成/审批分别用自然键或版本控制幂等。任何接口都不支持原地修改目标区域。

分页先授权过滤，再以 `(created_at, id)` 稳定排序；默认 50、最大 200。游标绑定视图和过滤条件并进行完整性校验。错误格式 `{error: {code, message}, request_id}`，响应不得包含内部异常、凭据和存储路径。认证失败 401、动作禁止 403、不可见对象 404、版本/状态冲突 409、限制超出 413、请求频率限制 429。

## 3. 数据实体与约束

生产目标 PostgreSQL；先确认运行版本、驱动、迁移工具和 Python 基线，再添加依赖。旧 SQLite 业务表不能仅重命名当作新版数据模型。

| 实体 | 主键/关键字段 | 约束 |
|---|---|---|
| Zone | id, name, enabled | 稳定区域 ID；禁用不删除历史 |
| Gateway | id, zone_id, certificate_identity, enabled | 证书身份唯一；区域外键；证书轮换显式管理 |
| Channel | id, source_zone_id, destination_zone_id, active_policy_id, enabled, revision | 有向区域对唯一；来源不等于目标；活动策略必须属于该通道 |
| PolicyVersion | id, channel_id, version, restrictions, scan_requirements, approval_rule, ttl_seconds | 通道内版本唯一；发布后不可变；历史传输不跟随活动版本更新 |
| ChannelGrant | principal/group, channel_id, action | send/receive/approve/manage 分开；拒绝默认互通；身份组快照需有失效机制 |
| Transfer | id, owner_id, channel_id, source_zone_id, destination_zone_id, policy_id, state, revision, expires_at | 区域和策略与通道一致；接收人第一阶段固定本人；状态更新 CAS |
| Artifact | id, transfer_id, sha256, size, isolation_ref, released_ref | 摘要在服务端完成后固定；对象引用不可被客户端指定；释放副本独立引用 |
| UploadSession | id, transfer_id, owner_id, source_zone_id, expires_at, state | 传输所有者/来源一致；分片唯一 `(upload_id, number)` |
| ScanEvidence | id, artifact_id, sha256, scanner, rule_version, outcome | 绑定内容摘要；必须覆盖策略要求的所有扫描器 |
| Approval | id, transfer_id, sha256, destination_zone_id, policy_id, decision, revision | 每次决策完整绑定；批准不能替代扫描证据 |
| Job / Outbox | id, transfer_id, kind, state, attempts, available_at, lease_until, lease_owner, generation | 业务变化与 Outbox 同事务；重试有界；幂等键唯一；租约 generation 防陈旧执行器提交 |
| AuditEvent | id, request_id, actor, gateway_id, zone_id, transfer_id, action, result, timestamp | 与业务变更同事务；沿用完整性保护与外部锚定；不得记录凭据 |

## 4. 状态与事务

业务状态：`uploading → pending_scan → scanning → pending_approval / pending_release / quarantined`；`pending_approval → pending_release / rejected`；`pending_release → released → expired`。上传取消为 `cancelled`。任务重试是独立 Job 状态，扫描错误、超时和重试中都没有下载资格。

1. 完成上传：先封存隔离文件，事务 CAS 更新 Transfer、创建扫描 Outbox、追加审计。文件成功但事务失败产生可识别孤立文件；恢复按引用清理，不能直接释放。
2. 领取任务：数据库原子 claim（行锁/跳过已锁行），递增 generation，记录 owner 和租约；续租、完成和状态更新都校验 owner、generation、未过期租约。
3. 扫描：在受限 Worker 读取只读隔离对象，校验扫描前后摘要及规则版本；缺少扫描器或未知结果一律不放行。
4. 审批：验证审批来源及防重放；锁定/校验原始摘要、目标、策略版本和当前通道状态；决策与释放 Outbox 同事务。重复回调不重复产生释放任务。
5. 释放：生成不可变候选副本并校验摘要；事务中重新授权、校验扫描/审批证据及 fencing，才将 released_ref 与 released 状态发布。事务失败候选副本不得通过下载路径访问。恢复清理使用明确的引用与宽限期。
6. 紧急停用：与释放提交、下载授权使用同一通道行锁/版本并发规则；停用提交后不得开始新的释放提交或下载响应。已经开始的 HTTP 流无法撤回，是否要求中断在途连接需单独实现并验收。
7. 下载：每次请求（含 Range/续传）重新授权，不提供绕过实时通道检查的长期直链；流开始前校验释放对象身份/完整性。审计记录授权结果及实际传输结果。

## 5. 契约验收门槛

- office/rd/lab 同 AD 用户交叉测试；伪造来源、跨区 Cookie、令牌、分片会话均失败。
- 一个用户无某通道授权不能借另一通道或管理员 UI 获得下载资格。
- 审批重放、摘要/目标/策略替换、扫描证据缺失均失败。
- 通道禁用与释放/下载并发，按事务线性化顺序判定，不出现禁用提交后的新授权。
- 租约过期、旧 Worker 延迟提交、重复 Outbox、存储成功但数据库失败均不能误放行。
- 迁移显式指定实例/方向/区域映射，保留原审计和摘要；核对记录数、内容摘要、权限和状态，试恢复成功后切换。

## 6. 当前已实现的适配范围

`sfss.api_v2.create_app` 接收可信服务端 `resolve_gateway`、PostgresSessions、Repository 以及可选 UploadService。未配置可信 resolver 时返回 503；不会自动信任 `X-SFSS-*` 头。支持新版人类会话的 Bearer 或 Cookie（不可同时携带），不提供真实登录或服务令牌入口。Cookie 写操作要求已允许 Origin 与 `X-SFSS-CSRF: 1`。

- context 返回 `{principal: {id, kind}, zone_id}`；网关展示名称和权限能力字段尚未添加。
- channels 返回 `{channels: [...]}`，每项含 `id, source_zone_id, destination_zone_id, policy_id, max_bytes`。列表同时要求底层所有者具备 send/receive 授权。
- 创建返回 201 与 `{transfer, upload}` 元数据；同键同请求重复返回原对象。JSON 额外字段（包括自报来源）拒绝为 422。
- 可选上传服务提供 GET uploads、PUT parts、POST complete；未配置时返回 503。PUT 在读取内容前校验具体上传授权、准确计划长度、唯一 Content-Length、Content-Type 和摘要头，最大 4 MiB，使用有界临时缓冲及线程池调用同步数据库/存储。
- 完成请求体最多 4096 字节，上传完成只到 pending_scan；幂等重放返回传输当前状态。数据完整性错误 422，存储不可用 503。分片计划与故障契约见 `MULTI_ZONE_FILE_LIFECYCLE.md`。
- 注入 `ReleaseWorker` 调度器及私有 `LocalBlobStore` 后，无审批策略的扫描通过任务可生成独立 released 候选，并在最终授权锁、证据、TTL、候选身份、fencing 和审计检查通过时原子发布。审批必需策略当前拒绝释放。
- 可选 `DownloadService` 提供完整 GET `/v2/transfers/{id}/content`；每次检查当前目标区域本人会话、通道与 receive 权限、释放状态、有效期、历史策略扫描证据和 released 文件完整性。未配置服务为 503，不可见传输为 404；不支持 Range/HEAD。ASGI 响应启动与锁、授权审计边界见 `V2_DOWNLOADS.md`。
- 统一错误结构与服务端 request_id 已实现，`X-Request-ID` 返回关联 ID；创建传输审计使用同一服务端 ID。客户端自报请求 ID 不覆盖该值，幂等重放保留原创建事件的审计关联。

扫描和释放运行时的适配层、无审批策略下载已有真实 PostgreSQL/文件/ASGI 开发测试。扫描回调是受信测试集成，审批运行时未实现；可信接入和登录仍为测试注入，不能据此宣称生产 mTLS 或 AD/OIDC 验收。下载仅支持完整 GET，不支持 Range/HEAD；启动锁和授权审计边界见 `V2_DOWNLOADS.md`。前端、目标环境与部署验收仍未完成。
