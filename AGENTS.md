# SFSS — Agent 工作指南

区域隔离的受控文件摆渡系统。绿区上传 → 隔离存储 → 异步杀毒 → 放行缓冲 → 红区只读下载；外发方向对称。v1 为 SQLite + 标准库 HTTP 单体，V2 为 PostgreSQL + FastAPI 独立栈。

## 命令

```sh
# CI 等价全套检查（提交前必跑）：unittest + 全量 py 编译 + node --check app.js + JS 冒烟
scripts/check.sh

# 起服务（src 布局，包未安装，必须 PYTHONPATH=src）
PYTHONPATH=src SFSS_DATA_DIR=/tmp/sfss-dev python3.14 -m sfss.server --port 8080

# 单个测试
PYTHONPATH=src python3.14 -m unittest tests.test_http.HttpTest.test_web_console_and_local_login

# 首次启动（新 data dir）必须初始化管理员密码，否则一切登录被拒
PYTHONPATH=src python3.14 -m sfss.operations init-admin --data-dir /tmp/sfss-dev
```

- CI 矩阵是 Python 3.12/3.13/3.14；本地开发惯用 `python3.14`。生产模式强制 ≥3.12 且精确补丁版本。
- `SFSS_DATA_DIR` 默认 `./var`。data dir 里 `runtime.lock` 防止双实例；进程被 SIGKILL 后残留锁要手动删，否则报 "SFSS data directory is in use"。
- 服务默认只绑 `127.0.0.1`（`--host` 可改）。后台常驻要用 `setsid ... &`：普通 `nohup ... &` 在宿主 shell 退出后仍会被回收，这是"服务莫名掉了"的常见原因。
- 默认 `SFSS_DEV_USERS=admin:admin` 只种 admin；alice/reader 等测试用户需显式设置环境变量才会（重新）创建。

## 测试

- 全量约 875 项，**skip ~240 是常态**（ClamAV/V2/S3 等可选依赖未安装），只看 FAILED。装了可选依赖的环境里 skip 会明显减少，属正常。
- `db.py` 的 `SCHEMA_VERSION` 改动后，`tests/test_zones.py` 里 `assertEqual(N, store.schema_version())` 要同步加一（`test_operations.py`、`test_console_data.py` 里也写死了这个数）。现在是 16。**结构版本一变，已有部署就不能原地升级到这一代发布包**（`upgrade-release` 会拒绝并说明要走全新部署），所以新增表 / 列要一次攒齐，别为小事升版本。
- 测试各自建临时 data dir，互不干扰，但**不要**在跑测试时占用 8080 或共享 data dir。

## v1 后端（src/sfss/server.py）

- 全部路由在 `make_handler` → `dispatch` 的巨型 if 链里，路径按段列表匹配（如 `path[:3] == ["v1","admin","users"]`）。复杂业务抽成 `Handler` 上的 `_handle_xxx` 独立方法，不要往 dispatch 里堆。
- server.py 顶层导入刻意精简——**没有 `re`**。新 handler 用到 `re` 时先加导入，否则运行时 NameError 变成 500 `{"error":"internal server error"}`。
- 排查 500：查 `audit_events` 表 `action='request.error'` 的 `details` 拿真实异常类型（IntegrityError/ValueError/UnboundLocalError 一目了然）。
- 内容类型判定（`types.py` 的 `detect_content`）只看文件开头 8192 字节；文本判定用增量解码，允许结尾有一个被截断的多字节字符。不要改回整段严格 `decode()`：那样超过 8 KB 的中文 `.txt`、`.csv`、`.json` 约有三分之二被当成二进制，再因扩展名冲突被隔离（`tests/test_service.py` 有直接调用和整条上传流程的用例）。
- **文本的编码先按 UTF-8，其次按 GB18030**（`types.text_encoding`，2026-12-17 起）：Windows 工具导出的文件常是 GBK / GB2312，此前被当成未知二进制而隔离。GB18030 这条路有关卡——严格解码、不含空字节、解出来的“怪字符”（专用区、控制字符）不超过 1%，且汉字与全角符号不少于 2% 或 ASCII 不少于 90%——因为类型未知的文件默认隔离，把二进制误认成文本就等于放行（`tests/test_types.py`）。内置签名永远在文本判定之前。读正文（`structure._text`、`sensitive.scan`）一律用 `types.text_decoder` 按开头的字节判断编码，不要各自写死 UTF-8；判出的编码不落库。
- `store.transaction(stmts)` 每条语句必须是 `(sql, args)` 二元组；**无参数也要传空元组 `()`**，缺了会 ValueError。
- schema 是单常量 `db.py SCHEMA_VERSION`，`Store.initialize()` 幂等迁移且 fail-closed。迁移中途进程被杀可能留下半迁移状态——新增迁移要幂等（v9 的角色补齐就是修这种半迁移）。
- 用户删除有 FK 约束：文件归属改指到占位用户 `system:deleted`（disabled、service 类型）；前端按 `system:` 前缀隐藏该用户。
- **审计日志的筛选、导出与主机操作的记录（2026-12-21）**：`GET /v1/admin/audit` 支持查询串条件（`action` / `actor` / `outcome` / `zone` / `object` 精确匹配，`since` / `until` 纪元秒，`limit` 1 到 1000）和 `format=csv`（同一组条件，上限 `AUDIT_EXPORT_LIMIT` 5 万条，超过返回 413、不悄悄截断；带 BOM，`= + - @` 开头的单元格前加单引号防表格软件当成公式；导出本身记 `audit.export`）。**写进审计的每个动作和场所都要在 `labels.AUDIT_ACTIONS` / `AUDIT_PLACES` 里有名称**：`tests/test_audit_log.py` 按语法树扫全部字面量守着（此前有 13 个漏了，页面上显示的是英文键名）。主机命令 fingerprint （`operations.config_fingerprint`）记 `platform.configuration.resealed`（新指纹、发布编号）——它先以只读方式算指纹、再写审计，审计行不计入指纹；核心启动、停止各记一条 `platform.started` / `platform.stopped`（`record_lifecycle`，在 `main()` 与 `shutdown_handler` 的回调里；写不进去只打日志，不挡启停）。前端 `loadAudit` / `exportAudit`：条件经查询串交给后端，导出不经只处理 JSON 的 `api()`（令牌会话带 Authorization，Cookie 会话靠同源请求），`<a download>` 加 blob 在现有 CSP 下能下载（真实浏览器里验证过）。`loadAdmin` 每次进管理页都会读一次审计接口，所以每次都多一条 `audit.list`（既有行为）。
- **S3 后端的暂存副本（2026-12-19）**：对象存储里的文件要下载或预览时，`payload_file()` 先把整份载荷落到 `uploads/s3-spool/`（按存储路径的摘要命名，浏览器的分段下载复用同一份）。写入先到临时文件再 `os.replace`（别处看到它时一定是完整的），复用时刷新修改时间；`sweep_spool()` 由维护任务每轮调用，删掉超过 `SPOOL_IDLE_SECONDS`（1 小时）没人用的副本。此前只有核心启动时清一次：每下载一次，数据目录里就多一份与原文件同样大的文件，直到下一次重启（生产上一个 114 MB 的安装包就是这样被发现的）。扫描用的副本照旧在扫描结束时 `_discard_spool`。`respond_download` 带 `storage=`：打开暂存副本时恰逢清理（FileNotFoundError）就重新落盘重试一次，仍然打不开才 409。
- **配置待应用的提示条（2026-12-19）**：生产模式下封存配置（传输配置、内容类型白名单、存储后端、扫描器组合……）保存之后数据面被拒绝（503 `production runtime configuration is not in the accepted state`），直到停服 → 重新封存 → 启动。此前只有一个几秒就消失的提示，运维直到用户报告传不了文件才发现还没生效。现在 `service.runtime_acceptance_problems()` 把原因分成四类（`fingerprint`、`scanner_policy` 靠重新封存解决；`secret`、`artifact` 要主机运维排查），`configuration_state()` 连同**本次启动以来**的封存配置修改（审计里 `admin.config.update` / `admin.content_types.update` / `admin.storage_config.update`，按 `started_at` 之后的记）经 `/v1/me` 的 `configuration_state` 下发给平台管理员；前端 `applyConfigurationState` 在管理台顶部显示持续的提示条，文字全部来自 `labels.configuration_state`。`api()` 看到保存接口返回 `restart_required` 就重新读取 `/v1/me`（提示条立即出现，不用逐个改保存处理器），并把那句 503 的英文换成 `user_message`。新增需要停服生效的配置项时，保存接口照常返回 `restart_required: true`、审计用上面三个动作名之一，提示条就会覆盖到；新增一类原因要在 `runtime_acceptance_problems`、`labels.CONFIGURATION_STATE` 和 `applyConfigurationState` 的 `reseal` 判断三处同步。待应用期间 `/v1/me` 和管理接口的读取仍可用（`enforce_runtime_acceptance`），提示条靠的就是这个。
- **存储空间的占用与提醒（2026-12-19）**：算法只有 `service.storage_space()` 一处——占用比例 =（总容量 − 空余）÷（总容量 − 安全余量 `min_free_bytes`），到 100% 时空余正好等于安全余量、上传开始被拒。**不要改成按整块盘算**：安全余量大时（生产是 100 GiB）占满整块盘的一半多上传就已被拒，提醒阈值永远到不了。`storage_status()` 保持原样（上传时每个分片都调它），带比例和阈值的是 `storage_space()`。提醒阈值 `storage_alert_percent` 在 `UNSEALED_KEYS` 里（保存即生效，接口 `PUT /v1/admin/storage-alert`）。提醒的状态不另存：`storage_alert_check`（维护任务每轮最先调用，与两个方向是否启用无关）从审计日志里最近的一条 `storage.alert_*` 事件判断现在处在哪种状态——跨越阈值记 `storage.alert_raised` 并发邮件，持续超阈值每天记 `storage.alert_reminded`，回落记 `storage.alert_cleared`；再次提醒的间隔按事件详情里的 `checked_at` 算（只用传入的时间）。邮件沿用「审批流程」页的邮件服务器（`approval_workflow.definition(...)["email"]`，没启用就不发，原因写进审计详情的 `mail`），发给带邮箱地址的平台管理员；发不出去不抛出。横幅的数据来自 `/v1/me` 的 `storage_alert`（只有平台管理员拿到），指标接口有 `sfss_storage_used_percent` 和 `sfss_storage_alert`。

## 角色与区域（数据驱动，勿写死）

- 角色全部存数据库 `roles` 表（schema v9 种子 8 个默认角色）；`is_system=1` 只有 `admin`，不可删/不可去掉 `*`/不可停用。权限检查统一走 `src/sfss/roles.py` 的 `has_page/can_approve/can_transfer/is_admin`。
- `users.global_admin/approver` 是兼容旧代码的缓存标志，角色更新时后端自动同步；前端以 `/v1/me` 的 `role_permissions` 为准。
- 前端**不得硬编码**角色列表/角色说明/角色下拉选项——一律从 `/v1/admin/roles` 动态渲染（`rolesCache` / `syncRoleOptions`）。
- 区域是数据不是代码：`SFSS_ZONES` 注册表（`id:kind:capability,...`），加区域 = 注册表条目 + 网关容器，零后端改动；非法 spec 启动即 fail-closed。
- **生产模式默认必须启用 ClamAV**（病毒扫描是放行的前提）。管理台能关闭它的唯一前提是部署在应答文件里明确授权（`SFSS_ALLOW_CLAMAV_DISABLE=yes`，属于封存配置）。这条规则只有一处判定：`scanner_policy.required_scanner_errors`——启动校验、`PUT /v1/admin/config`、服务启动读取数据库里的扫描器组合、`sfss-admin preflight` 四处都调用它；改规则只改那里。状态由 `/v1/me` 的 `virus_scanning` 报告；**页面上不显示“病毒扫描已关闭”的提示**（2026-12-10 明确决定去掉，不要加回），管理台「扫描器」页只用 `labels.virus_scanning.scanner_status` 说明病毒库更新不可用。
- **`channel_policies` 表在 v1 只做登记与展示，传输判定不读取它**（「通道策略」页底部的登记表只读，没有“添加规则”）。真正决定一次传输入口与出口的是：区域 registry 的能力、角色能力（`roles.py`）、`network_policy` 的上传来源白名单、`outbound_policy` 和 `system_config`（扫描器组合、保留时间）；「通道策略」页的“当前生效的策略”表由这几项算出来（`renderPolicyRules`），标签不得写死。要让登记的通道规则生效，先设计判定点，不要只在页面上放开“添加规则”。
- **上传来源白名单在 `network_policy` 表**（管理台「系统」→「传输配置」），不计入配置指纹、保存即生效；没有记录时只允许本机回环地址，任何客户端都上传不了。新部署验收前必须先在页面上填它。
- **网络访问白名单在 `system_config.access_policy`**（`src/sfss/access_policy.py`），共五个名单，随表计入配置指纹：管理来源网段、统一入口导向绿区 / 红区的来源网段，以及绿区门户、红区门户各自**允许访问的来源网段**。**“导向”与“能打开”是两回事**：导向名单只决定访客打开统一入口地址时被 302 送到哪个门户，不限制直接打开门户地址；门户名单（空 = 不限制）由区域网关执行——`manage.py` 的 `render()` 把 `allow …; deny all;` 放进绿区、红区网关 `listen` 之后（server 级，被没有自带规则的 location 继承；心跳 location 用自己的规则），服务器自己的地址（`BIND_ADDRESS`、网桥网关、`127.0.0.1`）始终放行，供健康检查、`verify`、`status` 使用。网页只读（`GET /v1/admin/access-policy`，**没有写入接口**；卡片各行的名称在 `labels.access_policy`，页面不写死）；只能在主机上以 root 经 `stack.sh set-access-policy` → `sfss-admin set-access-policy` 写入，每次写入进审计日志，核心运行时拒绝写入。五个名单可以分别改，`--add-…` / `--remove-…` 增量写法在 `stack.py` 里折算成完整名单再交给 `manage.py`（所有校验都在停服之前）。部署工具渲染网关与核心配置时以数据库记录为准（`manage.py` 的 `render()` 开头把记录叠加到应答值上），核心启动时读一次；生产预检要求记录存在且与渲染值一致。没有记录（开发、测试）时管理来源回落到 `SFSS_ADMIN_SOURCE_CIDRS`，门户不限制。应答文件里的这几项只是全新部署的初始值。

## 平台内审批流程（外发，v1）

- 外发审批的提供者有三种：`local`（生产禁用）、`wecom`、`workflow`（平台内逐级审批，不依赖企业微信）。流程在管理台「系统」→「审批流程」页配置，存 `approval_workflows` / `approval_levels` / `approval_level_approvers`；每份申请在**发起时保存流程快照**（`approval_requests.snapshot`），之后改流程不影响在途申请。
- 审批人是**域用户**，在可以作为审批入口的区域门户（只有外发文件落地的那一侧，默认绿区，见下一条）的「文件传输」→「待我审批」里处理（`GET /v1/approvals/pending`、`POST /v1/outbound/<id>/decision`）。这两个路径已加进 `deploy/nginx/{red,green}-outbound.conf`、`red.conf`、`green.conf` 和双向单核包 `deploy/docker-unified/templates/routes/data-{upload,download}.conf` 的白名单，纯入站包的 `*-inbound.conf` 不放行（入站部署没有外发）。决定路由因此不再只限管理面：**处理器按提供者区分**，`local` / `wecom` 的决定经区域网关来的一律 403。
- **审批入口：只有外发文件落地的那一侧可以处理审批**（`approval_workflow.portals`，2026-12-17 定）：哪些区域门户可以读待办、看证据、做审批决定。入口随区域注册表走，不写死名单（管理台还能在运行时增删区域）：具备 `outbound_download` 的数据区（默认绿区）是入口，默认开着，平台管理员可以在「审批流程」页关掉或重新打开；其余的数据区（默认红区，提交外发的一侧）**永远不是入口**，没有开关——在不可信的一侧做审批，等于把放行权交给申请方。设置存 `system_config.approval_portals`（`UNSEALED_KEYS`：保存即生效、不停机、对进行中的申请同样生效），随流程定义在**同一次带审计的事务**里写入，开关进 `admin.approval_workflow.update` 的审计详情。接口下发两份名单：`portals`（可以有开关的门户及当前值）和 `portals_closed`（永远不行的门户，页面显示为置灰的“不允许”，没有开关）。判定只有 `portal_allowed()` 一处：`require_approval_portal()`（待办、证据、决定三条路由，拒绝即 `request.denied` 审计）和 `/v1/me` 的 `approval_approver` 都经过它；管理面、连接器回传、不经网关的开发模式不是区域门户，不受限。启用的流程至少要有一个入口（落地侧的门户，或企业微信 / 飞书通知），所以没有即时通讯时落地侧的门户关不掉。提交里没有 `portals` 时保持现有设置；带了提交侧的门户会被拒绝并写明原因。网关模板保持两个门户都放行审批路径。冒烟 `flow.py` 在下载门户审批并断言提交门户被拒；改规则要同步它和 `tests/test_approval_workflow.py`、`tests/test_approval_connector.py`。
- 规则全部由核心判定：只有当前级别的审批人能处理；**申请人不能审批自己的申请**（发起时把申请人从各级名单里去掉；某一级因此空了，这份申请直接隔离并写明原因）；同一人不能出现在两个级别；服务账号不能作为审批人。改这几处判定时同步 `tests/test_approval_workflow.py`。
- 通知只是辅助，失败不影响审批：站内待办 + 三条渠道（邮件、企业微信、飞书）。队列在 `approval_notifications`，由 `approval_notify.flush` 按退避重试、最多六次，原因留在记录里并显示在「审批流程」页“未送到的通知”。每条通知只走一条渠道：账号指定了“审批通知方式”就用它，否则按 企业微信 → 飞书 → 邮件 挑第一个已启用且有地址的。通知内容由 `approval_notice.build` 统一生成；邮件由核心自己发（`notify_email`），SMTP 口令只在主机私有文件 `SFSS_SMTP_PASSWORD_FILE`（生产用 `stack.sh smtp-password` 设置，不计入配置封存，不用重启）。收件地址以账号**发送时**的邮箱为准。
- 「通道策略」页的审批方式下拉框、名称与顺序来自 `/v1/admin/effective-policy` 的 `approval_providers` / `approval_provider_order`；审批方式指向没启用的流程时，后端在 `directions.outbound.approval.workflow.ready` 里如实报告，这种申请会被隔离。
- 管理接口（流程定义、全部申请）**只接受平台管理员**，没有放宽角色种子；`pageVisible("approval-flow")` 与此一致。
- **审批级别名称是管理台维护的一份列表**（`approval_level_names` 表），各级别从下拉框里选，不再手写；账号的审批通知资料（企业微信 / 飞书账号标识、偏好的渠道）在 `users` 表的三列里。
- **敏感内容检查只报结果**（`src/sfss/sensitive.py`，2026-12-17）：审批通知和门户证据里的“敏感内容”一行——对文本类文件跑内置规则（私钥、云端密钥、口令令牌、身份证号、手机号、邮箱、内网地址、密级标识）和管理员维护的关键词，输出**类别、次数、行号**，命中的文字任何情况下不输出。理由同上：通知经飞书 / 企业微信发到控制不了的系统，内容一发出去就收不回来，看开头几行也判断不了违规。关键词表存 `system_config.sensitive_keywords`，经 `GET/PUT /v1/admin/sensitive-keywords` 读写（仅平台管理员），**不计入配置指纹**——`Settings.sealed_configuration()` 是计算指纹的唯一入口，`UNSEALED_KEYS` 里列出不封存的键；新增这类“保存即生效”的键只改那里。关键词只按字面匹配：两端是英文字母或数字时要求整词（`orion-7` 不命中 `orion-70`）。只检查文件开头 8 MiB，超过时如实写明。文本的“性质”（按扩展名是哪种源码、像日志 / 程序 / 文档、重复行占比、超长编码串、解码问题）在 `structure._text`。
- **通知里只有文件的“形状”**：申请编号（`approval_workflow.reference_code`，由 UUID 与创建时间推导，不新增存储）、文件的 SHA-256（`approval_notice.build`，2026-12-17 起带上，没有或不像摘要的值不写）、文件类型、结构摘要（`structure.py`：GDS/FPGA 元数据、PDF 页数与加密/嵌入文件/脚本、ZIP 条目与宏/可执行文件、图片尺寸、文本行列与 JSON/CSV 结构）。任何情况下不输出正文、单元格或十六进制转储，读取有上限，解析失败只报类型。`outbound_preview`（管理台的证据预览）与它共用 GDSII / FPGA 的头部解析。待办的证据对话框按需取 `GET /v1/approvals/pending/<id>/evidence`——要读隔离区文件，所以不放进待办列表（`pending_for` 在每次 `/v1/me` 里都会被调用）。
- **企业微信 / 飞书经审批连接器投递**（`deploy/approval-connector/`，协议见 `docs/APPROVAL_CONNECTOR.md`）：连接器部署在出网区，只主动外连 IM 平台、不监听公网端口（处理页监听可选），与核心之间沿用 `SFSS_APPROVAL_RELAY_*` 的 mTLS + HMAC，不新增环境变量。带决定的通知有一次性令牌（记在通知行上，**不进审计日志**，不出现在任何卡片或消息上）；`POST /v1/integrations/approval-connector/callback` 只在申请仍停在令牌对应的那一级时有效，其余判定与门户里审批完全相同——连接器说“是谁点的”不算数。IM 账号怎么对上人（2026-12-17 定）：**飞书按账号邮箱定位**——核心把飞书通知按 `users.email` 发出（`receive_id_type=email`，真实租户上验证过），不签发绑定码；账号上已有的 `feishu_userid`（旧数据的绑定，或管理员手工填的）优先于邮箱。**企业微信**没有按邮箱找人的接口，仍靠一次性绑定码（管理员在用户管理的“通知”里生成，本人向机器人发“绑定 <码>”；`approval_workflow.BINDING_CHANNELS` 只有企业微信，对飞书签发绑定码或回传飞书绑定都是 400，连接器对飞书用户的“绑定 <码>”直接回复不需要绑定）。启用即时通讯通知或处理页地址前，核心要求连接器链路配齐；链路后来配坏时不挡住流程的其它修改。
- 连接器的 IM 细节来自企业微信 / 飞书的开放文档。**飞书部分 2026-12-17 在真实租户上联调通过**（自建应用、长连接、lark-oapi 1.9.0）：卡片批准、卡片驳回加单聊回复原因、两级流程里飞书批准后转门户、按邮箱投递、结果通知都走通了；踩过的坑记在 `deploy/approval-connector/README.md`（SDK 调用处理器只传一个参数，写成两个则点按钮报 200671；单聊消息要开通 `im:message.p2p_msg:readonly`，事件“任一权限即可添加”所以很容易漏；SDK 把带会话凭据的连接地址打进日志，连接器做了脱敏）。**企业微信没有在真实租户上验证过**，它的绑定码整条路径也没有实际走过；只能部署一个实例。测试里企业微信用脚本化的假连接、飞书用假的 SDK 对象，装了 lark-oapi 时另有两条用真实 SDK 的分发器核对参数个数、字段取值与应答类型（`tests/test_approval_connector_kit.py`，没装则跳过——**连接器镜像锁定 `lark-oapi==1.9.0`，改飞书渠道的代码前先在装了它的环境里跑一遍**），核心与连接器逻辑在一起的端到端在 `tests/test_approval_connector.py`。
- `notify_email._tls_context` 曾有一个只在第二封邮件才触发的缺陷（单测把 `send` 整个替换掉，所以一直没发现）：现在 `tests/test_notify_email.py` 对着进程内的 SMTP 服务器真实握手连发两封。改邮件发送时别只靠替换 `send` 的用例。

## 前端（src/sfss/web/）

- CSP 是 `style-src 'self'` + `script-src 'self'`：**禁止内联 style、内联 script、onclick**。样式用 `styles.css` 类，事件用 `addEventListener`（统一可选链 `?.`），DOM 查询用 `$()`。
- 整个控制台是单文件 `app.js`（约 1200+ 行压缩风格），改完必跑 `node --check src/sfss/web/app.js`（CI 里有）。
- 后端布尔字段以 SQLite 整数返回（0/1）。前端判断必须 `x === 1 || x === true`，写 `x !== false` 会把 `0` 当真——已经踩过一次（管理员看到文件传输导航）。
- 用户/角色管理的表单是统一 slide-in 抽屉（`#user-form`、`#role-form`），列表行按钮 `openDrawer(id)` 打开；新增和编辑共用同一抽屉。
- 用户列表里的“通知”按钮打开账号的审批通知设置对话框（`openUserNotifyDialog`）：邮箱（飞书通知按它定位，那一行的文字随输入实时更新）、审批通知方式（选项来自 `labels.notify_channels`）、企业微信绑定码（`POST /v1/admin/users/<name>/im-binding`）。飞书一行没有绑定码：显示“飞书：按邮箱 … 定位”；账号上有直接指定的飞书账号（`feishu_userid`）时如实显示并提供“清除”（按钮只在有旧绑定时显示，清除后改按邮箱定位）。
- 审批相关的全部文字（状态、决定、通知类型、投递状态、加密方式、通知渠道）同样来自 `labels`（`approval_states` / `approval_decisions` / `approval_notices` / `approval_delivery` / `smtp_security`）。审批人是**身份不是角色**：`/v1/me` 的 `approval_approver` 决定「待我审批」页与导航徽标是否出现。审批代码集中在 `app.js` **文件末尾**的“审批”一节：`tests/test_web_admin.js` 按注释标记切片执行代码，新代码块不要插进「区域总览」到「管理员数据加载」之间，否则会被卷进那个切片；被 `renderPolicyRules` 调用的辅助函数要写成单行（那个测试按行加载它们）。「提交外发」表单沿用同一张表单做“修改后重新提交”：进入该状态时标题、按钮、表单内的驳回原因和预填的用途都要变（`startResubmit` / `cancelResubmit`），并滚到顶栏下方——2026-12 之前只在表单外留一行提示，表单和新建申请时一模一样，在真实浏览器里看不出该在哪里操作。`tests/test_web_admin.js` 审批一节的假 DOM 节点只有 `focus()` 等少数方法，没有 `scrollIntoView`、`classList`：脚本里用可选调用（`?.scrollIntoView?.()`）并直接改 `className`，否则行为测试里是 TypeError。
- **存储管理页的“存储空间”卡片与提醒横幅（2026-12-19）**：`renderStorageSpace` 渲染 `/v1/admin/storage-config` 的 `space`，`applyStorageAlert`（单行，在「区域目录与显示文字」一节里，`applyServerDirectory` 调它）按 `/v1/me` 的 `storage_alert` 开关管理台顶部的横幅，仪表盘加载时再刷一次，`logout()` 里收起。进度条的宽度经元素的 `style` 属性设置——CSP 禁的是页面里的内联 `style` **属性**，`index.html` 里不能写，脚本里改 `el.style` 可以。颜色只用 `--xt-*` 令牌，没有警告色令牌就用 error。
- **真实浏览器里验证页面**：本机没有 playwright 包，但 `~/.cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell` 可以直接用调试协议驱动（标准库实现一个 WebSocket 客户端即可：登录后往 `sessionStorage` 写令牌再刷新）。它缺 `libasound.so.2`：`apt-get download libasound2t64` 后 `dpkg -x` 解到本地目录，用 `LD_LIBRARY_PATH` 指过去，不动系统。要看“超过阈值”这类本机数据造不出来的状态，用 `Page.addScriptToEvaluateOnNewDocument` 在页面脚本之前改写 `fetch` 的返回值，页面走的仍是真实流程。假 DOM 的行为测试查不出布局、颜色和 CSP 问题，改页面后值得这样看一眼（截图可以用 read 工具看）。
- **SSO 部署（`auth_backend=oidc`）的账号规则**：人员账号一律经企业 SSO 登录；登录框只留给持有本地口令的本机管理员 `admin`。`POST /v1/auth/login` 对没有本地口令的账号返回 403 `sso_required` 且不校验口令；网页不提供、后端也拒绝创建本地账号和设置口令，管理员不能在网页上被停用、降级或删除。**域用户不能成为平台管理员**：`SFSS_BOOTSTRAP_ADMINS` 留空（生产包的默认）时没有账号会被自动提升，网页上把域用户改成 `admin` 角色或勾选管理员标志也会被拒绝（`_may_hold_administrator_role`）；只有主机上用 `stack.sh admin-password` 创建的本地账号、或应答文件里明确列出的引导账号可以是管理员。`revoke-local-password` 撤销本地口令。
- 登录页在 SSO 可用时默认只引导 SSO：账号口令框 `#local-login` 隐藏，且**只在管理台入口**经 `#sso-switch-local` 手动切换（绿区、红区不显示切换开关，管理员不在用户门户上输入口令）；后端对管理台入口之外的账号口令登录返回 403 `admin_entrance_only`。管理台按 `/v1/me` 的 `auth_backend` 决定是否显示口令相关操作。
- **新增静态资源要同步放行网关白名单**：核心提供的文件还须写进 `deploy/nginx/*` 各网关模板的 location 正则，否则请求在网关就被 404（`theme-init.js`、`assets/*` 的 logo 曾因此显示不出来）。
- **`app.js` 引用的元素必须在 `index.html` 里有对应标记**：2026-11 的导航改版删掉了三块表单/容器而脚本还在——上传来源白名单 `#network-policy-form`（`#inbound-cidrs` / `#outbound-cidrs`，在「传输配置」页内）、外发通道规则 `#outbound-policy-form` 和生效策略表 `#policy-rules-rows`（后两者在「通道策略」页内），结果没有任何页面能设置允许上传的网段。`tests/test_web_admin.js` 末尾的结构守卫按 id 全量比对脚本与页面，改导航或合并页面时保持它通过；新增可选元素要写进允许名单并注明原因。
- **前端不写死任何数据或显示文字**：区域清单与健康状态、通道、门户标题、状态名、能力名、审计动作名、扫描器名、页面名全部来自接口——`/v1/me` 的 `zones`、`labels`、`portal_titles`，`/v1/admin/effective-policy`（后端按数据库算出的通道策略），登录前经公开的 `/health` 拿所在门户的标题。词汇的唯一来源是 `src/sfss/labels.py`：新增审计动作、状态、页面或扫描器时同步补名称，否则界面显示英文键名。**接口的 JSON 按键名排序输出**，需要顺序的内容必须用列表下发（如 `labels.object_state_order`）。区域的显示名在「区域管理」里改，存 `zone_display_names` 表（不计入配置指纹）。网关心跳经 `GET /v1/gateway/heartbeat` 记录，健康状态以此为准；开发模式没有网关，显示“不适用”。
- **审批流程页的布局**（2026-12-17）：一张表单（`#approval-flow-form.config-stack`）分两张卡片——“外发审批流程”与“审批入口与通知渠道”，卡片里按组分区（`.config-group`：h4 标题 + `role="group"` + `aria-labelledby`，页头 h1 → 卡片 h3 → 组 h4）；“保存流程”和保存结果在随页面滚动的操作条上（`.config-actions`），整页只有这一个“保存流程”，没保存成时原因用错误色显示在按钮旁；操作条左侧没保存过时是一句说明（带 `is-hint`，手机宽度下不显示，免得挡住内容；脚本在开始保存时把这个类去掉）；邮件服务器的各项只在勾选“邮件通知”时显示（`syncApprovalEmailFields`，填过的值仍随表单提交）。元素 id 不变，脚本和 `tests/test_web_admin.js` 都按 id 取；结构（两张卡片、四个组、操作条）由测试里的断言守着。

## 部署模式与 V2

- `SFSS_DEPLOYMENT_MODE`：`combined`（开发默认）/ `inbound` / `outbound` / `bidirectional`。生产模式有一组 fail-closed 校验（拒绝 combined、拒绝另一方向的历史数据、令牌 TTL 上限等），改动 settings/policy 相关代码时留意 `create_runtime` 的启动校验。
- V2 多区域栈（`api_v2.py`、`pg_*.py`、`v2_*.py`）是 FastAPI + PostgreSQL，依赖 extra `sfss[v2]`，与 v1 SQLite 代码路径完全独立；大部分相关测试在无 psycopg 环境下 skip。
- 生产部署包在 `deploy/docker-production-inbound/`（两系统隔离拓扑）与 `deploy/docker-unified/`（2026-11 的单核双向**原型**，没有生产工具链；双向的生产路径是生产部署包的 `SFSS_DEPLOYMENT_MODE=bidirectional`，见「部署物料」）；合并两库用 `scripts/unify_merge.py`（先 `--dry-run`）。

## 部署物料（deploy/）

- 三个独立部署包：`deploy/docker-production-inbound/`（SFSS，**入站、出站与双向共用**，方向写在应答文件的 `SFSS_DEPLOYMENT_MODE` 里：`inbound`（缺省）、`outbound`、`bidirectional`）、`deploy/keycloak-standalone/`（身份服务）、`deploy/approval-connector/`（审批连接器，只出网）。应答样例有入站、出站（`answers.outbound.env.example`）、双向（`answers.bidirectional.env.example`）三份；随方向变化的一切命名收在 `manage.py` 的 `direction_profile` 一处，不要在别处再写死 `sfss-inbound` / `blue-in-sfss` 之类。接审批连接器时应答里给三个 PEM 的主机路径与连接器地址，PEM 被放进秘密目录（核心本来就只读挂载它）。Docker 冒烟按方向运行：`smoke.sh --direction outbound` / `bidirectional` 用同一组阶段跑出站、双向部署，随方向变化的命名只在 `smoke-test/direction.py` 一处（阶段脚本里不要再写死 `-in.` / `blue-in` / `sfss-inbound`，`tests/test_docker_production.py` 有静态检查）；出站冒烟 2026-12-15 首次在真实 Docker 上跑通（123 项）。`compose.yaml` 是静态文件，单元测试用假数据比对挂载、不用真解析器读它：里面的变量必须写成 `${变量:-入站的值}`（缺省值与 `direction_profile("inbound")` 一致，有静态检查钉着），行内序列 `[ ... ]` 里的变量必须加引号；改完除了 `tests/test_docker_production.py`，还要跑 `docker compose config` 或冒烟——2026-12-15 两处错误（没加引号、套接字目录的缺省值写成数据目录）就是这样漏到冒烟的 `initialize` 才暴露的。本机缺冒烟默认的基础镜像时，用 `--python-image` / `--nginx-image` / `--clamav-image` 指定已有的同款镜像，不要临时去拉。运行时互不依赖，只通过标准 OIDC 对接；共用 `deploy/deploy_common.py`。入站交付必须带完整版本源码；目标机免构建交付另带预构建镜像与经批准的锁摘要，见 `deploy/docker-production-inbound/RELEASE-HANDOFF.md`。
- Keycloak **不在** SFSS 部署里运行，不要把它加回 `compose.yaml`（`tests/test_docker_production.py` 有守护测试）。SFSS 只需要 issuer、客户端 ID、回调地址、客户端密钥文件和企业 CA 信任包。
- 入口是 `stack.sh` / `keycloak.sh`，形式都是 `--env <应答文件> <命令>`；逐参数说明在 `answers.production.env.example` / `keycloak.env.example`，流程在 `PRODUCTION-DEPLOY.md` / `keycloak-standalone/README.md`。
- **原地更换发布包**：`stack.sh upgrade-release --image-lock <新发布包的 images.lock.json> --expected-sha256 <摘要>`（仅 root）。只换核心与更新器镜像；基础镜像、`compose.yaml` 或数据库结构版本有任何不同就拒绝，并把全部原因一次列出（这类发布包走全新部署）。判定只在 `manage.py` 的 `upgrade_release`，顺序是：核对 → 停机备份 → 配置快照（`state/changes/upgrade-<id>/`）→ 换镜像锁并改写应答文件里的 `SFSS_RELEASE_ID`（只改这一行）→ 重新渲染（访问白名单仍以数据库记录为准）→ 重新封存 → 审计 → 预检。必须从**新发布包自己的工具目录**执行（源码摘要要与新锁一致），升级之后的操作也都用它的工具目录。新版本没有通过验证时 `rollback-release` 用快照恢复并重启上一个发布包；`manage.sh upgrade-release` 自己失败时 `stack.py` 同样把上一个发布包启动回来，不让服务停在停止状态。审计动作 `platform.release.upgraded` / `platform.release.rolled_back` 的名称在 `labels.py`。注意：发布包的“源码摘要”（`build_source_sha256()`）只覆盖 `src/` 与几个 Dockerfile，**不含部署工具自身**——只改了 `manage.py` / `stack.py` 的两个发布包摘要相同、镜像内容也可能相同，`upgrade_release` 里“不是用新发布包的源码做的”那一句核对因此管不到工具代码。服务器上的暂存目录 `/opt/sfss-release.new` 必须每次清掉重新解包，否则会沿用上一次暂存的工具（2026-12-22：带缺陷的 `REL-2026.12.21-02` 的工具目录就是这样留在服务器上的）。
- **改过白名单之后的原地升级**（2026-12-21）：`render()` 把数据库里的白名单记录叠加到应答值上，但**只在渲染期间**——渲染结束就把 `self.values` 恢复成应答文件的值（`RECORDED_POLICY_KEYS`），因为 `lock()` 用 `self.values` 核对 compose.env（`compose_env_matches`：compose.env 必须恰好是“应答值 + 镜像锁”）。此前记录留在 `self.values` 里，同一进程里渲染之后再 `lock()`（原地升级的 `fingerprint()`、首次启用对象存储）就报 `compose.env differs from the reviewed answers and immutable image lock`：只要有人在主机上改过门户或导向名单（这几个不是 `SFSS_` 键，会进 compose.env；只改管理台名单碰不到），之后的每次原地升级都被回退。12-19 之前没人改过名单，冒烟也只改管理台名单，所以一直没暴露；生产上改了五个名单之后升级失败。现在冒烟的 `release_upgrade.py` 在升级前同时改下载门户的名单并保持到升级之后，结束时一并复原。
- **manage.sh 的原因在标准输出的最后一行 JSON 里，compose 的进度行（`Container … Creating`）在标准错误上且恰好排在最后**：`Stack.manage()` 经 `deploy_common.explained()` 把原因放在报错的最前面，`sh()` 经 `failure_lines()` 去掉进度行。别改回“两个流首尾相接再取最后几行”——上面那次失败屏幕上只剩六行 `Container … Creating / Created`，原因要对着数据副本一步步复现才找回来。查一次性命令为什么失败时，把副本放在数据盘上（`/tmp` 是内存盘，预检的存储空间检查会失败，那是副本的位置造成的假象）。
- 应答文件是字面量 KEY=value：值里不能有 `$`、反引号、引号。口令、私钥、客户端密钥只放私有文件（0600），应答里只写路径。
- `stack.sh smtp-password` 设置审批邮件的 SMTP 口令：终端输入两遍，只经标准输入交给 `manage.sh`，由一次性容器以服务账号原子写入秘密目录。`secrets/smtp-password` **不计入配置封存**（换口令不必 `fingerprint`，封存记录里也不留口令哈希），但属主与权限检查照样适用。
- **双向部署（一个核心承载两个方向，2026-12-17 起）**：方向是 `manage.py` `direction_profile` 的第三个取值 `bidirectional`（简写 `bi`）。容器内的数据、套接字、秘密目录**不带方向后缀**（`/srv/sfss`、`/run/sfss`、`/run/credentials/sfss`——核心要求套接字直接位于 `/run/sfss`），`core-entrypoint.py` 按同一约定取目录（有用例钉住两处一致）。应答文件必须写 `SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN=yes`：放弃双系统故障域隔离必须是一个显式的、被封存的决定，`render()` 没见到就拒绝。网关模板 `*-bidirectional.conf` 与 `sfss-bi-*-proxy.inc` 是入站与出站两套的**并集**，`test_bidirectional_gateway_templates_are_exactly_the_union_of_both_directions` 按 location 行守着——任一方向改了路由必须同步双向模板。`verify` 的路由隔离按方向分两种写法（单向 3 项、双向 8 项；探测要用网关方法门允许 GET 的路径，否则拿到的是网关的 403 而不是核心的 401），有单元测试。连接器链路出站与双向可接，入站不行。冒烟里“一条链路”就是一个方向的传输从头到尾（`smoke-test/direction.py` 的 `legs()`）：单向部署一条、双向两条，各阶段对每条链路各跑一遍；阶段脚本里不要直接用部署方向档案上的上传区 / 下载区（双向那里是 None），用当前链路的；在逐条链路循环之外做的事（如 `approval_configuration`）要显式取外发那条链路。Python 3.12 起的一个词法坑：单引号 f-string 的替换字段里用了双引号（`f'{x["k"]}'`）时，字面部分不能再出现双引号，否则报 `unterminated f-string literal`（CI 矩阵 3.12 / 3.13 / 3.14 都会这样）。
- **`stack.sh` 子命令的帮助**（2026-12-21）：选项多的命令要让运维在服务器的小窗口里看得全。`set-access-policy` 的做法是范本：自定义一行 `usage`（argparse 默认会把十几个选项全排进用法里）、说明用中文短句并手动在 80 列内折行、示例紧跟说明放在选项前面（最要紧的先看到）、选项按名单用 `add_argument_group` 分组并让说明和选项名同行（`AccessPolicyHelpFormatter`，说明从第 36 列开始，80 列的终端里每条说明不能超过 21 个汉字）。分组标题和选项名从 `ACCESS_LISTS` 生成；示例里出现的选项必须真实存在、80 列终端里没有一行出界，由 `tests/test_deploy_kits.py` 守着。主解析器的 `prog` 是 `stack.sh`（运维实际敲的就是它）。新增或改动选项时同步改帮助里的示例。
- **在服务器上执行的部署脚本**（不进仓库；每个发布编号的脚本和日志都留在服务器的 `/root/sfss-deploy-logs/`）：内嵌的 Python 段除了编译，还要在本机用真实输入逐段执行——起一个本机核心生成临时开发库（用完停掉、删 `runtime.lock`），应答文件按应答样例造——只做语法检查时，2026-12-17 的双向切换里准备脚本跑了三次（字符串当 `Path` 用、文件名前后不一致），事后核查脚本空跑一次（`set -u` 下引用了没定义的变量，`bash -n` 查不出）。长脚本用独立会话在服务器上跑（`setsid … > 日志 &`），再用一条等待命令取回日志，ssh 断了也不打断它。`pkill -f` 的模式会匹配到正在执行它的那条命令行、把自己杀掉，模式要写成不会自匹配的形式（如 `sfss[.]server`）。
- 改了部署包后必跑：`tests/test_docker_production.py` 与 `tests/test_deploy_kits.py`（都不需要 Docker），以及真实 Docker 的 `smoke.sh --offline-images`（约 11 到 15 分钟，取决于机器负载；其中原地升级一段 4 到 7 分半钟；出站的改动另跑 `--direction outbound`；**改了各方向共用的东西（阶段脚本、网关模板、部署包代码）三个方向都要跑**，双向 2026-12-17 首次跑通 151 项）。不需要验证单点登录时加 `--skip-identity`（跳过一次性 Keycloak 与登录流程，也约 11 分钟：病毒扫描开关一段要改应答文件，并经历四次停机、重新封存、启动；原地升级一段再停机、启动三次）。冒烟脚本不会被单元测试导入执行，未定义的名字只能靠 `tests/test_deploy_kits.py` 的静态检查和冒烟本身发现；静态检查查不出内层函数覆盖外层同名变量（`scanner_policy.py` 曾因 `config` 覆盖了配置目录路径而失败），所以冒烟脚本检查失败时的报错要带上实际观测值。单元测试里把一整条外部命令替换掉的用例证明不了命令本身：`image_schema_version` 曾导入一个并不存在的模块级名字（`SCHEMA_VERSION` 是 `Store` 的类属性），单元测试全过，真实镜像上每次升级都失败，是冒烟发现的；现在的用例会在真实源码上执行这条表达式。本机 `/tmp` 是内存盘而内存只有约 8 GB 时，冒烟的夹具要放到磁盘上（`TMPDIR=~/sfss-smoke-tmp ./smoke.sh …`）：原地升级一段要往夹具里写两个约 680 MB 的测试发布包，2026-12-16 那次入站冒烟就卡在这一段。Docker Desktop 重启后，它在 WSL 发行版里的集成不一定回来（设置被重置时更是如此）：`docker version` 有客户端版本却连不上 `/var/run/docker.sock` 就是这个，需要人在 Settings → Resources → WSL Integration 里重新打开并 Apply & restart，这一步做不了就只能等。`release_upgrade.py` 排在最后：它把运行中的核心换成冒烟自己从本源码造的发布包，之后的操作都得用新发布包自己的工具目录，所以没有步骤排在它后面，夹具最后运行的是那个 QA 发布包（`--keep` 的提示里写着工具目录的位置）。它之前的 `scanner_policy.py` 会改应答文件和访问白名单，结束时复原。`--keep` 保留的实例要能在浏览器里经宿主机发布端口登录：夹具的身份服务客户端同时登记容器端口 8443 和发布端口的回调地址（核心按浏览器带来的地址生成回调；只登记 8443 时经发布端口登录被 Keycloak 拒绝 `Invalid parameter: redirect_uri`，`flow.py` 有一条检查守着）。应急登录只接受本机管理员 `admin`，口令在夹具的 `qa-admin-password`（文件名有歧义：它不是 `qa-admin` 的口令）。命令超时时脚本要保留已输出的内容（`subprocess.TimeoutExpired` 带的输出是字节）：一次冒烟曾在 `release_upgrade.py` 最后一步的 `preflight` 上卡满 900 秒，当时输出被丢掉，事后无法判断卡在哪；同一步在同一夹具上重跑 16 秒通过，原因未查明。`/tmp` 是内存盘：机器重启会清掉夹具目录和保留的实例，清理不了的就按项目名删掉残留的容器、网络和镜像标签。
- **门户页面在各门户自己域名加端口的根路径上**（`https://public…:端口`、`ic…`、`admin…`），不再带 `/green`、`/red`、`/admin` 这样的路径，不要加回去。每个区域网关模板（`deploy/nginx/*-inbound.conf`、`*-outbound.conf`、`*-bidirectional.conf`、`green|red|admin.conf`、`blue-admin-inbound.conf`，以及单核包的 `deploy/docker-unified/templates/routes/*.conf`）都有一行 `location = /`；新增网关模板也要放行根路径。前端 `app.js` 的 `portal` 先取页面里的 `<meta name="sfss-portal">`——核心下发 `GET /` 时按可信网关的区域身份填写（数据区按 `X-SFSS-Zone`，管理区按 `X-SFSS-Gateway-Role`），标记为空才按路径判断。只有不经网关的本机开发模式（`SFSS_REQUIRE_TRUSTED_PROXY=false`）还按 `/green`、`/red`、`/admin` 区分门户，带网关时核心对这些路径返回 404；登录成功后的跳转同理（带网关回根路径）。管理台网关的根路径属于管理面，受管理来源网段限制。
- **区域网关的入口是 `gateway-entrypoint.sh`（nginx + 每 30 秒一次的心跳）**，蓝区入口和统一入口仍是纯 nginx。心跳从容器内部访问
  自己的 `/__heartbeat`，网关以 mTLS 身份经蓝区转给核心的 `GET /v1/gateway/heartbeat`；间隔必须与核心的
  `SFSSService.GATEWAY_HEARTBEAT_SECONDS` 一致。管理区网关不带区域标识，身份在网关角色里。脚本由 `render()` 放进配置目录并计入封存。
- `manage.py` 的辅助脚本是字符串、交给一次性容器执行：语法错误只会在部署时暴露，所以新增脚本要用 `script` 开头的变量名（`test_embedded_helper_scripts_are_valid_python` 只编译这些）。
- 容器属主：核心/网关 UID 10001，Keycloak UID 1000。宿主侧不可读的目录（secrets、`state/tls` 里的私钥）只能经一次性特权容器查看或修改，不要在宿主上直接 chmod“修复”。
- 冒烟夹具的测试证书只有两天有效：保留的实例过期后入口全断，而容器健康检查仍然全绿。

## 关键文件

| 文件 | 内容 |
|---|---|
| `src/sfss/server.py` | v1 全部 HTTP 路由 + Handler（约 2200 行） |
| `src/sfss/db.py` | schema 定义与迁移（`SCHEMA_VERSION`） |
| `src/sfss/roles.py` | 角色表读写与权限判定 |
| `src/sfss/approval_workflow.py` / `approval_notify.py` / `notify_email.py` | 平台内审批流程（定义、快照、逐级决定、提醒）、通知队列与渠道选择、邮件发送 |
| `src/sfss/approval_connector.py` / `structure.py` / `approval_notice.py` | 核心一侧的连接器客户端、文件结构摘要（不含内容）、通知内容 |
| `deploy/approval-connector/` | 审批连接器（内部接口、处理页、企业微信 / 飞书渠道）；`dev-certs.sh` + `dev-smtp-sink.py` 用于本机联调 |
| `src/sfss/service.py` | 业务层（上传/扫描/放行/外发） |
| `src/sfss/config.py` | `Settings` 与全部 `SFSS_*` 环境变量 |
| `src/sfss/web/{index.html,app.js,styles.css}` | 控制台前端 |
| `deploy/docker-production-inbound/{stack.sh,stack.py,manage.py}` | 入站部署总入口与底层受审操作 |
| `deploy/keycloak-standalone/{keycloak.sh,keycloak.py}` | 独立 Keycloak 部署；`sfss-client` 为应用创建 OIDC 客户端 |
| `deploy/deploy_common.py` | 两个部署包共用的证书、主机、HTTPS 工具 |
| `tests/` | unittest；`tests/test_web_admin.js` 是 JS 冒烟，`tests/test_approval_workflow.py` 覆盖审批流程 |
| `docs/` | 架构、验收、协议文档（PRODUCTION_ACCEPTANCE 是发布闸门）；`docs/OPERATIONS_GUIDE.md` 是面向使用者与管理员的常用操作手册——改了页面名称、流程或主机命令时同步更新它 |
