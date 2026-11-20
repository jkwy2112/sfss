# 本机 OpenCode V2 用量重试监视器

`scripts/quota_retry.py` 是独立、标准库 Python 3 工具，不是 OpenCode 原生 schedule。
**实现及 21 项离线测试已完成，Astra 已复验，并于 2026-11-15 启动本次后台监视。** 不依赖 SFSS 服务运行。当前父会话和状态路径见 `MULTI_ZONE_PROGRESS.md`；未安装系统服务，未提交真实重试。

## 行为与安全边界

- 必须指定父会话 ID；仅监视该会话及其**直接子会话**，且绑定父会话最初的 projectID 和 directory。
- **仅允许 `openai/gpt-6.1-sol`**。Astra 父会话不触发重试。会话及失败 assistant 的模型必须一致；variant 也保留并检查。
  不调用模型切换 API，不回退其他模型，不新建会话。
- 仅接受最新 assistant 的结构化 provider 错误：`provider.invalid-request` 或 `provider.rate-limit`，
  且 JSON response.body.error 的 code/type 必须精确为
  `subscription_sharing_usage_limit_exceeded`、`insufficient_quota` 或 `usage_limit_reached`。
  普通文本、工具输出、网络错误、一般 429/rate limit 不计为额度事件。
  未识别的新供应商错误格式会保守跳过，需单独验证后扩展。
- `(session,error_id)` 持久化去重；完成时间（或 session idle 时间）加 18,000 秒是截止时间。
  缺少可用时间时不猜测截止时间。重复轮询、重启不重置期限。
- 默认只处理首次建库之后的失败。若要接管已发生的最新失败，首次启动时显式传 `--since UNIX_SECONDS`，
  使用审查过的起始时刻；截止时间仍基于失败时刻，**已过期的事件可能立即提交**。
  该截止筛选值入库后不可更改。之后重启省略 `--since` 即可。
- 每次轮询也检查未到期任务：已有后续 user 输入、inbox、正在运行、不同 assistant、成功/中断、
  模型/范围变化、归档或 staged revert 均取消旧重试。新的额度失败使用新 error ID 重新计时。
- 提交前先持久化 `submitting`，再通过 `/prompt` 提交固定续做提示、确定性 message ID、`delivery=queue,resume=true`。
  只把响应返回相同 ID 视为 `submitted`（并不代表任务成功或额度恢复）。
  超时/异常/未知响应标记 `unknown`；进程在提交过程中退出，重启也转为 `unknown`，**绝不自动重放**。
  宁可漏重试，也不因模糊提交重复执行。核对时使用 status 中的 message_id 查会话消息/inbox。
- 单一 state 路径只有一个 watch 进程（flock）。不要为同一父会话运行不同 state 文件的监视器，
  不要删除/更换数据库来“解决” unknown，否则会丢失去重历史。
- SQLite 状态、锁文件、可选通知库必须在仓库外，末级目录属于当前用户且权限 0700，文件 0600，
  路径任意部分不得为符号链接。不修改已有目录权限，不存储错误正文、凭证或会话内容。

## 启动、查询、取消

先确认 `python3`、`opencode` 在 PATH 内，CLI 已连接到正确 OpenCode 服务并具备认证上下文。
工具直接使用 `opencode api`，不自己读取服务数据库或拼接认证信息。

审查通过后，以**实际父会话 ID**替换占位符，在仓库根目录执行：

```sh
python3 scripts/quota_retry.py --state "$HOME/.local/state/sfss-quota/retry.db" --parent ses_REPLACE --watch
```

这是前台常驻命令；若需要后台运行，可由操作者放入受管理的终端或用户服务。
本工具不安装系统服务。首次运行会只创建缺失的私有目录；已有末级目录权限不合适会拒绝启动。
接管历史事件时，在**首次** `--watch` 命令后附 `--since <审查过的Unix秒时间戳>`。
不要使用毫秒时间戳。重启始终使用同一 state 和 parent。

```sh
python3 scripts/quota_retry.py --state "$HOME/.local/state/sfss-quota/retry.db" --parent ses_REPLACE --status
python3 scripts/quota_retry.py --state "$HOME/.local/state/sfss-quota/retry.db" --parent ses_REPLACE --cancel
```

status 输出 JSON：enabled、armed_at、parent、每次重试的 session/error_id/message_id/state/deadline/remaining_seconds。
deadline 为 UTC Unix 秒。终态记录的 remaining_seconds 仅表示距原截止时间的差，不代表仍会执行。
status/cancel 不访问 API，也不为不存在的 state 建库。enabled 表示授权开关，**不代表进程存活或服务健康**。
cancel 持久禁用并取消所有 pending；原 state 不会因重启重新启用。已提交或 unknown 请求无法撤回。
提交和取消通过数据库写事务串行化；若取消遇到正在进行的提交，会等待该次请求完成/超时。

可选参数 `--poll 60` 指定 API 轮询秒数（至少 1）。`--notify-db /仓库外私有路径/bridge.db`
将本地 notices 原子转发到现有通知桥的 notices 队列；只写队列，不启动桥、不调用模型、不保证桥在线。
watch/cancel 都可以传该参数。没有通知桥时事件仍留存在 state 的 notices 表中。

## 运行限制 / 审查须知

- 机器、WSL、监视进程、正确的 OpenCode 服务及认证上下文须保持可用。停机后恢复会处理已到期 pending，
  但不保证准点。日志只输出异常类型，连续异常时应人工检查 CLI API 和服务状态。
- V2 `/prompt` 没有模型参数，也没有“仅当最新错误/模型仍为 X 时才提交”的原子条件。
  工具在提交前读取模型、最新消息、active、inbox；**最后读取与 POST 之间仍有远端竞态窗口**。
  若需要绝对保证手动继续/切换模型与自动提交绝不交错，当前 API 无法提供，这是启动前必须接受的限制。
  手动操作前先 `--cancel` 并确认返回；这不能撤回已开始提交的请求。
- 不会重试 Astra 父会话；不会监视孙会话。不同 project/directory 的 Sol 子会话也不会自动纳入。
- 五小时等待不意味着配额必然恢复。新一轮实际额度失败才重新计时；普通网络错误不会启动五小时重试。

## 验证

```sh
python3 -m unittest discover -s tests -p test_quota_retry.py -v
```

已加载 OpenCode skill 并查阅官方 V2 API 文档：
<https://opencode.ai/v2/docs/api>、<https://opencode.ai/v2/openapi.json>。
本机仅使用 GET 安全检查 `/openapi.json`、会话列表及失败 assistant 消息，确认分页、消息过滤、
active/inbox、prompt 请求/响应契约。实际额度事件为 `provider.invalid-request`，HTTP 200，
response.body.error.code 为 `subscription_sharing_usage_limit_exceeded`；没有输出错误正文或会话内容。
实现阶段没有进行真实 POST、没有测试真实额度恢复。随后 Astra 已启动监视器并查询到 enabled=true、空重试队列；这不代表已验证真实额度恢复或到期提交。
