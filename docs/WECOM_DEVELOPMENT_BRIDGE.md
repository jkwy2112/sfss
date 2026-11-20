# 企业微信开发指令桥

用途：将绑定用户的企业微信私聊指令送入一个明确指定的 OpenCode V2 开发会话，并发送里程碑通知。这是开发辅助工具，与 SFSS 文件审批、业务权限及生产运行环境独立。

## 可用指令

| 私聊内容 | 行为 |
|---|---|
| `帮助` / `help` | 显示命令 |
| `状态` / `status` | 查询 OpenCode 主会话是否正在执行；不枚举其他会话 |
| `继续` / `continue` | 向绑定会话提交“继续 SFSS 架构升级” |
| `指令 <具体要求>` | 将文字作为用户指令以 steer 模式送入绑定会话，空闲时唤醒执行 |
| `暂停` / `pause` | 调用主会话 interrupt；已启动的子代理和后台任务可能仍运行 |

仅接受绑定 BotID、绑定用户、单聊、普通文本回调。群聊、其他用户、多媒体和智能助理转发不进入开发会话。未知命令返回帮助。指令由 OpenCode 正常处理，不直接作为 shell 执行，现有工具权限保持有效。

“已提交”表示 OpenCode 已返回对应输入的持久化回执，不表示任务执行完成。消息 ID 持久化去重；提交结果不确定时不自动重放，要求在 OpenCode 核对。后续进度只发送主动编写的摘要，不自动转发源码、工具日志或完整会话。

## 启动

使用独立 Python 环境安装 `websocket-client==1.9.0`。凭据文件和绑定会话文件必须为当前用户所有、普通文件、仅当前用户可读写。凭据支持单行 Secret 或 `WECOM_BOT_ID` / `WECOM_BOT_SECRET` 格式。绑定文件格式为 `{"chatid":"已验证用户的 userid","chat_type":1}`；必须来自明确的用户绑定确认，不能使用首次任意来信自动绑定。

```sh
python scripts/wecom_bridge.py \
  --db /path/outside/repository/bridge.db \
  --session ses_EXPLICIT_SESSION_ID \
  --bot-id BOT_ID \
  --credentials /path/outside/repository/wecom-bot.env \
  --recipient /path/outside/repository/recipient.json \
  --hours 4
```

脚本通过 `opencode api` 使用本机 OpenCode 的服务发现和认证，不另存服务访问密码。session 参数可从运行环境 `OPENCODE_SESSION_ID` 获取，但运维启动应显式指定。当前实测本机 API 服务版本为 2.0.27，接口契约与 V2 文档及本机 OpenAPI 对照验证。

默认最多运行 4 小时，可通过 `--hours` 设为不超过 24 小时。连接心跳、有限断线重连、单进程锁和指令去重均已实现；这不是开机常驻服务。机器/WSL/OpenCode 服务停止、进程退出或时限到达后不能继续收指令。同一机器人仅支持一个有效长连接，不要同时运行旧的一次性通知脚本。

发送里程碑通知时写入现有桥接进程的通知队列：

```sh
python scripts/wecom_bridge.py --db /path/outside/repository/bridge.db \
  --notify 'SFSS：本阶段测试通过，下一步接入上传 API。'
```

`notification_queued` 仅代表入队；服务端回复后日志中的 `notice_ack: 0` 才表示发送成功。无监听进程时通知会留在队列中。发送中断后状态标记 unknown，不盲目重发；失败消息标记 failed。数据库仅位于仓库外，内含通知文字和回调消息 ID，需按开发任务生命周期清理和保留。

## 验证记录

2026-11-14：本机完成机器人认证、启动通知发送；用户从企业微信发送“继续”，该指令实际进入本 OpenCode 会话，双向链路验证成功。单元测试覆盖非绑定用户/群聊拒绝、消息去重、不确定提交、API 回执检查、状态查询、暂停、凭据权限和软链拒绝。

官方协议：<https://developer.work.weixin.qq.com/document/path/101463>。
OpenCode V2 API：<https://opencode.ai/v2/docs/api>。
