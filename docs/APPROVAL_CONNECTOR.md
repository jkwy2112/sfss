# 审批连接器协议（核心 ↔ 连接器，第 2 版）

连接器（`deploy/approval-connector/`）把平台内审批流程的通知送到审批人的企业微信、飞书或邮箱，并把审批人的
决定送回核心。它解决的是“审批人在互联网上、进不了门户，又不能把门户或审批系统暴露到互联网”这个问题：
连接器只主动外连 IM 平台，不监听公网端口（处理页监听是可选的），手上没有任何文件，也没有审批规则的判定权。

本文是协议的权威说明。签名算法与企业微信中继协议（`APPROVAL_RELAY_PROTOCOL.md`）相同，两代协议共用核心的
同一条回传路径和同一组设置（`SFSS_APPROVAL_RELAY_*`），靠请求体里的 `version` 区分。

## 信任模型

```
审批人的企业微信 / 飞书 / 浏览器
        ↕  只由连接器主动外连（长连接）；处理页监听是唯一可选的入站面
审批连接器（出网区）：持有 IM 应用凭据、两把 HMAC 密钥；没有文件，不判定规则
        ↕  内网：mTLS + HMAC-SHA256；回传经管理面网关，来源地址必须在管理来源网段内
SFSS 核心：规则、审批人、级别、令牌、放行与否全部在这里判定
```

- **提交密钥**与**回传密钥**是两把不同的随机密钥（至少 32 个字符），只从私有文件读取。
- 两个方向都校验时间戳（默认 ±300 秒）与随机串（同一随机串换内容即拒绝）。
- 连接器被攻破能造成的最坏结果是：替**已经收到通知的审批人**做出决定（它手上只有这些令牌）。它拿不到文件，
  造不出别的审批人的令牌，也改不了级别与流程。

## 签名

请求头：`X-SFSS-Approval-Timestamp`（Unix 秒）、`X-SFSS-Approval-Nonce`（1–128 个 `A-Z a-z 0-9 . _ -`）、
`X-SFSS-Approval-Signature`（小写十六进制 HMAC-SHA256）。签名覆盖的原始字节是：

```
timestamp + "\n" + nonce + "\n" + 原始请求体
```

先验签再解析 JSON；不要在验签前重新序列化。

## 核心 → 连接器：登记一条通知

`POST {SFSS_APPROVAL_RELAY_URL}`（mTLS：连接器只接受由中继 CA 签发的客户端证书），请求体是规范化 JSON：

```json
{
  "version": 2,
  "token": "一次性决定令牌（16–128 个安全字符）",
  "channel": "wecom | feishu | email",
  "address": "企业微信 userid / 飞书 open_id 或邮箱；email 渠道为空",
  "address_type": "userid | open_id | email；email 渠道为空",
  "kind": "pending | reminder | approved | rejected | expired | next_level",
  "decision": true,
  "reference": "SFSS-20261215-A1B2C3D4E5F6",
  "title": "待你审批的外发申请：layout.gds",
  "lines": ["申请编号：…", "文件名称：…", "文件类型：…", "文件结构：…"],
  "expires_at": 1766000000,
  "idempotency_key": "pending:<申请>:<级别>:<序号>:<审批人>"
}
```

- `lines` 最多 40 行、每行 500 个字符、合计 12000 个字符；里面只有文件的“形状”（`structure.py`），没有内容。
- `decision` 为 true 的通知（待审批、超时提醒）才带令牌。令牌只发给这一个审批人、只对这一级有效。
- `idempotency_key` 是幂等键：同一键、同一令牌的重试返回 `{"accepted": true, "duplicate": true}` 且不重复投递；
  同一键换了令牌返回 409。
- 连接器没配这个渠道时返回 422 与原因；核心把原因记在通知上给管理员看。

响应：`200 {"accepted": true, "duplicate": false|true}`；请求体超过 64 KiB 返回 413。

## 连接器 → 核心：回传事件

`POST /v1/integrations/approval-connector/callback`（经管理面网关；mTLS 视网关配置；回传密钥签名）：

```json
{"version": 2, "type": "decision", "event_id": "dec-<uuid>",
 "token": "…", "decision": "approved | rejected", "comment": "审批意见（最多 1000 个字符）",
 "channel": "wecom | feishu | email", "actor": "连接器看到的操作者（只用于审计）"}

{"version": 2, "type": "bind", "event_id": "bind-<uuid>",
 "code": "绑定码", "channel": "wecom", "address": "发来绑定码的企业微信账号标识"}
```

绑定码只有企业微信在用：飞书按账号邮箱定位，核心不签发飞书的绑定码，对 `"channel": "feishu"` 的绑定回传返回 400。

核心对决定的判定（`service.process_connector_event`）：

1. 令牌必须对应一条**已经送达**的待审批通知，且申请仍停在通知对应的那一级；否则 409 `this decision link is no longer valid`。
2. 其余与门户里审批完全相同：申请人不能审自己的申请、当前外发策略必须仍然允许、没有超过审批时限。
3. 决定记在这个通知的收件人名下；`channel` 与 `actor` 只进审计。
4. 同一 `event_id` 的重试返回 `{"status": "duplicate"}`；同一 `event_id` 换了内容返回 409。

`actor` 不参与授权：连接器说“是谁点的”不算数，算数的是令牌对应的人。连接器自己要守住的是
“点按钮的人就是通知发给他的人”（卡片按账号标识比对，或按平台消息标识比对；处理页按令牌）。

绑定：码只能用一次、十分钟内有效；同一 `event_id` 的重试结果不变。

响应：`200 {"status": "processed"|"duplicate"|"bound", ...}`；`400` 格式不合规；`401` 签名或时间戳不对；
`404` 令牌或绑定码不认识；`409` 冲突或已失效；`503` 核心的配置校验未通过。

## 失败与重试

- 连接器回传失败按 5 秒起的指数退避重试（上限 30 分钟一次），最多约一天；核心明确拒绝（4xx）的不再重试，
  并把原因告诉审批人。
- 通知投递到 IM 失败最多重试六次，原因留在连接器的状态库里。
- 核心把通知登记到连接器失败时，按通知队列的退避重试（最多六次），原因留在管理台“未送到的通知”里。
