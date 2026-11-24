# SFSS 外发系统生产部署（红区上传 → 审批 → 绿区下载）

> **注意（schema v13）**：LDAP 认证与 LDAP 目录同步已从 SFSS 移除，登录统一经 Keycloak SSO（`SFSS_AUTH_BACKEND=oidc`）。本文中涉及 LDAPS/LDAP 的配置步骤已失效，待按 SSO 改写；历史记录部分保持原样。

本文是 [deploy/production/README.md](README.md) 的外发系统（System 2）专项补充，覆盖完整数据流：

```
红区 multipart 上传 → 蓝区隔离 → ClamAV(+YARA) 扫描 → 内容分类(GDS/FPGA_BITFILE/GENERAL)
  → 企业审批（WeCom 中继）→ 绿区放行缓冲 → 绿区下载（仅提交者本人）
```

脚本复用生产套件：`blue-install.sh outbound` + `gateway-install.sh`。与入站系统的差异全部集中在：审批中继、网关组合、防火墙方向。

## 1. 额外前置（相对入站系统）

| 项 | 要求 |
|---|---|
| 审批中继 | 独立部署在黄区集成网，持有 WeCom CorpSecret 与 Tencent API/回调实现；blue 核心永不出网、永不持有 CorpSecret。契约见 [docs/APPROVAL_RELAY_PROTOCOL.md](../../docs/APPROVAL_RELAY_PROTOCOL.md) |
| 中继 PKI | 中继 CA 证书 + 中继客户端证书/私钥（blue→中继 mTLS），SHA-256 在安装时自动记录到 env |
| 蓝区服务端证书 | SNI 必须为 `blue-out-sfss.internal`（与入站主机的证书相互独立） |
| 网关组合 | `red-out`（红区上传门户）、`green-out`（绿区下载门户）、`admin-out`（管理面 + **WeCom 回调入口**，仅此系统有） |
| 本地审批 | 生产强制 `SFSS_ALLOW_LOCAL_APPROVAL=false`；启用 local 审批的策略会使启动失败。测试环境的 local 审批仅是开发替代品 |

## 2. 蓝区主机部署

应答文件在入站模板基础上增加审批中继四项：

```sh
cp answers.example.env /root/sfss-answers.env && vi /root/sfss-answers.env   # 填写含中继变量，chmod 0600
./blue-install.sh outbound --answers /root/sfss-answers.env
```

脚本在入站流程之外额外完成：安装中继 CA/客户端证书（SHA-256 回填 env）、生成
`approval-submit-hmac` / `approval-callback-hmac` 两把独立 0600 HMAC 密钥、
env 中写入全部 `SFSS_APPROVAL_RELAY_*` 配置。若数据库中存在 `approval_provider='wecom'`
的启用策略而中继配置不完整，启动直接失败（fail-closed）。

## 3. 网关部署

```sh
./gateway-install.sh red   <蓝区IP> outbound red-out.你的域名
./gateway-install.sh green <蓝区IP> outbound green-out.你的域名
./gateway-install.sh admin <蓝区IP> outbound admin-out.你的域名 --cidr 10.20.11.0/24
```

`admin-out` 网关独有 `/v1/integrations/wecom/callback` 路由：中继的最终决定回调只从
管理网源地址 + mTLS + HMAC + 时间戳/nonce 进入。回调路径必须同时列入网关 allowlist
与 `SFSS_ADMIN_SOURCE_CIDRS`。

## 4. 防火墙增量（相对入站）

| 源 | 目的 | 端口 | 用途 |
|---|---|---|---|
| blue-out 核心 | 审批中继 | 443 | 提交审批（mTLS + 独立 HMAC） |
| 中继/连接器 | admin-out 网关 | 443 | 回调最终决定（源白名单 + mTLS + HMAC） |
| 红区客户端 | red-out 网关 | 443 | 外发上传 |
| 绿区客户端 | green-out 网关 | 443 | 放行下载 |

红区上传 CIDR 策略（管理台“上传来源 IP 白名单”→ 红区范围）在放行前配置。

## 5. 上线演练（放行流量前）

1. 管理台启用外发策略：审批提供者 `wecom`、允许分类按业务勾选
2. 红区上传已知类型文件（文本→GENERAL；真实 GDSII/FPGA 位流可验证结构识别），
   **必填外发用途申报**（≤500 字，随会话与外发单持久化并进入审计）
3. 全链路：`pending_scan → pending_approval → released_to_green → 绿区下载校验 SHA-256`
4. 审批证据核验：审批人在管理台逐单查看"证据"卡（SHA-256/大小/类型/分类依据/
   扫描结论/用途/哈希承诺核验状态）与"预览"（有界内容证据：文本前 4 KiB、
   GDSII 结构摘要、FPGA 位流元数据、其他二进制首 512 字节 hex），
   确认预览仅经管理网关可达（红/绿网关 404）、非审批员 403、
   已放行/已拒绝单据预览 409
5. 中继专项（全部必须通过并存证）：
   - 回调重放/重复 event_id 幂等
   - 乱序/延迟回调（超出 `SFSS_APPROVAL_CALLBACK_MAX_SKEW_SECONDS` 拒绝）
   - 伪造 HMAC / 吊销中继证书 → fail-closed
   - 中继 API 超时 / 回调丢失 → 审批超时自动过期，绝不放行
   - 未知二进制/扩展名冲突 → 隔离，不进入审批
   - 审批期间策略变更/文件完整性变化 → 拒绝或过期
   - 审批卡必须原样展示用途（`purpose` 载荷字段，见
     [APPROVAL_RELAY_PROTOCOL.md](../../docs/APPROVAL_RELAY_PROTOCOL.md)）
6. EICAR：外发管线染毒文件进入 `quarantined`（与入站的 `rejected` 不同：隔离待管理员
   处置，管理台可重扫或过期，不存在绕过扫描的人工放行）
7. 权限负向：非审批员经管理网关决定 → 403；红/绿网关无审批路由 → 404；
   绿区仅提交者本人可见可下载
8. 其余通用项（mTLS 负向、入口绑定、防火墙绕过、备份演练）见主 README 第 7-8 节

### 审批证据与有界预览的安全属性

`GET /v1/admin/outbound/{id}/preview` 仅在管理网关（mTLS + 管理源 CIDR）后可达，
仅审批员/平台管理员可用，仅 `pending_approval`/`quarantined` 状态开放，输出按内容
类型有界（≤128 KiB 编码后拒绝），响应 `Cache-Control: no-store`，每次访问产生
`outbound.preview` 审计事件，生产配置漂移期间 503。它把隔离内容以受控摘要形式
暴露给审批人——这是有意的风险换能力决策：预览解析复用分类器已验证的保守结构
检查，不引入新解析器；预览永远不是完整文件下载。

## 6. 与入站系统并行运行的检查单

- 两台蓝区主机的数据目录/秘密/证书/LDAP 绑定完全独立（安装脚本按主机隔离，勿复用应答文件）
- DNS：`blue-in` / `blue-out` 两个 SNI 名各自只指向自己的主机
- 建议两系统网关 CA 相互独立：任一网关证书被吊销不影响另一系统
- 监控分别采集两套 `/ready` `/metrics`（经各自管理网关 mTLS），告警规则区分审批链路指标
