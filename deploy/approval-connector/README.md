# SFSS 审批连接器

把平台内审批流程的通知送到审批人的**企业微信、飞书或邮箱**，并把审批人的**批准 / 驳回**送回 SFSS 核心。

审批人在互联网上，进不了红区门户；门户和审批系统又不能暴露到互联网。连接器就是为这个而存在的：
它部署在能访问 IM 平台的出网区，**只主动外连，不监听公网端口**（处理页监听是可选的），手上没有任何文件，
也不做任何审批规则的判定——谁能决定、决定算不算数，全部在核心里（见 `docs/APPROVAL_CONNECTOR.md`）。

```
审批人的企业微信 / 飞书 / 浏览器
        ↕  长连接（只由连接器主动外连）
审批连接器（出网区）
        ↕  内网：mTLS + HMAC，回传经管理面网关
SFSS 核心（蓝区）
```

协议、字段与错误码的权威说明在 [`docs/APPROVAL_CONNECTOR.md`](../../docs/APPROVAL_CONNECTOR.md)。

## 目录

- `sfss_approval_connector/`：代码。标准库之外只有两个可选依赖：`websocket-client`（企业微信长连接）、`lark-oapi`（飞书）。
- `Dockerfile`、`compose.yaml`：部署用。根文件系统只读，以 UID 10001 运行。
- `config.example.json`：配置样例（秘密只写文件路径）。
- `dev-certs.sh`、`dev-smtp-sink.py`：只在本机联调时用。

## 部署

1. **准备目录**（属主 10001，秘密文件 0600）：

   ```
   /opt/sfss-approval-connector/
     config/config.json      配置
     secrets/                两把 HMAC 密钥、企微机器人 Secret、飞书 App Secret（0600，属主 10001）
     tls/                    internal.crt/.key、relay-ca.crt、public.crt/.key、admin-gateway-ca.crt
     state/                  SQLite 状态库（连接器唯一可写的目录）
   ```

2. **证书**：
   - `relay-ca.crt`：核心与连接器之间的“中继 CA”。它签发连接器内部接口的服务端证书与核心的客户端证书；
     核心一侧的 `SFSS_APPROVAL_RELAY_CA_FILE` 指向同一把 CA。
   - `internal.crt/.key`：内部接口（核心来登记通知）的服务端证书。
   - `public.crt/.key`：处理页的服务端证书，由审批人的浏览器信任的 CA 签发（企业 CA 或公网 CA）。
   - `admin-gateway-ca.crt`：签发 SFSS 管理台网关证书的 CA。连接器回传时用它校验对端。
   - 管理台网关要求客户端证书时，再配 `core.client_cert` / `core.client_key`。

3. **密钥**：两把不同的随机密钥，各至少 32 个字符：`approval-submit-hmac`（核心登记通知时签名，连接器验）、
   `approval-callback-hmac`（连接器回传时签名，核心验）。核心一侧通过 `SFSS_APPROVAL_RELAY_SUBMIT_HMAC_KEY_FILE`
   与 `SFSS_APPROVAL_RELAY_CALLBACK_HMAC_KEY_FILE` 指向**同样的文件**。

4. **配置**：复制 `config.example.json` 为 `config/config.json` 并按环境修改，然后检查：

   ```sh
   python3 -m sfss_approval_connector --config config/config.json check
   ```

   检查会读出所有秘密文件并校验权限，但打印的摘要里不含任何秘密。

5. **构建与启动**：

   ```sh
   docker build --build-arg BASE_IMAGE=python:3.12-slim@sha256:<经批准的摘要> -t sfss-approval-connector:1.0.0 .
   INTERNAL_BIND=10.20.30.10 docker compose up -d          # 处理页不需要时删掉 compose.yaml 里 8444 的端口映射
   ```

   `INTERNAL_BIND` 必须是内网地址：核心从这里登记通知。处理页监听（8444）绑在出网地址，只提供
   `/a/<令牌>` 与一份样式表，没有任何脚本。

6. **核心一侧**（停机、改配置、重新封存、启动；见入站 / 出站部署包文档）：

   ```
   SFSS_APPROVAL_RELAY_URL=https://<连接器内网地址>:8443/v1/notifications
   SFSS_APPROVAL_RELAY_CA_FILE=.../relay-ca.crt
   SFSS_APPROVAL_RELAY_CLIENT_CERT=.../core-client.crt
   SFSS_APPROVAL_RELAY_CLIENT_KEY=.../core-client.key
   SFSS_APPROVAL_RELAY_SUBMIT_HMAC_KEY_FILE=.../approval-submit-hmac
   SFSS_APPROVAL_RELAY_CALLBACK_HMAC_KEY_FILE=.../approval-callback-hmac
   ```

   连接器的出网地址（它回传时的来源地址）必须加进 SFSS 的**管理来源网段**（`stack.sh set-access-policy`），
   否则管理台网关会把回传挡在外面。邮件里的处理链接要能用，还要在管理台「审批流程」里把邮件通知打开并填好
   SMTP；SMTP 口令用 `stack.sh smtp-password` 设置。

7. **在核心的管理台里启用**：「系统」→「审批流程」→ 通知渠道：勾选企业微信 / 飞书，处理页地址填
   `https://<处理页域名>`。链路没配好时核心会拒绝启用并说明缺什么。

8. **验证**：

   ```sh
   curl --cacert relay-ca.crt --cert core-client.crt --key core-client.key https://<连接器>:8443/healthz
   python3 -m sfss_approval_connector --config config/config.json send-test --channel wecom --address <userid>
   python3 -m sfss_approval_connector --config config/config.json send-test --channel feishu --address <open_id 或邮箱>
   ```

## 让审批人收到通知

每个审批人账号在核心里需要一个投递地址，按渠道不同：

- **飞书：按账号邮箱定位**（2026-12-17 起）：核心把飞书通知按账号的邮箱发出（`receive_id_type=email`），不签发绑定码。
  只要审批人在飞书里的邮箱与 SFSS 账号邮箱一致（企业 SSO 登录的账号自动带邮箱），就什么都不用做。账号上若有直接填写
  的飞书 open_id，它优先于邮箱。
- **企业微信：绑定码**：管理台「用户管理」打开该账号 → “生成企业微信绑定码”，把码发给本人；本人在自己的企业微信里
  向审批机器人发一句话 `绑定 <码>`。连接器把码与发消息的账号回传，核心记下这个账号标识。码只能用一次、十分钟有效。
  企业微信尤其需要这条路：回调里的 userid 可能是加密的，管理员事先拿不到；而且企业微信规定用户先给机器人发过消息，
  机器人才能主动推送——绑定这句话正好满足。

每个账号可以指定“审批通知方式”（企业微信 / 飞书 / 邮件），不指定时按 企业微信 → 飞书 → 邮件 挑第一个
已启用且有地址的渠道。

### 企业微信（智能机器人，长连接）

1. 企业微信管理后台 → 智能机器人 → 开启 API 模式 → 连接方式选“使用长连接”，记下 BotID 与 Secret。
2. 把 BotID 写进配置的 `wecom.bot_id`，Secret 放进 `wecom.secret_file`。
3. 连接器建立长连接后主动推送（单聊）。审批人点卡片上的“批准”即刻受理；点“驳回”后机器人会请他回一句话
   写明原因，收到原因后才回传。

### 飞书（自建应用，长连接）

1. 开放平台创建企业自建应用，开启“机器人”能力。
2. “事件与回调”里选择“使用长连接接收回调”，订阅 `card.action.trigger`（卡片回传交互）与
   `im.message.receive_v1`（接收消息），并发布版本——连接器在线时才能保存长连接配置。
3. 权限，三项都要开（缺了哪一项，表现见下）：
   - 给用户发消息：`im:message` 或 `im:message:send_as_bot`；
   - **读取用户发给机器人的单聊消息：`im:message.p2p_msg:readonly`**。绑定码、驳回原因都是审批人在单聊里发的
     文字，靠这一项才会推送。“接收消息”事件的权限规则是“开通任一即可”，所以只开了群聊 @ 的权限时，事件照样
     能添加，但单聊消息永远不会推送，而长连接显示一切正常（2026-12-17 在真实租户上踩过）；
   - 接收人要在应用的可用范围内。
4. App ID 与 App Secret 写进配置的 `feishu` 段，重启连接器后看 `/healthz` 的 `channels.feishu`：`connected` 表示长连接
   已建立；`error: …` 是平台拒绝连接的原因（例如 `1000040346: app_id is invalid`），连接器会退避重试，改好凭据后重启。

## 上线前必须在真实租户上验证的事

下面这些来自企业微信与飞书的开放文档。企业微信在开发时没有真实租户，**没有实际跑通过**；飞书于 2026-12-17 在
一个真实租户上联调过一次（自建应用、长连接、lark-oapi 1.9.0），已确认的与仍未确认的分列在下。第一次接入时仍请用
`send-test` 和一份真实申请逐条确认：

- 企业微信：长连接模式下带按钮的模板卡片能否下发；按钮回调里 `event_key` / `task_id` 是嵌套在
  `event.template_card_event` 里还是平铺在 `event` 下（两种形状连接器都认）；机器人创建者不是超级管理员时
  回调里的 userid 能否直接用作主动推送的 `chatid`；点按钮后 5 秒内更新卡片是否生效；用户只打开过会话
  （没发过消息）时能否推送。
- 飞书，已确认：
  - 长连接能收到 `card.action.trigger`：审批人在卡片上点“批准”后，决定回传核心，申请放行；
  - 按邮箱（`receive_id_type=email`）发消息、发卡片可用，卡片能准确送到审批人；
  - 卡片回调里的 `context.open_message_id` 与发出卡片时返回的 `message_id` 一致；
  - 应用没有 `im:message` 这类权限时，平台既不推送 `im.message.receive_v1`，也拒绝发消息（`99991672`），
    而长连接照样显示已连接。所以“收不到消息”先排除权限：`send-test` 发一条，看平台是否报 `99991672`；
  - 点按钮报 `200671`（卡片回调服务返回了非 200 状态码）是连接器这一侧处理回调时出了错，看连接器日志里
    SDK 打出的 `handle message failed`；
  - `im.message.receive_v1` 经长连接送达处理器（开通 `im:message.p2p_msg:readonly` 并发布之后）；在卡片上点
    “驳回”，再用单聊文字回复原因，申请随即被驳回，意见原样带回核心。
- 飞书，仍未确认：卡片点按钮之后的更新（目前只弹提示、另发一条消息告知结果，卡片本身不改）。通知一律按账号邮箱
  定位，不需要绑定（飞书发绑定码的那条路径已经去掉）。
- 两家平台的内容安全策略可能拦截带链接或特定文字的消息；被拦截时连接器的状态库里会留下平台返回的错误码。

## 监听与资源上限

两个监听（内部接口、处理页）都不会被单个连接卡住：TLS 握手在各自的连接线程里进行、最多等 30 秒，请求头和请求体也各限时
30 秒；每个监听同时最多处理 48 条连接，超出的连接立即关闭。IM 文本消息（绑定码、问答）的回答每个渠道最多 4 个线程在跑，
每个来源每分钟最多 6 条，超出的不处理、只记一行日志。容器的 `pids_limit` 是 128，这些上限加起来仍在它之内。

## 运行须知

- **只能部署一个实例**：企业微信每个机器人同一时间只允许一个长连接（新连接会顶掉旧的，被顶掉的实例会自己
  退出并在日志里说明）；飞书的长连接是集群模式，同一个回调只会发给其中一个连接。
- 状态库 `state/state.db` 里是通知的文字与一次性令牌，没有文件内容。申请处理完或过期后令牌随通知作废。
- 日志只写标准输出，不含令牌与秘密（SDK 建立长连接时打印的连接地址里带有会话凭据，连接器把它抹掉后才输出）。
  健康检查看 `state/heartbeat` 的修改时间（调度线程每秒更新）。
- `secrets/` 与 `state/` 里的文件必须属于容器里的运行用户（UID 10001）；秘密文件权限必须是 0400 或 0600，
  否则 `check` 与启动都会拒绝。
- 不需要处理页（只用 IM 卡片）时：删掉 compose 里 8444 的端口映射，并在配置里去掉 `public` 段。

## 本机联调

```sh
bash dev-certs.sh                       # 生成证书、密钥与一份只适用于本机的配置（./dev）
python3 -m sfss_approval_connector --config dev/config/dev.json run
python3 dev-smtp-sink.py --cert dev/tls/public.crt --key dev/tls/public.key --spool dev/mailbox
source dev/core.env && python3.14 -m sfss.server --port 8080      # 在仓库根目录
```

然后在本机管理台「审批流程」里把邮件服务器填 `127.0.0.1:2625`（STARTTLS，账号留空），处理页地址填
`https://127.0.0.1:8444`。审批邮件会出现在 `dev/mailbox/` 与接收器的标准输出里，点链接打开处理页即可批准或驳回。
`dev/` 里的东西只能用于本机，不能带到生产。

本机登录要留意两点（2026-12-16 踩过）：

- 登录接口只认数据库里的本地口令，环境变量里的口令在真实服务里不起作用，开发用户启动时只建账号。所以要先用
  `sfss-admin init-admin --data-dir <数据目录> --password-file <口令文件>` 给 `admin` 设口令（核心停止时执行）；
  其它开发账号用 `LocalAuthenticator.set_password` 设。脚本调用可以改用静态令牌 `Authorization: Bearer dev-<账号>`
  （`SFSS_DEV_USERS` 里列出的账号），不用登录。
- 开发模式下区域由请求头决定：`X-SFSS-Gateway-Role: admin` 是管理台，`X-SFSS-Zone: red` 是红区。登录时带哪个
  门户的头，会话就属于哪个门户；拿红区的会话去绿区下载会被拒。
