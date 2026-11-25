# SFSS 入站系统生产部署手册（三主机拓扑 · 方案B）

> SFSS 登录经 Keycloak OIDC；企业目录联邦在 Keycloak 内配置，蓝核不直接访问 AD。

> 适用范围：**入站系统（System 1）**——绿区上传 → 蓝区隔离/扫描 → 红区只读下载。
> 拓扑：**三主机精简部署**（green-gw / red-gw / blue-in，管理面合并到蓝区主机 9443）。
> 本手册偏离 `deploy/production/README.md` 的四主机基线，差异点见第 0.2 节，
> **放行流量前必须取得安全评审签认并存证**（对照 `docs/PRODUCTION_ACCEPTANCE.md`）。

---

## 0. 部署基线

### 0.1 拓扑与主机

| # | 主机 | 区域 | 开放端口 | 组件 |
|---|---|---|---|---|
| 1 | `blue-in-sfss.internal` | 蓝区（交换区） | 8443（仅两网关 mTLS）、9443（仅管理网段） | nginx（8443 mTLS ingress + 9443 管理面 vhost）、sfss 核心（仅 Unix 套接字 `/run/sfss-inbound/sfss.sock`）、clamd 3310（仅 loopback）、隔离/释放存储 `/srv/sfss-inbound` |
| 2 | `green-in.example.com` | 绿区 | 443 对绿区用户 | nginx `green-inbound.conf`（上传门户） |
| 3 | `red-in.example.com` | 黄区红侧边界 | 443 对红区用户 | nginx `red-inbound.conf`（下载门户） |

管理流量的路径：管理终端 →（443）→ 蓝区主机 9443 管理面 vhost →（回环 mTLS，客户端证书 CN=`sfss-admin-gateway`）→ 本机 8443 → sfss 套接字。
信任链与四主机基线完全一致：蓝核按证书 CN 推导 `zone=admin`，XFF 透传终端真实 IP，核心用 `SFSS_ADMIN_SOURCE_CIDRS` 二次校验。
管理面入口是**唯一**暴露 `/admin` 管理台、`/ready`、`/metrics` 的路径；监控从 `https://<管理域名>:9443` 抓取，绝不直抓蓝区。

### 0.2 与四主机基线的差异（评审要点）

1. 蓝区主机对管理网段直接暴露 9443（防火墙仅放行 管理CIDR → 蓝 9443）。
2. 核心与管理入口同机，nginx 维护会同时影响数据面与管理面。
3. 不运行 `deploy/production/gateway-install.sh admin ...`，由
   `deploy/nginx/blue-admin-inbound.conf` + `deploy/nginx/sfss-in-admin-onblue-proxy.inc` 替代独立 admin-gw。

### 0.3 数据与秘密

蓝区主机只运行 inbound 单用途系统，数据目录 `/srv/sfss-inbound`，套接字 `/run/sfss-inbound/sfss.sock`。
若将来部署外发系统，两系统**不得**共享数据库、数据目录、`/etc/sfss` 秘密、HMAC 密钥、网关凭据或 OIDC 客户端凭据。

### 0.4 架构定位（重要）

SFSS 核心为 stdlib `http.server` + SQLite 单节点设计，本手册适用于**受控单节点生产/试点**；
高并发/HA 生产需先完成 ASGI + PostgreSQL + HA broker 改造（见 `deploy/README.md` 已知限制）。

### 0.5 部署参数表（执行前填完整本表，后续命令直接引用）

| 参数 | 示例值 | 实际值 |
|---|---|---|
| 蓝区主机 IP / 管理口 IP | `10.1.20.10` | ___ |
| green-gw IP / 域名 | `10.10.10.10` / `green-in.example.com` | ___ |
| red-gw IP / 域名 | `10.10.20.10` / `red-in.example.com` | ___ |
| 管理面域名（解析到蓝区主机） | `admin-in.example.com` | ___ |
| 管理网段 | `10.20.10.0/24` | ___ |
| Keycloak HTTPS issuer | `https://sso.example.internal/realms/sfss` | ___ |
| 机密客户端 ID / 密钥文件 | `sfss-inbound` / `/root/secrets/sfss-inbound-oidc` | ___ |
| 引导管理员（Keycloak 用户名，逗号分隔） | `wei.wang` | ___ |
| 发布标识（变更管理分配） | `REL-2026-08-28-01` | ___ |
| YARA 规则包路径（可选） | `/root/rules/production.yar` | ___ |

---

## 1. 版本冻结与构建（受控构建机）

```sh
cd /path/to/sfss
git status                          # 确认 deploy/ 下无未提交修改
git add deploy/ && git commit -m "production release candidate (3-host topology)"
git tag -s v1.0.0-inbound && git checkout v1.0.0-inbound
python3 -m pip wheel --no-deps -w dist .
sha256sum dist/sfss-*.whl requirements-production.txt | tee release-sha256.txt
```

按需执行 `sfss-admin release-manifest` 归档证据；附 SBOM 与 SCA 漏洞扫描报告。

制品分发：

| 接收方 | 需要内容 |
|---|---|
| 蓝区主机 | 仓库 `deploy/` + `requirements-production.txt` + `dist/sfss-*.whl` |
| green-gw / red-gw | 仓库 `deploy/` 目录（模板与脚本） |

> 注意：仓库历史中残留 docker-test 测试私钥——生产证书必须全新签发，发布单中声明"测试密钥零复用"。

## 2. PKI 签发（证书服务器上操作）

网关 CA 与蓝区 CA **分开管理**。签 7 张证书 + 2 份 CRL（参考命令见 `deploy/CERTS.md`）：

| 证书 | CN / SAN | 类型 | 最终放置 |
|---|---|---|---|
| blue 服务端 | SAN: `blue-in-sfss.internal`（可加 blue-out 备将来） | 服务端 | 蓝区 |
| green 网关客户端 | **CN 精确=`sfss-green-gateway`** | 客户端 | green-gw |
| red 网关客户端 | **CN 精确=`sfss-red-gateway`** | 客户端 | red-gw |
| admin 网关客户端 | **CN 精确=`sfss-admin-gateway`** | 客户端 | **蓝区**（方案B） |
| admin 服务端 | SAN: `admin-in.example.com` | 服务端 | 蓝区 |
| green 门户服务端 | SAN: `green-in.example.com` | 服务端 | green-gw |
| red 门户服务端 | SAN: `red-in.example.com` | 服务端 | red-gw |

外加 `zone-gateway-ca.crl.pem` 与 `blue-ca.crl.pem`。

**同时建立 CRL 自动分发机制**（PKI → 各节点原子覆盖 → `nginx -t && reload`，监控新鲜度）。
CRL 过期/缺失即生产事故，**禁止**通过删除 `ssl_crl`/`proxy_ssl_crl` 恢复流量。
网关证书用短有效期，并演练一次紧急吊销。

三条铁律（摘自 CERTS.md）：
1. 客户端证书 CN 是安全边界，签错一位区域识别就错；
2. 两套 CA 分开管；
3. CRL 必须自动化。

## 3. 三台主机系统基线

三台统一：Ubuntu 24.04、nginx、NTP 对内部时间源、最小化安装；DNS 按参数表解析。
三个域名必须是 HTTPS 专用（模板启用 HSTS，粘性）。

蓝区主机额外准备：

```sh
# Python 3.12+（脚本会自动回填精确补丁版本到 SFSS_EXPECTED_PYTHON_VERSION）
python3 --version

# ClamAV 1.4.5/1.5.3+，仅绑 loopback
apt install clamav clamav-daemon
install -m 0644 deploy/clamav/clamd.conf.example /etc/clamav/clamd.conf   # 按需调整库路径
systemctl enable --now clamav-daemon
clamconf -n | grep -E 'MaxFileSize|MaxScanSize|StreamMaxLength'          # 核对并截图存证

# （可选）yara 双扫描器
apt install yara          # 并准备规则包，见参数表

# 自检
ss -tlnp                  # 确认无 8080 监听
curl --fail --silent --show-error https://sso.example.internal/realms/sfss/.well-known/openid-configuration
```

离线环境必须制度化 ClamAV 病毒库更新（内部 mirror 或审批的离线库导入），
库日期纳入巡检，否则 clamd 健康度与检测能力持续退化。

## 4. 蓝区核心部署

### 4.1 放基础证书（此时只放 4 件，管理面证书 4.3 再放，避免 blue-install 的 nginx -t 被未完成 vhost 卡死）

```
/etc/sfss/tls/blue-fullchain.pem          # 0644
/etc/sfss/tls/blue-key.pem                # 0600
/etc/sfss/tls/zone-gateway-ca.pem         # 0644
/etc/sfss/tls/zone-gateway-ca.crl.pem     # 0644
```

### 4.2 填应答文件并执行安装

按 [生产部署说明](README.md) 在 Keycloak 登记机密客户端。绿、红、管理三个真实门户的 `/v1/auth/sso/callback` 均需精确登记；不能替换成 `sfss.cddk.cn` 的跳转入口地址。管理 vhost 如保留 `9443`，其回调地址也须包含 `:9443`。

```sh
cp deploy/production/answers.example.env /root/sfss-answers.env
vi /root/sfss-answers.env    # 按参数表填写；不启用 YARA 则删除该项；不要填 outbound 专属四项
chmod 0600 /root/sfss-answers.env

cd <仓库目录>   # 必须含 dist/sfss-*.whl 与 requirements-production.txt
./deploy/production/blue-install.sh inbound --answers /root/sfss-answers.env
```

脚本自动完成：账号/0700 数据目录 → venv（先装锁定依赖后装 wheel）→ 导入受控 OIDC 客户端密钥
→ 生成 0600 manifest-hmac → 生成 `/etc/sfss/sfss-inbound.env` → systemd 单元
→ nginx 8443 → `initialize` → 指纹回填 `SFSS_EXPECTED_CONFIG_SHA256`
→ `preflight` → 启动自检（套接字存在、8443 监听、8080 无监听）。

**任何一步失败立即中止排查，不得修改脚本删断言来"跑通"。**

通过标准：

```sh
systemctl is-active sfss-inbound                 # active
ls -l /run/sfss-inbound/sfss.sock                # 0660
ss -tln | grep -E ':8443 |:8080 '                # 只有 8443
ls /root/sfss-inbound-preflight-*.json           # 归档进发布证据
```

### 4.3 安装管理面 vhost（方案B）

```sh
# 放管理面证书（蓝区 /etc/sfss/tls/ 增量 6 件）
# admin-fullchain.pem(0644) + admin-key.pem(0600)              <- admin-in 服务端证书
# admin-gateway-client.pem(0644) + admin-gateway-client-key.pem(0600)  <- CN=sfss-admin-gateway
# blue-ca.pem(0644) + blue-ca.crl.pem(0644)                    <- 回环 proxy_ssl 校验用

# 装配置（先把 server_name / allow 网段替换为参数表的批准值）
install -m 0644 deploy/nginx/blue-admin-inbound.conf      /etc/nginx/sfss/blue-admin.conf
install -m 0644 deploy/nginx/sfss-in-admin-onblue-proxy.inc /etc/nginx/sfss-in-admin-onblue-proxy.inc
vi /etc/nginx/sfss/blue-admin.conf     # 核对 server_name 与 allow 网段
nginx -t && systemctl reload nginx
ss -tln | grep 9443
```

注意：**不要执行** `gateway-install.sh admin ...`（那是独立 admin-gw 用的）；
也不要把独立版 `sfss-in-admin-proxy.inc` 装到本机。

## 5. 网关部署（两台各执行）

```sh
# green-gw：先放 6 个证书
# /etc/sfss/tls/green-inbound-fullchain.pem + green-inbound-key.pem(0600)
# /etc/sfss/tls/green-gateway-client.pem + green-gateway-client-key.pem(0600)   CN=sfss-green-gateway
# /etc/sfss/tls/blue-ca.pem + blue-ca.crl.pem
./deploy/production/gateway-install.sh green <蓝区IP> inbound green-in.example.com

# red-gw：同理，red-gateway-client.pem CN=sfss-red-gateway
./deploy/production/gateway-install.sh red <蓝区IP> inbound red-in.example.com
```

脚本自动校验客户端证书 CN 精确匹配、基于仓库模板生成配置（方法/路由白名单原样保留）、
`nginx -t` 通过才 reload。

## 6. 防火墙落地（放行业务前完成，default-deny 其余一切）

| 放行 | 源 → 目的:端口 |
|---|---|
| ✓ | green-gw → 蓝区IP:8443 |
| ✓ | red-gw → 蓝区IP:8443 |
| ✓ | 管理网段 → 蓝区IP:9443 |
| ✓ | 蓝区IP及门户用户浏览器 → Keycloak:443 |
| ✓ | 绿区终端 → green-gw:443 |
| ✓ | 红区侧终端 → red-gw:443 |

逐条负向实测并存证（画图不算验收）：

- 绿/红用户网段 → 蓝 8443、9443：不通
- green-gw ↔ red-gw 互访：不通
- 任意机器 → 蓝 3310（clamd）：不通（仅本机 loopback）
- 非管理网段 → 蓝 9443：不通
- 蓝 → 外网/PyPI：不通

## 7. 业务开通

1. 管理网终端浏览器打开 `https://admin-in.example.com:9443/admin`，
   用引导管理员账号经 Keycloak 登录，并另行验证本地应急口令。
   **预检不代替浏览器授权码登录验收。**
2. 绿区登录 `https://green-in.example.com/green`、红区登录
   `https://red-in.example.com/red` 用同一个普通企业账号验证登录。
3. 自动化摆渡（可选）：管理台为 green 发送方（`green`/`inbound_upload`）与
   red 接收方（`red`/`inbound_download`）创建服务身份并签发最窄 token（≤30天）；
   Agent 端配置 `SFSS_AGENT_PRODUCTION=true`、`SFSS_AGENT_TOKEN_FILE`（0600）、CA/客户端证书。
   生产 Agent 拒绝裸 token/HTTP/未签名下载——报错即部署错误，不要绕过。

## 8. 放行前验收（全部存证，对照 docs/PRODUCTION_ACCEPTANCE.md）

- [ ] 三台 `nginx -t`；`systemd-analyze security sfss-inbound.service`；监听清单无多余端口
- [ ] mTLS 负向：无证书 / 错 CA 签发证书 / 已吊销证书 → 蓝 8443 全部拒绝
- [ ] 会话跨入口绑定：任一入口签发的 cookie 用于另一入口 → 401（green/red/admin 三组合都测）
- [ ] Keycloak 企业账号登录；AD 禁用同步后无法新登录；既有 SFSS 会话可撤销
- [ ] EICAR 上传 → 拒收/隔离；YARA 测试规则命中（如启用）
- [ ] 大文件 multipart 断点续传（中途断开再 complete）
- [ ] `kill -9` sfss 核心后隔离对象恢复或保持隔离（fail-closed）
- [ ] 绿区上传 → 红区下载全链路；释放文件 0400 只读；下载不 follow symlink
- [ ] 第 6 节防火墙负向记录齐全
- [ ] 备份/恢复演练（停机窗口）：`backup` → 新目录 `restore`（绝不原目录覆盖）→ `verify`
- [ ] 审计导出 + `verify-audit-export`（SHA-256/链头/事件数独立核对）
- [ ] 配置漂移演练：人为改 env 一项 → 数据面 503 → 按第 10 节流程恢复
- [ ] 方案B差异项：非管理网段访问 9443 被拒（nginx allow/deny + 防火墙双保险）

## 9. 上线切换与运维就绪

- 监控：Prometheus 抓 `https://admin-in.example.com:9443/ready|/metrics`。
  必配告警：`/ready` 非 200、`sfss_scanner_up`=0、扫描任务堆积 failed/queued、
  存储逼近 `SFSS_MIN_FREE_BYTES`、maintenance 停滞、对象滞留中间态超 SLO。
  指标与审计送 SIEM，禁止加用户/项目/文件名标签。
- 备份制度（停机窗口执行）：

```sh
systemctl stop sfss-inbound
/opt/sfss/venv/bin/sfss-admin verify       --data-dir /srv/sfss-inbound
/opt/sfss/venv/bin/sfss-admin export-audit --data-dir /srv/sfss-inbound --output /secure-staging/sfss-inbound-audit-$(date +%F).jsonl
/opt/sfss/venv/bin/sfss-admin backup      --data-dir /srv/sfss-inbound --output /secure-staging/sfss-inbound-$(date +%F).tar
systemctl start sfss-inbound
```

  审计导出每日送 WORM/SIEM；备份每周 + 大变更前，加密离站。
  `/etc/sfss`（证书/env/秘密）、nginx 配置、systemd 单元另做独立配置备份。

- 灰度：先小范围用户试点 3–5 天再全量；首周每日核查审计链与扫描队列。

## 10. 配置变更 SOP（生产运行期必守）

运行期任何配置改动都会使指纹漂移：数据面 503，仅保留登录/只读/回滚通道。
**这是设计门禁，不是故障，不得绕过。**

```sh
# 1. 变更单批准后修改 /etc/sfss/sfss-inbound.env
systemctl stop sfss-inbound
set -a; . /etc/sfss/sfss-inbound.env; set +a
/opt/sfss/venv/bin/sfss-admin config-fingerprint --data-dir /srv/sfss-inbound
# 2. 把输出的新 SHA-256 回填 env 的 SFSS_EXPECTED_CONFIG_SHA256，然后：
/opt/sfss/venv/bin/sfss-admin preflight     # 必须通过
systemctl start sfss-inbound
```

## 11. 升级与回退

- 升级仅前向：`stop → backup → verify → 替换 wheel → verify → 指纹/preflight → start`（第 10 节流程）。
  数据库带模式版本标记，拒绝旧二进制打开新库。
- 链路级回退：关闭网关 443 对外或回收防火墙规则，秒级止血；隔离区文件从未到达红区。
- 系统级回退：`systemctl stop sfss-inbound` + 网关下线；数据用备份在**全新目录**恢复验证
  （`restore --expected-sha256 ... --target /srv/sfss-restore-test`），绝不原目录覆盖。

## 12. 红线

1. 套接字保持 0660 + nginx worker 入 `sfss` 组；数据树 0700；`/etc/sfss` 秘密 0600——不得放宽。
2. 不删脚本断言/CRL 配置来恢复流量；fail-closed 失败就排查根因。
3. 漂移 503 门禁不得绕过。
4. 本手册的三主机拓扑偏离四主机基线，差异（0.2 节）须有安全评审签认记录。
5. 最终放行以 `docs/PRODUCTION_ACCEPTANCE.md` 的**目标环境实测证据**为准，本套件只是自动化模板。
