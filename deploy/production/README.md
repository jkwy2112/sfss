# SFSS 生产部署套件（两系统拆分）

> SFSS v1 通过 Keycloak OIDC 登录，不连接 LDAP。企业目录联邦只在 Keycloak 配置。

本目录提供在实际四区网络中部署 SFSS 的脚本与操作说明。生产按 [deploy/README.md](../README.md) 的两系统拆分执行，**每台蓝区主机只运行一个单用途系统**：

| 系统 | 数据流 | 蓝区主机名 | 数据目录 | 套接字 |
|---|---|---|---|---|
| 入站 inbound | 绿区上传 → 隔离 → 扫描 → 释放 → 红区下载 | `blue-in-sfss.internal` | `/srv/sfss-inbound` | `/run/sfss-inbound/sfss.sock` |
| 外发 outbound | 红区上传 → 隔离 → 扫描 → 分类 → 审批(中继) → 绿区下载 | `blue-out-sfss.internal` | `/srv/sfss-outbound` | `/run/sfss-outbound/sfss.sock` |

两系统**不得**共享数据库、数据目录、`/etc/sfss` 秘密、HMAC 密钥、网关凭据或 OIDC 客户端凭据。

本套件包含：

- `blue-install.sh` —— 蓝区主机安装（账号/venv/证书校验/秘密/env/systemd/nginx + 初始化→指纹→预检→启动）
- `gateway-install.sh` —— 绿/红/管理网关安装（严格生产：mTLS + 蓝区 CA + CRL 缺一不可）
- `answers.example.env` —— 蓝区安装应答文件模板

---

## 1. 主机与端口规划

| 主机 | 区域 | 需开放 | 说明 |
|---|---|---|---|
| blue-in / blue-out | 蓝区 | 仅网关→8443(mTLS) | nginx mTLS 入口 + sfss(Unix 套接字) + 本机 clamd 3310(loopback) |
| green-gw | 绿区 | 443 对外 | 入站上传门户 + 外发下载门户（两个域名可同机） |
| red-gw | 黄区红侧 | 443 对外 | 入站下载门户 + 外发上传门户 |
| admin-gw | 黄区管理网 | 443 仅管理网段 | 管理面/回调/监控（CIDR 白名单） |
| 审批中继 | 黄区集成网 | — | 独立部署，持有 WeCom 凭据，仅对接 outbound 系统 |

防火墙默认全拒，仅放行：绿/红/管理网关→蓝 8443；用户浏览器和蓝核→Keycloak HTTPS；蓝核→扫描端口(本机)；蓝核(outbound)→审批中继 443；连接器→管理网关回调路径。**必须实测** 绿↔红、用户↔蓝 无路由（画图不算验收）。

蓝区主机要求：Ubuntu 24.04（Python 3.12+）、nginx、ClamAV 1.4.5/1.5.3+（`clamd.conf.example` 仅绑定 loopback）、Keycloak HTTPS 可达且证书链受系统信任、8080 无监听。

## 2. PKI 签发与放置

按 [deploy/CERTS.md](../CERTS.md) 签发（示例命令见该文档）。生产强制项：

| 蓝区 `/etc/sfss/tls/` | 网关 `/etc/sfss/tls/` |
|---|---|
| `blue-fullchain.pem`、`blue-key.pem`(0600) | `<zone>-<sys>-fullchain.pem`、`-key.pem`(0600) |
| `zone-gateway-ca.pem`、`zone-gateway-ca.crl.pem` | `<zone>-gateway-client.pem`+key（CN 精确为 `sfss-green/red/admin-gateway`） |
| | `blue-ca.pem`、`blue-ca.crl.pem` |

网关 CA 与蓝区 CA 分开管理；CRL 由 PKI 自动化分发，过期/缺失即生产事故，**禁止**通过删 `ssl_crl` 恢复流量。

## 3. 构建制品

在受控构建机（不直连 PyPI，走审批镜像）：

```sh
python3 -m pip wheel --no-deps -w dist .
sha256sum dist/sfss-*.whl   # 记入发布单
```

传入部署机：`dist/sfss-*.whl`、`requirements-production.txt` 和本仓库 `deploy/`。按需执行 `sfss-admin release-manifest` 归档证据。

## 4. 蓝区部署（两台主机各执行一次，各用各的应答文件）

在已有 Keycloak realm 中为 inbound、outbound 分别创建机密 OIDC 客户端。启用授权码流程和 PKCE S256，关闭 Direct Access Grants；登记每个实际门户的精确 `/v1/auth/sso/callback` URL，不使用通配符。将客户端密钥分别交付为 root 所有的 0400 或 0600 文件。`SFSS_BOOTSTRAP_ADMINS` 填受控的 Keycloak 用户名。

```sh
# inbound 主机
cp answers.example.env /root/sfss-answers.env && vi /root/sfss-answers.env   # 填写，chmod 0600
./blue-install.sh inbound  --answers /root/sfss-answers.env

# outbound 主机（另填一份，含审批中继四项）
./blue-install.sh outbound --answers /root/sfss-answers.env
```

脚本自动完成 README 规定的 drill：建号/0700 数据目录 → venv（先装锁定依赖再装 wheel）→ 校验证书/CN → 生成 0600 HMAC 秘密 → 生成 env（回填 Python 版本、CA/规则 SHA-256）→ 装 systemd 单元 → nginx(8443 mTLS→套接字) → `initialize` → `config-fingerprint` 回填 → `preflight` → 启动并自检（套接字存在、8443 监听、8080 无监听）。

任何一步失败即中止（fail-closed），不得删除断言来"跑通"。预检 JSON 存于 `/root/sfss-<sys>-preflight-*.json`，归档到发布证据。

## 5. 网关部署（对应区域 VM 上）

```sh
./gateway-install.sh green <蓝区IP> inbound  green-in.example.com
./gateway-install.sh red   <蓝区IP> inbound  red-in.example.com
./gateway-install.sh red   <蓝区IP> outbound red-out.example.com
./gateway-install.sh green <蓝区IP> outbound green-out.example.com
./gateway-install.sh admin <蓝区IP> outbound admin-out.example.com --cidr 10.20.10.0/24
./gateway-install.sh admin <蓝区IP> inbound  admin-in.example.com  --cidr 10.20.10.0/24
```

脚本校验证书齐全、客户端证书 CN 精确匹配后，基于仓库模板生成配置（方法/路由白名单原样保留），`nginx -t` 通过才 reload。

## 6. 配置变更流程（重要）

生产运行期任何配置改动都会使指纹漂移：数据面 503，仅保留登录/只读/回滚通道。正确流程：

1. 修改 `/etc/sfss/sfss-<sys>.env` 或管理台配置（变更单批准）
2. `systemctl stop sfss-<sys>`
3. `set -a; . /etc/sfss/sfss-<sys>.env; set +a`
4. `/opt/sfss/venv/bin/sfss-admin config-fingerprint --data-dir /srv/sfss-<sys>` → 新哈希回填 env
5. `/opt/sfss/venv/bin/sfss-admin preflight`（必须通过）
6. `systemctl start sfss-<sys>`

## 7. 验收测试（放行流量前全部完成并存证）

- `nginx -t`、`systemd-analyze security sfss-<sys>.service`、监听清单（无 8080/无多余端口）
- mTLS 负向：无证书/错 CA/被吊销证书访问蓝 8443 全部拒绝
- 区域入口绑定：任一入口签发的会话用于另一入口返回 401
- 验证真实企业账号经 Keycloak 登录、禁用后无法新登录，并单独验证 SFSS 既有会话的撤销；EICAR 拒收；YARA 测试规则命中
- 在停机窗口以 `sfss` 用户运行 `sfss-admin init-admin --data-dir /srv/sfss-<sys>`，核对输出用户名后验证平台管理员应急口令
- 大文件 multipart 中断续传；断电/kill -9 后隔离对象恢复或隔离
- 防火墙绕过：绿→红、绿→蓝、红→蓝、用户→蓝 逐条实测不通
- 备份/恢复演练（第 8 节）与审计导出校验
- 外发系统：审批中继重放/乱序/伪造/丢回调测试（见 APPROVAL_RELAY_PROTOCOL.md）

## 8. 备份与审计导出演练（停机窗口，逐系统独立执行）

```sh
systemctl stop sfss-inbound
/opt/sfss/venv/bin/sfss-admin verify       --data-dir /srv/sfss-inbound
/opt/sfss/venv/bin/sfss-admin export-audit --data-dir /srv/sfss-inbound --output /secure-staging/sfss-inbound-audit-$(date +%F).jsonl
/opt/sfss/venv/bin/sfss-admin backup      --data-dir /srv/sfss-inbound --output /secure-staging/sfss-inbound-$(date +%F).tar
systemctl start sfss-inbound
```

记录导出的 SHA-256、链头、事件数并送 WORM/SIEM；备份按组织流程加密离站。恢复演练必须用全新空目标（`restore --expected-sha256 ... --target /srv/sfss-restore-test`）。

## 9. 升级与回滚

升级仅前向：`stop → backup → verify → 替换 wheel → verify → 指纹/preflight → start`（第 6 节流程）。数据库带模式版本标记，拒绝旧二进制打开新库。回滚 = 用备份在新目录恢复验证，不在原目录覆盖。

## 10. 红线

1. 两系统永不共享任何秘密/数据/凭据；发现混用痕迹启动即失败，不要绕过。
2. 套接字保持 0660 + 网关用户入 `sfss` 组；不得放宽权限图省事。
3. 数据树 0700；`/etc/sfss` 秘密 0600；CRL 自动化分发。
4. HSTS 已启用，确认 DNS 专用后再放行对外域名。
5. 本套件是部署自动化模板，最终放行以 [docs/PRODUCTION_ACCEPTANCE.md](../../docs/PRODUCTION_ACCEPTANCE.md) 的目标环境证据为准。
