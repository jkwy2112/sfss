# SFSS 统一部署包（P1：单核心 + 每区域网关容器）

> **注意（schema v13）**：LDAP 认证与 LDAP 目录同步已从 SFSS 移除，登录统一经 Keycloak SSO（`SFSS_AUTH_BACKEND=oidc`）。本文中涉及 LDAPS/LDAP 的配置步骤已失效，待按 SSO 改写；历史记录部分保持原样。
>
> **状态（2026-12-17）**：双向的生产路径**不在本目录**。生产部署包 `deploy/docker-production-inbound/` 已支持
> `SFSS_DEPLOYMENT_MODE=bidirectional`，用的是同一套生产工具（配置封存、预检、`verify`、原地升级、访问白名单、
> 网关心跳、按方向的冒烟），见其 `PRODUCTION-DEPLOY.md`「双向部署」与 `docs/BIDIRECTIONAL_DEPLOYMENT_PLAN.md`。
> 本目录保留为 P1 的渲染原型和 `tests/test_deploy_unified.py` 的测试对象，不用于生产。

实现 [架构评估](../../docs/SINGLE_CORE_ZONE_GATEWAY_REFACTOR_EVALUATION.md) 的 P1：单核心容器 + 每隔离区网卡绑定一个网关容器 + 网关互隔离 + 配置模板化。**区域是数据，不是代码**——本目录没有任何区域名常量，一切由区域清单生成。

## 区域清单（唯一事实来源）

`zones.env`（模板见 `zones.env.example`）声明全部区域：

| 字段 | 说明 |
|---|---|
| `SFSS_ZONES` | 区域 id 列表 |
| `SFSS_ZONE_<ID>_KIND` | `data` 或 `management`（信任边界类型） |
| `SFSS_ZONE_<ID>_PROFILE` | 能力档案（路由面）：`data-upload` / `data-download` / `management`，必须与 KIND 匹配 |
| `SFSS_ZONE_<ID>_NIC` | 宿主机绑定该区域的网卡（macvlan parent；本地模式可省略） |
| `SFSS_ZONE_<ID>_SUBNET/_ADDRESS` | 区域网段与网关静态 IP（全局唯一、互不重叠，渲染器强制校验） |
| `SFSS_ZONE_<ID>_CN` | 网关 mTLS 客户端证书 CN（blue 侧区域身份映射，全局唯一） |
| `SFSS_ZONE_<ID>_PORT` | 仅 `SFSS_LOCAL_MODE=true` 时使用的 127.0.0.1 发布端口 |

**新增区域 = 在清单加一组 `SFSS_ZONE_<ID>_*` + 提供证书**。不改 render.py、不改模板、不改 compose——`tests/test_deploy_unified.py::test_adding_a_zone_only_touches_the_manifest` 与 `test_original_zone_outputs_are_byte_identical_after_adding_a_zone` 强制保证这一点（新增区域后既有区域的产物逐字节不变）。

## 生成的拓扑

管理台的「已注册容器」是手工维护的记录，不是 Docker 容器列表。「核心当前有效区域」显示运行时入口及来源：没有托管数据区时采用部署清单；添加首个托管数据区后，启用的托管数据区整体替代清单的数据区，管理入口仍由清单定义。不能停用最后一个启用的托管数据区；删除所有托管数据区会恢复清单。重启沿用相同规则。托管操作不会生成证书、启动网关或修改端口映射。

```text
绿区 NIC ── macvlan zone-<z1> ── <z1>-gateway ── 内部网 gw-<z1>-core ─┐
红区 NIC ── macvlan zone-<z2> ── <z2>-gateway ── 内部网 gw-<z2>-core ─┼── blue(mTLS 入口) ── Unix socket ── core
管理 NIC ─ macvlan zone-<z3> ── <z3>-gateway ── 内部网 gw-<z3>-core ─┘        │
                                                          scanner/identity 网络：clamav / LDAPS
```

- 每个网关容器**只**接入：本区域 macvlan + 本区域独享的 `gw-<zone>-core` 内部网 → **任意两个网关没有共同网络，互不可达**。
- blue 入口加入全部 `gw-<zone>-core`，只经 Unix socket 连核心；核心不接入任何区域网。
- 区域身份只来自网关 mTLS 证书 CN：blue 按清单生成 `CN → 区域` 映射并覆盖 `X-SFSS-Zone` / `X-SFSS-Gateway-Role`；浏览器自报头一律不可信。
- 网关路由面由能力档案决定（默认拒绝，仅代理档案声明的路由）。

## 使用

```sh
cp zones.env.example zones.env   # 按实际网卡/网段/证书 CN 修改
python3 render.py --zones zones.env --check   # 仅校验清单（失败关闭）
python3 render.py --zones zones.env --out rendered/
# 将 rendered/ 内容发布到 HOST_STATE_DIR 对应目录后：
docker compose -f rendered/compose.yaml config   # 干跑校验
```

- **无独立网卡的本地验证**：`SFSS_LOCAL_MODE=true` 并为每区域设置 `PORT`，网关以桥接网络 + `127.0.0.1:<PORT>` 发布，不使用 macvlan。
- 证书放置：`HOST_STATE_DIR/tls/<zone>/server.pem`、`server-key.pem`、`gateway-client.pem`、`gateway-client-key.pem`、`blue-ca.pem`、`blue-ca.crl.pem`；blue 用 `tls/blue/`（server + gateway-ca）。参见 [../CERTS.md](../CERTS.md)。

### 外发审批与审批邮件

外发审批可以在平台内逐级完成（规则与页面见[入站部署手册的“外发审批与审批邮件”](../docker-production-inbound/PRODUCTION-DEPLOY.md#外发审批与审批邮件)）：
平台管理员在管理台「系统」→「审批流程」页配置流程，在「通道策略」里把外发的审批方式选为“审批流程”。
审批人是域用户，在数据区门户的「文件传输」→「待我审批」里处理：`data-upload` 与 `data-download` 两个能力档案都放行
`GET /v1/approvals/pending`（只读）与 `POST /v1/outbound/<id>/decision`（只写），谁能决定由核心判定；管理接口仍只经管理面。

邮件通知是可选的，邮件账号的口令不进数据库。本部署包把 `HOST_SECRETS_DIR` 只读挂进核心的 `/run/credentials/sfss`：
在 `core.env` 里写 `SFSS_SMTP_PASSWORD_FILE=/run/credentials/sfss/smtp-password`，再把口令文件（单行、属主 10001、权限 0400）
放进该目录即可。核心只在真的要发信时才读这个文件，换口令后不需要重启。

## 验收要点（上线前必须取证）

1. 宿主机防火墙 default-deny FORWARD：从每个网关容器实测无法到达其他区域的 macvlan 网段（macvlan 不经宿主机转发，但仍需验证无路由绕过）。
2. 伪造网关身份：用错误 CN 的客户端证书访问 blue 8443 必须被拒（`invalid → 403`）。
3. 网关直连核心：确认核心仅监听 Unix socket，无 TCP 监听。
4. 每区域从其网关实测登录/传输/下载，并验证会话区域绑定拒绝跨区重放。

## 范围与后续

- **后端区域已注册表化（P3 已实施）**：核心容器设置 `SFSS_ZONES`（语法见 `src/sfss/zones.py`）即可使用任意区域名。渲染器会从本清单生成 `rendered/zone-registry.env`（含对应 `SFSS_ZONES` 行），并入核心 `core.env` 即可让后端与网关路由面使用同一份区域定义。
- 单核心生产运行使用 `SFSS_DEPLOYMENT_MODE=bidirectional` + `SFSS_ACCEPT_UNIFIED_FAULT_DOMAIN=1`（见评估文档 P2）。
- P1 与现有 `docker-production-inbound` 包并存：后者仍是当前生产路径，迁移按评估文档的分阶段计划执行。
