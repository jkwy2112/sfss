# SFSS 外发系统 Docker 测试环境（红区上传 → 审批 → 绿区下载）

与 `deploy/docker-test/`（入站系统）完全并行的第二套环境，使用独立的网段、
数据目录与测试 PKI，两套可同时运行。nginx 配置直接挂载仓库原始模板
（`blue-core-outbound.conf` / `red-outbound.conf` / `green-outbound.conf`）。

## 拓扑

```
红区网 10.10.30.0/24(internal) -- red-gateway:443 ----\
绿区网 10.10.40.0/24(internal) -- green-gateway:443 ---+-- mTLS --> blue-core:8443 (10.1.21.5)
管理网 10.20.11.0/24(internal) -- admin-gateway:443 --/              └─ Unix socket → sfss(outbound) + ClamAV(10.1.21.10)
```

演练先走开发专用 local 提供者（平台管理员经管理网关决定），再走平台内审批流程：
管理员在管理台配置流程并把审批方式切到“审批流程”，指定审批人 `reader` 在红区门户的
「待我审批」里处理，申请人自己不能审批自己的申请。本地审批的决定仍只接受管理面
（区域门户发来的一律 403）；企业微信中继见 `deploy/production/OUTBOUND.md`。

## 使用

```sh
./gen-certs.sh            # 生成一次性测试 PKI 到 tls/（勿入库、勿外用）
docker compose up -d --build
./test-flow.sh            # 端到端演练（上传→扫描分类→审批→下载 + EICAR/负向 + 平台内审批流程）
```

| 入口 | 地址 | 账号 |
|---|---|---|
| 红区上传门户 | https://127.0.0.1:8446（区域内 `red-out.sfss.example.internal/red`） | alice / alice123 |
| 绿区下载门户 | https://127.0.0.1:8447（`green-out.sfss.example.internal/green`） | alice / alice123 |
| 管理审批台 | https://127.0.0.1:8448（`admin-out.sfss.example.internal/admin`） | admin / admin123 |
| 浏览器工作站 | http://127.0.0.1:3004 红区上传 / 3005 绿区下载 / 3006 管理审批 | 同上 |

演练脚本会自动：启用外发策略（local + GENERAL）、放行红区客户端网段
10.10.30.0/24 与宿主机代理 10.1.21.1 的上传来源。浏览器工作站的门户首页与
测试 CA 信任已预置；传文件用 KasmVNC 工具栏的上传/下载按钮。

## 已知差异（与入站环境对照）

- 外发管线对染毒文件置为 `quarantined`（隔离待管理员重扫/过期），入站为 `rejected`
- 网关模板放行 `GET /v1/outbound/{id}` 但核心无该单条路由（边缘返回 404，无害）；
  状态查询使用列表接口 `GET /v1/outbound`
