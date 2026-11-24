# SFSS 区域统一门户测试环境（方案 B）

> **注意（schema v13）**：LDAP 认证与 LDAP 目录同步已从 SFSS 移除，登录统一经 Keycloak SSO（`SFSS_AUTH_BACKEND=oidc`）。本文中涉及 LDAPS/LDAP 的配置步骤已失效，待按 SSO 改写；历史记录部分保持原样。

在**不改任何应用代码**的前提下，让每区用户从一个入口使用两个方向：

```
红区工作站 ──> http://portal.sfss.example.internal/（纯静态页）
                ├─ 入站系统·入站文件下载  https://red-in.sfss.example.internal/red
                └─ 外发系统·外发文件上传  https://red-out.sfss.example.internal/red
绿区工作站 ──> http://portal.sfss.example.internal/（纯静态页）
                ├─ 入站系统·入站文件上传  https://green-in.sfss.example.internal/green
                └─ 外发系统·外发文件下载  https://green-out.sfss.example.internal/green
```

## 设计要点（为什么是"静态页 + 双子域"）

- 门户页**零 API、零会话**：只是导航卡片，不存在合并登录态的同源面
- 两套系统继续以**独立子域**服务，浏览器跨源隔离完整保留——任一门户的
  页面缺陷无法被用于访问另一方向；服务器侧两系统隔离（库/路由/令牌）不动
- 代价：两套系统各登录一次（生产同为 LDAP，同一套凭据输两次）
- 生产部署模式（静态 vhost 样例与安全说明）见
  [deploy/production/README.md](../production/README.md) 的"区域统一门户"章节

## 使用

前置：两套测试环境都在运行（本环境以外部网络方式接入它们的区域网络）：

```sh
cd ../docker-test          && docker compose up -d      # 入站系统
cd ../docker-test-outbound && docker compose up -d      # 外发系统
docker compose up -d --build
./verify-zone-portal.sh
```

| 入口 | 地址 |
|---|---|
| 红区统一门户工作站 | http://127.0.0.1:3007 |
| 绿区统一门户工作站 | http://127.0.0.1:3008 |

工作站浏览器已预置两套系统的测试 CA 信任与门户首页；上传/下载文件用
KasmVNC 工具栏按钮。账号：入站系统 alice/alice123（admin/admin123 管理）；
外发系统同用户名（两套库独立，账号需分别登录）。

## 容器构成

| 容器 | 作用 |
|---|---|
| red-portal-web / green-portal-web | 静态门户页，挂在两套环境同区域的 internal 网络上（DNS 别名 portal.sfss.example.internal） |
| red-workstation / green-workstation | 区域浏览器工作站，只接入本区域的两个网络（到不了 blue/管理面/对向区域） |
| red-console / green-console | socat 控制台代理（internal 网络容器不能直接发布端口） |
