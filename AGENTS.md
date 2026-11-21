# SFSS — Agent 工作指南

区域隔离的受控文件摆渡系统。绿区上传 → 隔离存储 → 异步杀毒 → 放行缓冲 → 红区只读下载；外发方向对称。v1 为 SQLite + 标准库 HTTP 单体，V2 为 PostgreSQL + FastAPI 独立栈。

## 命令

```sh
# CI 等价全套检查（提交前必跑）：unittest + 全量 py 编译 + node --check app.js + JS 冒烟
scripts/check.sh

# 起服务（src 布局，包未安装，必须 PYTHONPATH=src）
PYTHONPATH=src SFSS_DATA_DIR=/tmp/sfss-dev python3.14 -m sfss.server --port 8080

# 单个测试
PYTHONPATH=src python3.14 -m unittest tests.test_http.HttpTest.test_web_console_and_local_login

# 首次启动（新 data dir）必须初始化管理员密码，否则一切登录被拒
PYTHONPATH=src python3.14 -m sfss.operations init-admin --data-dir /tmp/sfss-dev
```

- CI 矩阵是 Python 3.12/3.13/3.14；本地开发惯用 `python3.14`。生产模式强制 ≥3.12 且精确补丁版本。
- `SFSS_DATA_DIR` 默认 `./var`。data dir 里 `runtime.lock` 防止双实例；进程被 SIGKILL 后残留锁要手动删，否则报 "SFSS data directory is in use"。
- 服务默认只绑 `127.0.0.1`（`--host` 可改）。后台常驻要用 `setsid ... &`：普通 `nohup ... &` 在宿主 shell 退出后仍会被回收，这是"服务莫名掉了"的常见原因。
- 默认 `SFSS_DEV_USERS=admin:admin` 只种 admin；alice/reader 等测试用户需显式设置环境变量才会（重新）创建。

## 测试

- 全量约 707 项，**skip ~239 是常态**（ClamAV/LDAP/V2/S3 等可选依赖未安装），只看 FAILED。
- `db.py` 的 `SCHEMA_VERSION` 改动后，`tests/test_zones.py` 里 `assertEqual(N, store.schema_version())` 要同步加一。
- 测试各自建临时 data dir，互不干扰，但**不要**在跑测试时占用 8080 或共享 data dir。

## v1 后端（src/sfss/server.py）

- 全部路由在 `make_handler` → `dispatch` 的巨型 if 链里，路径按段列表匹配（如 `path[:3] == ["v1","admin","users"]`）。复杂业务抽成 `Handler` 上的 `_handle_xxx` 独立方法，不要往 dispatch 里堆。
- server.py 顶层导入刻意精简——**没有 `re`**。新 handler 用到 `re` 时先加导入，否则运行时 NameError 变成 500 `{"error":"internal server error"}`。
- 排查 500：查 `audit_events` 表 `action='request.error'` 的 `details` 拿真实异常类型（IntegrityError/ValueError/UnboundLocalError 一目了然）。
- `store.transaction(stmts)` 每条语句必须是 `(sql, args)` 二元组；**无参数也要传空元组 `()`**，缺了会 ValueError。
- schema 是单常量 `db.py SCHEMA_VERSION`，`Store.initialize()` 幂等迁移且 fail-closed。迁移中途进程被杀可能留下半迁移状态——新增迁移要幂等（v9 的角色补齐就是修这种半迁移）。
- 用户删除有 FK 约束：文件归属改指到占位用户 `system:deleted`（disabled、service 类型）；前端按 `system:` 前缀隐藏该用户。

## 角色与区域（数据驱动，勿写死）

- 角色全部存数据库 `roles` 表（schema v9 种子 8 个默认角色）；`is_system=1` 只有 `admin`，不可删/不可去掉 `*`/不可停用。权限检查统一走 `src/sfss/roles.py` 的 `has_page/can_approve/can_transfer/is_admin`。
- `users.global_admin/approver` 是兼容旧代码的缓存标志，角色更新时后端自动同步；前端以 `/v1/me` 的 `role_permissions` 为准。
- 前端**不得硬编码**角色列表/角色说明/角色下拉选项——一律从 `/v1/admin/roles` 动态渲染（`rolesCache` / `syncRoleOptions`）。
- 区域是数据不是代码：`SFSS_ZONES` 注册表（`id:kind:capability,...`），加区域 = 注册表条目 + 网关容器，零后端改动；非法 spec 启动即 fail-closed。

## 前端（src/sfss/web/）

- CSP 是 `style-src 'self'` + `script-src 'self'`：**禁止内联 style、内联 script、onclick**。样式用 `styles.css` 类，事件用 `addEventListener`（统一可选链 `?.`），DOM 查询用 `$()`。
- 整个控制台是单文件 `app.js`（约 1200+ 行压缩风格），改完必跑 `node --check src/sfss/web/app.js`（CI 里有）。
- 后端布尔字段以 SQLite 整数返回（0/1）。前端判断必须 `x === 1 || x === true`，写 `x !== false` 会把 `0` 当真——已经踩过一次（管理员看到文件传输导航）。
- 用户/角色管理的表单是统一 slide-in 抽屉（`#user-form`、`#role-form`），列表行按钮 `openDrawer(id)` 打开；新增和编辑共用同一抽屉。

## 部署模式与 V2

- `SFSS_DEPLOYMENT_MODE`：`combined`（开发默认）/ `inbound` / `outbound` / `bidirectional`。生产模式有一组 fail-closed 校验（拒绝 combined、拒绝另一方向的历史数据、令牌 TTL 上限等），改动 settings/policy 相关代码时留意 `create_runtime` 的启动校验。
- V2 多区域栈（`api_v2.py`、`pg_*.py`、`v2_*.py`）是 FastAPI + PostgreSQL，依赖 extra `sfss[v2]`，与 v1 SQLite 代码路径完全独立；大部分相关测试在无 psycopg 环境下 skip。
- 生产部署包在 `deploy/docker-production-inbound/`（两系统隔离拓扑）与 `deploy/docker-unified/`（清单渲染的单核双向）；合并两库用 `scripts/unify_merge.py`（先 `--dry-run`）。

## 关键文件

| 文件 | 内容 |
|---|---|
| `src/sfss/server.py` | v1 全部 HTTP 路由 + Handler（约 2200 行） |
| `src/sfss/db.py` | schema 定义与迁移（`SCHEMA_VERSION`） |
| `src/sfss/roles.py` | 角色表读写与权限判定 |
| `src/sfss/service.py` | 业务层（上传/扫描/放行/外发） |
| `src/sfss/config.py` | `Settings` 与全部 `SFSS_*` 环境变量 |
| `src/sfss/web/{index.html,app.js,styles.css}` | 控制台前端 |
| `tests/` | unittest；`tests/test_web_admin.js` 是 JS 冒烟 |
| `docs/` | 架构、验收、协议文档（PRODUCTION_ACCEPTANCE 是发布闸门） |
