---
name: sfss-theme
description: SFSS 前端固定色调规范。基础令牌与双主题机制采用 XTUI（星拓微电子门户）规范；本 skill 在其上固化 SFSS 控制台的语义映射（区域/状态/深色面板）。为 SFSS 构建、修改或评审任何网页时必须采用。
---
# SFSS 前端主题（XTUI 基线 + SFSS 语义映射）

所有 SFSS Web 交付物——`src/sfss/web/` 下的页面、新增门户/管理页/导航页/Agent 界面、演示页——**必须**采用本规范。唯一实现来源是 `src/sfss/web/styles.css`。

## 0. 与 XTUI 的关系（2026-11 起）

- **基础令牌与双主题机制以 XTUI 规范为准**（skill `xtui` / `references/tokens.css`）：`--xt-*` 语义令牌、亮/暗双主题（`color-scheme` + `data-theme` 手动覆盖 + `prefers-color-scheme` 回退 + localStorage 持久化 + 防闪白内联脚本）、字体（思源黑体栈）、间距/圆角/尺寸阶梯、焦点环（3px `--xt-accent-strong` offset 4，仅 `:focus-visible`）。
- 改令牌值必须同步 XTUI 的 `tokens.css` 与本 skill；**不得自造近似色**。
- 本 skill 固化 XTUI 之上的 **SFSS 领域映射**（区域语义、状态标签、深色面板），这是 SFSS 特有、XTUI 不覆盖的部分。

## 1. SFSS 语义映射（唯一事实来源：`styles.css`）

### 区域徽标 → XTUI 语义令牌（区域是领域概念，不随品牌色漂移）

| 区域 | 令牌 |
|---|---|
| 绿区 `.zone.green` | `--xt-success-text` / `--xt-success-tint` |
| 红区 `.zone.red` | `--xt-error-text` / `--xt-error-tint` |
| 管理区 `.zone.admin` | `--xt-info-text` / `--xt-info-tint` |
| 开发控制台 `.zone.development` | `--xt-text-muted` + 虚线 `--xt-border` |

### 状态标签（文字+颜色双标识，映射 XTUI 状态语义）

| 状态 | 令牌 |
|---|---|
| 已放行 `released`/`released_to_green` | success |
| 待扫描/扫描中 `pending_scan`/`scanning` | info（处理中） |
| 隔离/待审批/已分类/已批准 | brand tint + brand-text（待处理/警示） |
| 拒绝/过期/审批拒绝 | error |

### 导航面板与登录品牌区（随主题自动切换）

顶栏/侧边导航/Toast/登录品牌 Hero **全部跟随主题**：浅色=暖灰浅底（`--hero-gradient` 暖白渐变）+ **彩色横版 Logo**，深色=暖黑 + **白色横版 Logo**（双 `<img>` CSS 显隐，勿把彩色版调暗充当暗色版）。导航激活态用 `--xt-brand-tint` 底 + `--xt-brand-text` 字 + `--xt-accent-strong` 左指示条；侧边栏底色 `--panel-nav`（亮 `#FBF9F6` / 暗 `#16110F`，按主题字面定义）。登录 Hero 渐变 `--hero-gradient` 同样按主题字面定义。

## 2. 组件规则（SFSS 侧补充）

- **主按钮** `.primary`：`--xt-brand` 底白字，桌面 `min-height:48px`、手机 ≥44px；每个区域只放一个主按钮。次按钮白底 `--xt-border` 边框，hover 红边红字（`--xt-accent-strong`/`--xt-brand-text`）。
- **表格**：表头 `--xt-bg` 底 + `--xt-text-muted` 字；行 hover `--tbl-hover`；无边框线用 `--xt-divider`。
- **对话框**：`background: var(--xt-surface)`、`color: var(--xt-text)` 覆盖 UA 白底；`::backdrop var(--xt-backdrop)`。
- **数字/日期/哈希**：`font-variant-numeric: tabular-nums`。
- **字号下限 13px**；正文 14、区块标题 16、页面标题 26（数据密集控制台取值，均 ≥13）。
- 新页面**只消费 `--xt-*` 与上表 SFSS 语义令牌**，禁止新硬编码色值。

## 3. 新页面交付清单

- [ ] 颜色全部来自 `--xt-*` / SFSS 语义映射，无自造色值
- [ ] 红字暗色下用 `--xt-brand-text`（暗色自动提亮），无写死 `#C00000` 文字
- [ ] 登录 Hero 与导航面板随主题切换；深底一律白色横版 Logo，浅底彩色横版，对比度达标
- [ ] 状态文字+颜色双标识；每区域一个主按钮；橙不做按钮
- [ ] 按钮桌面 48 / 手机 ≥44；`prefers-reduced-motion`、`prefers-color-scheme` 生效
- [ ] 正文 ≥13px、对比度 ≥4.5:1；两主题切换后无不可读元素
