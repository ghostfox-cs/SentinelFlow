# SentinelFlow Frontend Design System — Ghostfox 2.0

## 1. Design Philosophy

SentinelFlow 的分析员调查工作台（`/analyst`）采用 **Ghostfox 2.0** 设计语言，遵循 **90% 现代安全调查工具效率 + 10% 克制东方狐影辨识度** 的配比原则：

- **90% 现代调查工作台体验**：借鉴 Linear / Vercel / Raycast 的高信息密度与清晰层级，采用三栏主从布局、键盘优先命令面板（`⌘K` / `Ctrl+K`）、等宽技术字段、斜纹覆盖缺口警示带（Coverage Gap Hatch）与 2D 四层攻击泳道图谱。
- **10% 克制的 Ghostfox 品牌识别**：极简单线几何狐首徽标、朱红/竹青/琥珀/靛青克制色板、紧凑型状态微章（`[证]`、`[待]`、`[否]`、`[验]`、`[缺]`、`[失]`），以及纯 Canvas 零依赖的 3D 睡狐入场动效。
- **反冗余原则**：不使用仿古宣纸肌理、大面积水墨山水、仿古石印或纯装饰性 3D 证据图谱；所有视觉元素均服务于证据可核验性与调查结论的可审计性。

---

## 2. Visual Tokens & Theming

前端同时支持 **Obsidian Dark（默认深色）** 与 **Warm Alabaster Light（暖白浅色）** 双主题，通过 `:root` 与 `:root[data-theme="light"]` CSS 变量切换，零外部字体或 CSS CDN 依赖。

| Token | Obsidian Dark | Warm Alabaster Light | 用途 |
| :--- | :--- | :--- | :--- |
| `--bg` | `#0D0F12` | `#F7F6F2` | 页面主画布 |
| `--surface` | `#15181E` | `#FFFFFF` | 卡片、顶栏与面板容器 |
| `--sidebar` | `#111419` | `#F1EFEA` | 左侧案件快照导航栏 |
| `--fg` | `#F1F5F9` | `#181A1F` | 主正文与标题 |
| `--muted` | `#8F98A8` | `#636975` | 次要说明、时间戳与字段标签 |
| `--border` | `#242934` | `#E3E0D8` | 1px 细分隔线与卡片边框 |
| `--fox` (Fox Vermilion) | `#E05A47` | `#D14A38` | 主品牌强调、告警节点、关键交互 |
| `--sage` (Bamboo Sage) | `#34B37E` | `#1F8A5E` | 证据支持（`supported`）、完整性通过（`verified`） |
| `--amber` (Warm Amber) | `#E5A93C` | `#B87D14` | 待核实（`needs_verification`）、覆盖缺口 |
| `--indigo` (Slate Indigo) | `#6384B8` | `#466699` | 证据引用胶囊、网络层节点与关联边 |

### Typography & Micro-Seals

- **正文字体**：`"Inter", "Noto Sans SC", "Microsoft YaHei", system-ui, sans-serif`
- **技术等宽**：`ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`（用于 `snapshot_id`、`evidence_ref`、UTC 时间戳、SHA-256 摘要、`run_id`）
- **状态微章（18–22px）**：
  - `[证]`：证据支持（`supported`，Bamboo Sage）
  - `[待]`：待核实 / 门控阻断结案（`needs_verification`，Warm Amber）
  - `[否]`：现有证据不支持（`not_supported_by_current_evidence`，Muted Slate）
  - `[验]` / `[缺]` / `[失]`：证据字节级完整性核验状态（`verified` / `missing` / `failed`）

---

## 3. Console Information Architecture (`/` → `/analyst`)

访问根路径 `http://127.0.0.1:8000/` 默认直接重定向至调查工作台（`/analyst`）；演练实验室（`/lab`）同步采用 Ghostfox 2.0 视觉并提供 `← 返回调查工作台`（`/lab/console`）一键返回。

工作台采用 **顶栏 + 三栏主从布局（Left Cases / Center Investigation / Right Evidence Inspector）**，所有数据直接绑定只读 API `/api/v1/cases/*`：

```text
+---------------------------------------------------------------------------------+
| [Fox Icon] SentinelFlow / <case_id>   [⌘K 搜索案件]   [↺ 入场] [深/浅] [导出包] [实验室↗] |
+------------------+-------------------------------------------+------------------+
| 左侧：冻结案件快照 | 中间：调查结论条 + 充分性门控 + 四标签页     | 右侧：字节级证据   |
| - 搜索与状态筛选  |   [1] 2D 四层攻击泳道图谱 + 连续时序回放条  |   核对面板        |
| - 快照列表        |   [2] UTC 事件时间线(分页) + 证据绑定主张   | - 完整性横幅      |
| - 加载更多        |   [3] 竞争假设矩阵 + 报告核验(expected_run) | - 来源/行号/SHA   |
|                  |   [4] Policy 审计轨迹 + 调查包导出(JSON)   | - 原文下载(raw)   |
+------------------+-------------------------------------------+------------------+
```

### 3.1 2D 四层攻击泳道图谱（核心视图）

放弃容易遮挡文字的 3D 证据图，统一采用 **2D 四层水平泳道**，基于真实 `/api/v1/cases/{snapshot_id}/graph` 与 `/timeline` 数据动态渲染：

1. **`L1 邮件`**：`message`、`email`、`url`、`domain`、`attachment`
2. **`L2 身份`**：`user`、`recipient`、`account`、`principal`
3. **`L3 终端`**：`host`、`process`、`file`、`registry`、`service`
4. **`L4 网络与传感器`**：`ip`、`address`、`network_sensor`、`sensor`、`alert`、`flow`

- **严格时序因果**：结合时间线 UTC 顺序与图拓扑为节点分配递增时序步 `T1..Tk`，支持下方连续滑动条（`step="0.02"`）与一键 `▶ 播放攻击时序`，实时按时间顺序渐进绘制节点与带箭头连线。
- **零断链核验**：点击任意图谱节点或连线，右侧证据核对面板立即调用 `/api/v1/cases/{snapshot_id}/evidence/{ref}` 执行实时字节完整性校验。

### 3.2 充分性门控与覆盖缺口警示

- 结论区展示 4 项确定性门控检查项：`关键事实`、`来源覆盖`、`独立佐证`、`无未解决冲突`。
- 当 `blocking_gaps` 非空时，渲染 **45° 斜纹琥珀警示带（Coverage Gap Hatch）**，直观标明阻断结案的遥测缺口，防止误关单（Improper Closure）。

### 3.3 案件快速搜索（`⌘K` / `Ctrl+K`）

`⌘K` 搜索框专注于按 `case_id` 或 `snapshot_id` 检索并切换已加载的冻结案件快照，不混入视图切换或动效控制项。

### 3.4 Policy 决策轨迹与可复现调查包

消费 `/api/v1/cases/{snapshot_id}/package`，按步骤展示 Append-Only Policy & Guardrails 审计轨迹（`denied` 动作使用朱红 45° 斜纹高亮），并支持一键导出完整 `package.json`。

---

## 4. 3D Sleeping-Fox Entrance Animation

入场动效采用 **纯 HTML5 Canvas 2D 投影渲染的低多边形折纸 3D 狐狸模型**（零 Three.js / WebGL 外部依赖，完全离线可用），总时长控制在 **`3.05s`**：

| 时间段 | 编排细节 |
| :--- | :--- |
| `0.00s – 0.72s` | 正面微侧的 3D 狐狸侧头枕在 4 段 S 形摆动的白尖尾巴上安睡；下方主标 **`SentinelFlow`**（不展示作者副标）同步渐显停留。 |
| `0.72s – 0.96s` | 真实 DOM 中的首字母 **`S`** 与 `entinelFlow` 同层同字形，平滑转为狐朱红并向左歪倒 `-20.6°`；此时狐狸仍保持安睡。 |
| `0.96s – 1.34s` | `S` 歪倒到位后发出朱红声波涟漪，触发狐狸**清晰起身动作**：四肢展开、双耳竖起、睁眼甩头清醒。 |
| `1.34s – 1.56s` | 狐狸站直后利落转向左上角方向，`entinelFlow` 向右淡出，`S` 保持歪倒蓄势。 |
| `1.56s – 2.38s` | **同时出发**：狐狸（`1.56s → 2.04s`）轻快跑至左上角图标位，并在 `2.04s → 2.38s` 转回 3D 正脸等待；`S` 同在 `1.56s` 由 Canvas 精确坐标接管，瞄准 32×32 圆角边框的**最近边缘切入点**沿严格直线发射，飞行途中边直飞边拉直、逐渐缩小变细，晚 1 拍于 `2.38s` 抵达边框边缘。 |
| `2.38s – 3.05s` | 线条抵达边框切入点瞬间，触发 3D 狐狸丝滑融合为常亮 2D 几何狐首图标，同时线条从切入点顺接**绕圆角边框 2 圈**闭合；`<canvas>` 独立于遮罩层之外，确保过渡全程无黑闪。 |

- **交互克制规则**：通过 `sessionStorage` 保证每个浏览器会话默认仅自动播放一次；尊重系统 `prefers-reduced-motion: reduce` 偏好自动跳过；提供右上角 `跳过` 按钮与顶栏 `↺ 入场动画` 重播入口。

---

## 5. Security, CSP & Engineering Constraints

`sentinelflow/main.py` 对 `/analyst` 强制下发严格内容安全策略：

```http
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'
```

因此前端实现严格遵守以下红线：
1. **零内联脚本与零内联样式**：`analyst.html` 中不包含 `<script>` 内联代码或 `style="..."` 属性，全部样式与动态状态均通过 `console.css` 类名/数据属性或 `console.js` 控制。
2. **100% 自托管离线资产**：无任何外部 CDN、字体或远程图片请求，确保内网与空气隔离环境完整运行。
3. **只读与 Fail-Closed 语义**：所有调查接口均为 `GET` 只读；遇到 `401` 时清空旧状态并弹出受控 Bearer Token 输入条；遇到 `409`（快照/证据完整性校验失败或 `expected_run_id` 变更）明确阻断并提示刷新，不展示未通过校验的报告或原文。
