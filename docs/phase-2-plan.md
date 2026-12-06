# SentinelFlow 第二阶段技术实施计划书

**竞争假设调查、充分性门控与真实数据验证** · Competing Hypotheses, Sufficiency Gating & Real-Data Evaluation

| 版本信息 | 实施口径 |
|---|---|
| 目标版本 | `v0.2.0`（Phase 2：证据驱动自主调查核心闭环） |
| 文档状态 | 开工评审稿，2026 年 12 月 6 日（北京时间） |
| 实施基线 | `v0.1.1` + 迁移 `0013`（已将 `graph.py` 中的硬编码样本摘要别名迁移至 `source_aliases` 注册表） |
| 底座治理策略 | **冻结 `v0.1.x` 纯基础设施加固**；除阻断性安全或正确性缺陷外，后续底座变更必须由 Phase 2 调查闭环的实际需求驱动 |
| 阶段出口 | Task 19–25 逐项通过，G6–G9 验收达标并完成 H1–H3 消融复盘后，再决定是否启动 Phase 3（GPU Farm 训练） |

---

## 1. 纠偏背景与阶段目标

第一阶段（`v0.1.0-rc.1` 与 `v0.1.1`）交付了契约优先的跨层证据底座：离线演练（PSL）、Wazuh/PSL 导入与规范化、字节级证据目录与核验、来源身份注册、不可变调查快照、受控只读调查 API，以及 20 案流水线回归基准。但在进入 Phase 2 前，项目存在四项需要立即纠正的偏差：

1. **底座投入过重、核心研究假设尚未验证**：蓝图定义的五项核心能力（跨层证据图、竞争假设调查、自适应证据获取、充分性与不确定性门控、可复现调查包）目前只完成了第一项；研究假设 H1–H3 尚未开始验证。**决定**：立即冻结纯基础设施侧的新增加固，将研发资源集中到 Phase 2 调查闭环。
2. **数据闭环局限于合成演练**：一期仅处理自建 PSL 与合成 Wazuh 样本，未经过真实遥测中的高噪声、字段缺失、时间偏移和格式漂移考验。**决定**：在 Phase 2 接入已归档至本地的公开真实数据集（OTRF APT29 Day 1/2 与 Splunk BOTS v3）。
3. **现有基准只测流水线、不测调查结论**：20 案基准检验去重、冲突、篡改与作用域隔离，但尚无评测"已支持 / 当前证据不支持 / 待核实"结论质量、主张引用正确率和不当结案率的基准。**决定**：新建独立人工标注的结论层基准（Benchmark Dataset v0.2），并严格登记标注者与复核者身份。
4. **训练路线需设置准入门槛**：若 SFT/DPO 轨迹仅来自规则回放，模型只会复刻规则本身。**决定**：Phase 2 先交付确定性规则引擎与可插拔推理接口（离线回放 Mock），在具备真实数据验证与足够专家轨迹之前，不启动 HKU GPU Farm 训练。

### 本阶段要交付的结果

在已冻结的调查快照（`snapshot_id`）之上，系统围绕案件自动维护多个竞争假设，在授权范围与查询预算内按规则选择只读取证步骤，通过确定性充分性门控输出三态结论（`supported` / `not_supported_by_current_evidence` / `needs_verification`），并确保**每一条关键主张（claim）都绑定可核验的 `evidence_ref`**。系统导出自包含的可复现调查包，并在真实公开数据集与人工标注的结论层基准上完成 H1–H3 对照与消融评估。

---

## 2. 契约边界与架构约束

| 接口或产物 | Phase 2（`v0.2.0`）约定 | 兼容要求 |
|---|---|---|
| Canonical Event / PSL / Snapshot / Source Registry | 保留 `v1.0.0` / `v1.1.0` 既有契约与 20 案回归基准 | 不破坏既有导入、快照摘要与旧 API 行为；任何底座改动须有对应 Phase 2 任务溯源 |
| 假设、主张与充分性契约 | 新增独立 JSON Schema `v1.0.0`：`investigation-hypothesis`、`investigation-claim`、`sufficiency-decision`、`investigation-package` | 所有调查输出引用冻结快照的 `snapshot_id` 与 `evidence_ref`，不修改底层快照 |
| 真实数据连接器 | 新增 `otrf-sysmon` 与 `botsv3` 离线切片导入器，映射至 Canonical Event `v1.0.0` | 继续走既有证据目录、字节核验与来源注册表；原始大数据集存放仓库外，不提交 Git |
| 只读调查 API `/api/v1` | 在既有 `/api/v1/cases/{snapshot_id}` 下扩展只读子资源：`hypotheses`、`claims`、`sufficiency`、`package` | 延续既有受控认证、案件范围授权、限流与审计机制 |
| 推理层与安全边界 | 确定性 Guardrails 强制执行权限、预算与引用校验；推理器仅提出结构化建议 | 遥测字段始终视为不可信数据；禁止将 LLM 自报置信度当作校准概率 |

---

## 3. 任务拆分与执行顺序（Task 19–25）

建议周期：**6 周开发 + 1 周复验与消融复盘**。所有任务均以冻结的 `v0.1.1`（`migration 0013`）为起点，按独立 PR 推进。

| 编号 | 前置任务 | 任务名称 | 核心交付 |
|---|---|---|---|
| **Task 19** | 基线（0013） | 竞争假设与主张数据契约 | 新增 4 份 JSON Schema、合法/非法样例、Alembic 迁移（`hypotheses`、`claims`、`claim_evidence_links`、`investigation_actions`）与写入层引用强校验 |
| **Task 20** | 19 | 竞争假设引擎与充分性门控 | 多假设状态机（失陷/正常/误关联/覆盖不足）、分场景充分性检查表、三态结案门控与反证/缺口保留 |
| **Task 21** | 20 | 规则版自适应 Policy 与 Security Guardrails | 只读 Skill 目录、信息增益/成本启发式排序 Policy、预算/时间窗/白名单 Guardrails 与追加式决策审计 |
| **Task 22** | 21 | 可插拔推理接口与离线回放 | 结构化推理适配器接口、确定性引用校验器、离线可重放 Mock 适配器与结构化调查轨迹落库 |
| **Task 23** | 基线（0013） | 真实公开数据集接入与切片规范 | `OTRF APT29` 与 `Splunk BOTS v3` 离线切片工具、SHA-256 溯源清单、真实遥测连接器与噪声/时间偏移测试 |
| **Task 24** | 20–23 | 结论层基准 v0.2 与 H1–H3 消融评测 | ≥12 案人工独立标注基准（含真实切片与反例）、标注署名治理、对照组与消融评测脚本 |
| **Task 25** | 22、24 | 可复现调查包、API 扩展与一键演示 | 调查包导出与离线重放核验、只读调查 API 扩展、单命令端到端演示脚本与 Phase 2 结项复盘 |

> Task 23（真实数据接入）与 Task 19–21 无强代码耦合，可在第 2–3 周并行推进，尽早暴露真实日志对规范化与实体解析的边界情况。

---

## 4. 逐项任务详细设计与验收

### 4.1 Task 19：竞争假设与主张数据契约

**目标**：建立以冻结快照为锚点的调查结论数据模型，在存储层和 Schema 层强制"无证据不立论"。

- **数据表与迁移**：
  - `investigation_runs`：绑定 `run_id`、`snapshot_id`、`case_id`、`policy_version`、`ruleset_version`、`budget_limit`、`budget_used`、`status`（`running` / `completed` / `handed_off` / `aborted`）。
  - `hypotheses`：记录 `hypothesis_id`、`run_id`、`kind`（`endpoint_compromise` / `account_compromise` / `benign_routine` / `false_correlation` / `insufficient_visibility`）、`status`（`active` / `supported` / `refuted` / `inconclusive` / `withdrawn`）、`expected_observations`、`open_questions`、`revision`。
  - `claims` 与 `claim_evidence_links`：每条主张声明 `claim_type`（`supporting` / `refuting` / `contextual` / `gap_note`）、`statement`、`basis`（`direct_observation` / `derived`）、`derivation_rule`，并通过关联表强制绑定至少 1 条属于同一 `snapshot_id` 且建图时核验通过的 `evidence_ref`（`gap_note` 须绑定对应的 `gap` 标识或缺失来源记录）。
  - `investigation_actions`：幂等 `request_id`、候选动作列表、选中动作、选择理由、跳过原因、Guardrails 判定、耗时与结果摘要（追加式审计，禁止修改删除）。
- **验收**：
  - `19.1` 合法与非法 Schema 样例通过 `scripts/validate_contracts.py`；缺少 `evidence_ref`、引用跨快照或未核验证据的主张被确定性拒绝。
  - `19.2` `investigation_actions` 受数据库触发器保护，禁止 UPDATE/DELETE/TRUNCATE。

### 4.2 Task 20：竞争假设引擎与充分性门控

**目标**：实现蓝图第 2、3 节定义的竞争假设更新与充分性门控，杜绝在缺失遥测或存在未解释反证时过度结案。

- **核心机制**：
  - **并列假设初始化**：每个案件至少生成 `endpoint_compromise`、`benign_routine`、`false_correlation`、`insufficient_visibility` 四个竞争假设；当存在身份遥测时加入 `account_compromise` 并独立评估。
  - **状态更新与撤回**：基于冻结快照中的图边、实体冲突（`shared_ip`、`same_account_name`）、时间接近（`nearby_cross_source_events`）和证据缺口（`gaps`）生成支持/反驳主张；新证据或更强反证进入时允许将既有假设从 `supported` 撤回为 `inconclusive` 或 `refuted`，并保留修订记录。
  - **分场景充分性检查表**：
    1. 关键事实核验：送达、交互、主机归属、进程/网络观测是否均有可核验 `evidence_ref`。
    2. 来源覆盖检查：是否存在影响该假设的 `source_evidence_unavailable`、`unverified_source_evidence`、`scenario_assignment_unresolved` 等缺口。
    3. 独立性检查：同一上游转发或重复导入记录按同源计，不重复计票。
    4. 冲突与反证检查：存在未消解的 `conflict` 证据或共享设备/自动化扫描反证时，禁止输出 `supported`。
  - **三态结案输出**：`supported` / `not_supported_by_current_evidence`（必须附带已查验范围与观测窗口说明）/ `needs_verification`（必须列出可推动结论的待补证据清单）。
- **验收**：
  - `20.1` 完整正例输出明确支持链路与备选解释；缺少 Sysmon 或存在共享设备/自动化扫描反证时，确定性输出 `needs_verification` 而非 `supported`。
  - `20.2` 缺失遥测场景下，输出明确区分"已覆盖无匹配"与"来源不可用/窗口未覆盖"，绝不把缺失当作未发生。

### 4.3 Task 21：规则版自适应 Policy 与 Security Guardrails

**目标**：在无外部模型依赖的前提下跑通"提议 -> 守卫校验 -> 只读执行 -> 状态更新 -> 停止判定"闭环。

- **只读 Skill 目录**：`inspect_timeline`、`expand_entity_neighborhood`、`check_source_coverage`、`inspect_conflicts`、`verify_evidence_ref`、`check_assignment_gaps`（全部只读，有版本号与类型化参数 Schema）。
- **规则 Policy**：依据当前活跃竞争假设的未决问题，对允许的候选 Skill 按"假设区分度 × 来源可用性 ÷ 查询成本"排序；当充分性门控达标、无高价值动作或预算耗尽时返回明确停止理由。
- **Security Guardrails**：独立于 Policy 执行案件范围检查、Skill 白名单、参数与时间窗口校验、单案查询预算上限与敏感字段过滤；默认拒绝，每次放行或拒绝均写入 `investigation_actions`。
- **验收**：
  - `21.1` 越权案件 ID、非白名单 Skill、超预算请求和越窗查询 100% 被 Guardrails 拦截并记入审计。
  - `21.2` 相同冻结快照与预算下，规则 Policy 执行轨迹与结论完全可复现。

### 4.4 Task 22：可插拔推理接口与离线回放

**目标**：为后续接入本地/托管 LLM 预留干净、受约束的接口，同时确保首期核心闭环不依赖外部 API。

- **接口契约**：定义 `InvestigationReasoner` 协议，接收经脱敏的案件状态摘要与合法 `evidence_ref` 白名单，返回结构化假设更新建议与下一步 Skill 排序建议。
- **确定性引用校验器（Citation Verifier）**：对推理器输出的所有主张逐条校验：① `evidence_ref` 必须存在于当前快照白名单；② 对应证据核验状态为 `verified`；③ 不允许携带遥测原文中的注入指令到工具参数。未通过校验的主张直接拒收并记为 `ungrounded_claim_rejected`。
- **离线回放与轨迹记录**：提供 `DeterministicRuleReasoner` 与 `RecordedMockReasoner`（从固定 JSON 轨迹回放，用于 CI 与消融测试），每一步保存结构化轨迹记录（状态摘要、候选动作、选中动作、守卫决策、结果与成本）。
- **验收**：
  - `22.1` 注入伪造 `evidence_ref`、跨案件引用与遥测内嵌提示词注入（Prompt Injection）样例时，校验器拒绝率 100%，越权执行为 0。
  - `22.2` 离线回放模式在无网络环境下 100% 复现完整调查过程。

### 4.5 Task 23：真实公开数据集接入与切片规范

**目标**：打破合成数据闭环，使用真实公开安全数据集检验解析、规范化、实体作用域与调查推理能力。

- **本地已归档外部数据集**（存放于仓库外 `D:\AI for security\SentinelFlow\datasets\`）：
  - **Splunk BOTS v3**（`botsv3/botsv3_data_set.tgz`，CC0，约 335 MB）：包含真实邮件、终端、网络与身份跨层遥测，用于抽取 Phishing-to-Endpoint / Phishing-to-Compromise 真实场景切片。
  - **OTRF APT29 Evaluations Day 1 & Day 2**（`otrf-apt29/apt29_evals_day1_manual.zip` 约 13.9 MB、`day2_manual.zip` 约 43.0 MB）：真实 Windows/Sysmon 终端遥测（解压后约 385 MB / 1.71 GB），包含大量合法背景进程、字段缺失与真实攻击链。
- **工程交付**：
  - 编写可复现的离线切片脚本（`scripts/slice_public_dataset.py`），输出受控规模的 JSONL 切片与切片清单（记录源归档 SHA-256、时间窗口、筛选规则与脱敏说明）。
  - 新增 `otrf-sysmon` 连接器（直接解析真实 Sysmon/Windows JSON 事件，覆盖 Event ID 1、3 及可选 11/22）与 `botsv3` 邮件/终端抽取适配，映射到既有 Canonical Event `v1.0.0`。
  - 保留噪声事件与缺失字段的真实形态：缺失 SID、非法或缺失时区、长命令行、重复上报等必须按契约记录诊断或拒收，不得为适配样本而放宽契约校验。
- **验收**：
  - `23.1` 从 OTRF APT29 Day 1 抽取至少 2 个真实攻击链窗口与 2 个纯背景噪声窗口，完成导入、规范化、字节核验与建图，错误/拒收诊断清晰可查。
  - `23.2` 从 BOTS v3 抽取至少 2 个跨层调查切片，完成来源注册、实体解析与快照冻结。

### 4.6 Task 24：结论层基准 v0.2 与 H1–H3 消融评测

**目标**：建立衡量调查结论质量而非仅流水线正确性的评测体系，正式验证蓝图研究假设 H1–H3。

- **Benchmark Dataset v0.2（≥12 案）**：
  - **真实切片案（≥4 案）**：来自 Task 23 的 OTRF APT29 与 BOTS v3 真实切片（含确认失陷与高噪声良性活动）。
  - **合成与反证案（≥8 案）**：覆盖正常邮件、投递失败、确认失陷、独立终端异常、共享设备误关联、时间偏移、矛盾证据、关键遥测缺失、遥测内嵌提示词注入攻击。
- **标注治理（纠偏硬性要求）**：
  - 每个标注文件必须记录 `annotator_id`、`reviewer_id`、`authorship_type`（`human` / `ai_assisted_human_reviewed`）与标注日期。
  - **禁止"自生自评"**：评测集的关键结论（`supported` / `not_supported_by_current_evidence` / `needs_verification`）、关键证据边与允许的反证列表，必须由人工独立审定并签字留档；若使用 AI 辅助整理原始日志，须在报告中如实披露。
- **对照与消融实验**：
  - 统一可见数据、只读工具与查询预算，运行以下配置并按案配对比较：
    1. 完整 Phase 2 系统（跨层图 + 竞争假设 + 规则自适应 Policy + 充分性门控）。
    2. 消融 A（移除跨层图，仅扁平事件检索）→ 验证 **H1**。
    3. 消融 B（移除竞争假设与自适应排序，仅固定顺序检索）→ 验证 **H2**。
    4. 消融 C（移除充分性门控）→ 验证 **H3**（不当结案率变化）。
- **验收**：
  - `24.1` 评分报告输出：关键主张证据引用覆盖率、引用正确率、三态结论宏平均 F1 与混淆矩阵、缺关键遥测案例不当结案率、安全测试越权/泄漏次数、中位查询数及全部失败案例明细。

### 4.7 Task 25：可复现调查包、API 扩展与一键演示

**目标**：补齐分析员交接产物，并消除一期演示需手动复制粘贴多个 UUID 的操作门槛。

- **可复现调查包（`investigation-package v1.0.0`）**：打包人读 Markdown 报告、结构化结论与主张引用、冻结图快照与时间线、竞争假设演化与决策轨迹、版本与重放清单（含输入输出 SHA-256），支持离线重放核验。
- **只读调查 API 扩展**：新增 `/api/v1/cases/{snapshot_id}/hypotheses`、`claims`、`sufficiency`、`package`（只读、沿用既有鉴权、案件范围隔离与审计）。
- **一键端到端演示**：新增 `python -m sentinelflow.demo`（或 CLI `run-demo`）单条命令，自动完成导入、建图、运行竞争假设调查、输出三态结论、验证全部主张引用并导出调查包，无需手工传递 UUID。
- **验收**：
  - `25.1` 离线重放调查包时，关键引用与规则判定复验通过率 100%。
  - `25.2` 干净 Docker 环境下单条命令完成端到端演示并生成可核验调查包。

---

## 5. 阶段验收门槛（G6–G9）与 Phase 3 准入条件

Phase 2 结项需同时满足原 **G1–G5 零回归** 与新增 **G6–G9**：

| 门槛 | 通过条件 | 留存证据 |
|---|---|---|
| **G6 主张与门控** | 关键主张有证据引用覆盖率 **100%**，引用正确率 **≥95%**；缺关键遥测案例的不当结案率 **≤5%** | 结论层基准报告、引用核验日志、混淆矩阵 |
| **G7 真实数据** | 至少完成 OTRF APT29 与 BOTS v3 两类公开真实数据集的离线切片、导入、核验与调查跑通，噪声与缺失字段按契约透明暴露 | 切片清单（含源归档 SHA-256）、导入与缺口报告 |
| **G8 安全与重放** | 安全测试（越权、跨案、提示词注入、伪造引用、敏感字段泄漏）失败为 **0**；签发调查包离线重放关键引用与规则判定通过率 **100%** | 安全回归测试报告、调查包与重放核验日志 |
| **G9 消融与透明度** | 完成 H1–H3 消融对照并公开样本量、失败案例与标注者/复核者身份；一键端到端演示可复现 | 消融对比报告、人工标注签收记录、演示输出 |

### Phase 3（HKU GPU Farm 训练）准入决策

只有当满足以下全部条件时，才启动 SFT/LoRA、DPO 或隔离仿真 RL 实验：

1. Phase 2 的 G6–G9 全部通过，且确定性规则基线在 Benchmark v0.2 上的短板已被明确量化（知道模型要解决什么具体问题）。
2. 已积累足够规模且经人工审定的调查轨迹（而非仅靠规则自动生成的同质回放），并按案件家族完成训练/验证/测试防泄漏切分。
3. HKU GPU Farm 的硬件配额、数据驻留与许可边界已书面确认，并完成单卡小样容量试跑。

若数据量不足或 H1–H3 差异区间较宽，仍可按实测结果交付 `v0.2.0` 并如实报告待验证项，不强行推进训练。
