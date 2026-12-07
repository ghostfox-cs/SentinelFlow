# SentinelFlow Phase 2 工程结项报告

- **记录日期** 2026-12-07（北京时间）
- **目标版本** `v0.2.0`，待发布
- **验收基线** `24e5473`（`main`，含 C5 与 LANL 样本，Alembic `0016`）

## 结项结论

Phase 2 打通了从遥测导入、实体关联和证据冻结，到只读调查、三态结论、主张引用和完整离线规则重放的工程链路。钓鱼调查是端到端演示用例。OTRF APT29 端点切片覆盖端点单源调查，BOTS v3 切片覆盖邮件与终端的跨来源核查。这三类场景构成当前 Phase 2 工程验收范围。

`main` 已包含 C1、C3、C4、C5 及用于后续身份安全评测的 LANL 样本。含 C5 的主分支提交已通过 Phase 2 托管验收。C2 独立人工签核和 R5 正式复核按项目决定暂缓，正式研究验收仍待相应签核。 [C5 合并记录](https://github.com/ghostfox-cs/SentinelFlow/pull/40) · [主分支 Phase 2 验收](https://github.com/ghostfox-cs/SentinelFlow/actions/runs/47769842727)

[LANL 身份调查样本](../fixtures/benchmark/v0.3/lanl-identity/README.md)包含 240 条认证事件及可追溯的源行号，已合入 `main`。LANL 的规范化连接器、调查引擎接入及独立标签复核属于后续扩展，本次 Benchmark v0.2 的 12 案分母保持原样。 [LANL 样本 PR](https://github.com/ghostfox-cs/SentinelFlow/pull/39)

## 交付清单

| 工作 | 交付与状态 | 记录 |
| --- | --- | --- |
| C1 · BOTS v3 | 已纳入 `main`。两案完成公开数据切片、跨层导入、冻结证据复验和项目方人工确认。 | [C1 PR](https://github.com/ghostfox-cs/SentinelFlow/pull/35) · [逐案复核](phase-2-closeout-c1-review.md) |
| C2 · 独立人工签核及 R5 主张复核 | 暂缓。12 案已有逐案参考判断及项目方确认，独立逐案署名与 R5 关键主张正式签核待登记。 | [R2 逐案记录](phase-2-r2-benchmark-independent-review.md) · [R5 语义复核](phase-2-r5-g6-reaudit.md) |
| C3 · 完整离线规则重放 | 已纳入 `main`。从冻结输入重算调查策略、门控和主张，逐项对照原运行。 | [C3 PR](https://github.com/ghostfox-cs/SentinelFlow/pull/36) · [重放方法](phase-2-closeout-c3-rule-replay.md) |
| C4 · 专用验收工作流 | 已纳入 `main`。验收固定候选 SHA，执行 Compose 双跑、隔离网络重放及报告归档。 | [C4 PR](https://github.com/ghostfox-cs/SentinelFlow/pull/37) · [工作流说明](phase-2-closeout-c4-acceptance.md) |
| C5 · Guardrails | 已纳入 `main`。策略 1.2.0 为六个只读技能登记空参数契约，强制快照作用域、白名单和预算，收敛审计字段并兼容策略 1.1.0 离线重放。 | [C5 合入 PR](https://github.com/ghostfox-cs/SentinelFlow/pull/40) · [策略说明](phase-2-closeout-c5-guardrails.md) |
| C6 · README 与结项报告 | 完成本次文档更新。版本标签与 Release 待发布。 | [README](../README.md) |

## G1–G9 验收结果

| 门槛 | 结果与依据 |
| --- | --- |
| G1–G5 回归 | `main` 的 Phase 1 与 Phase 2 验收均通过。Phase 2 记录了 79 项测试、20 个分层基准案、9 个 Schema 与 41 个契约样例通过。 [主分支 Phase 1 运行](https://github.com/ghostfox-cs/SentinelFlow/actions/runs/47769842688) · [主分支 Phase 2 运行](https://github.com/ghostfox-cs/SentinelFlow/actions/runs/47769842727) |
| G6 主张与门控 | 完整配置主张引用覆盖率 100%。R5 专项语义复核记录为 111/111，达到原计划 95% 数值线。R2 参考口径的 9 个关键证据缺口案均进入核查，冻结草稿口径下不当肯定结案为 0/3。引用语义与关键主张集合的正式签核暂缓。 [R5 语义复核](phase-2-r5-g6-reaudit.md) |
| G7 公开数据 | 四个 OTRF APT29 端点切片与两个 BOTS v3 跨层切片完成导入、调查和冻结字节核验。BOTS v3 的 12 条记录全部通过核验，重复导入识别 12/12。 [OTRF 清单](../fixtures/benchmark/v0.2/real_slices/manifest.json) · [BOTS v3 清单](../fixtures/benchmark/v0.2/botsv3/manifest.json) |
| G8 安全与重放 | 验收中的四种基准配置均无安全回归失败。51/51 份断网重放通过，包括 12 案的四种配置、两个 BOTS v3 案例及一个 Demo。C5 同时验证了 51 份历史策略 1.1.0 重放包的兼容性。 [Phase 2 托管验收](https://github.com/ghostfox-cs/SentinelFlow/actions/runs/47769842727) |
| G9 消融与演示 | 四配置逐案报告已归档。干净 Compose 连续两次生成独立调查，复用同一冻结快照，两份调查包与 Markdown 均通过核验。正式研究验收的独立复核签名暂缓。 [验收归档](https://github.com/ghostfox-cs/SentinelFlow/actions/runs/47769842727) |

## 消融、判定分歧与适用范围

下表采用 R2 参考标签。12 个基准案例包括 4 个 OTRF 切片、7 个合成案例和 1 个复用合成场景的安全回归案例。BOTS v3 两案单独评阅。提前定案指将 9 个关键证据不足案判为支持或判为当前证据不支持。 [R2 分析](phase-2-r2-benchmark-independent-review.md#h1h3-有效性)

| 配置 | 与 R2 参考判定一致 | Macro-F1 | 允许查询中位数 | 提前定案 |
| --- | ---: | ---: | ---: | ---: |
| 完整配置 | 11/12 | 0.6491 | 5 | 0/9 |
| H1 去图 | 11/12 | 0.6491 | 4 | 0/9 |
| H2 固定顺序、关闭竞争假设 | 11/12 | 0.6491 | 6 | 0/9 |
| H3 关闭充分性门控 | 1/12 | 0.0556 | 5 | 9/9 |

H1 在本样本未观察到判定增益，去图组仍可读取构图产出的复核项和缺口。H2 的完整配置少发 1 次中位查询，两个开关同时变化，实验尚未区分各自贡献。相较 H3，启用充分性门控后提前定案从 9/9 降到 0/9，完整配置同时把参考正例 Scranton 转入核查。

Scranton 的参考结论采用公开演练背景，系统冻结输入缺少独立佐证。BOTS v3 生日链接案的人审和系统均判为待核实，并保留 Sysmon 时间字段冲突。财务计划案的人审结论为当前证据不支持，系统仍因邮件到终端的归属缺口转入核查。冻结草稿口径下，原评分器的完整配置匹配为 7/12，Macro-F1 为 0.4889，工作流保留该结果。 [逐案参考判断](phase-2-r2-benchmark-independent-review.md#逐案审核与分歧) · [BOTS v3 人审](phase-2-closeout-c1-review.md)

## 复验与后续状态

在仓库根目录执行 `bash scripts/run-phishing-demo.sh` 可生成合成调查包和报告。使用 `verify-package` 复检已有包。需要重算调查规则时，使用 `investigate --replay-bundle-out` 记录冻结输入，再运行 `replay-package`。CI 归档的候选 SHA、输入锁、JUnit、基准报告、重放结果及 `SHA256SUMS` 用于核对同一版本。 [复验命令](phase-2-closeout-c3-rule-replay.md) · [验收产物](https://github.com/ghostfox-cs/SentinelFlow/actions/runs/47769842727)

当前发布事项是合入 C6 文档并记录最终发布版本。Phase 3 的研究扩展可以围绕端点、身份与网络遥测扩充不同案件家族，训练准入仍沿用原计划中专家轨迹、防泄漏切分与 GPU Farm 的要求。 [阶段出口与准入条件](phase-2-plan.md#5-阶段验收门槛g6g9与-phase-3-准入条件)
