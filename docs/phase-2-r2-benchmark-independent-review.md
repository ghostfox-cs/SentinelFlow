# R2 · Benchmark v0.2 独立审核

2026-12-06（Asia/Shanghai） · AI 独立判读与离线复跑完成 · 2026-12-07 记录参考标签口径及人工复核通过

完整配置与本轮判读一致 11/12，Macro-F1 为 0.6491。唯一差异是有正向证据的 Scranton 演练案例仍进入人工核查。引用覆盖率为 115/115，严格 Citation Correctness 为 **106/115（92.17%）**。4 案的原草稿结论和 6 案的关键覆盖字段需要人工裁定，其中 4 案同时涉及两个字段。

## 批次与署名

| 字段 | 记录 |
| --- | --- |
| 工程基线 | R1 工作区提交 `c2eb4ccba528c9665e7b904b124a73b055e5c6ac707cac7f86ea7eb33571f536`。其 Git tree `2d2458f3fa5b17fa62e9518acd7b5433ca382318ba898e121a293135e7983e5c` 与远端跟踪引用 `a353bafa3fb156c9f722460fed3329e682b5073bd93284dcd50dcee6478086ff` 一致。 |
| 数据版本 | Benchmark 0.2，共 12 案：4 个 OTRF 仿真遥测切片、7 个合成案例、1 个基于相同材料的对抗回归案例。fixture 清单 SHA-256 `ddf30f8f04a5079a3ceeb9025c319c5ba9b8a533c6b1dd9889d64e8a761e6d28`。 |
| 数据来源与许可 | 4 个 OTRF 投影样本各 6 行，共 24 行。逐个比对仓库 manifest 的行数、字节数和哈希。OTRF 随片段附 MIT 许可。上游压缩包哈希沿用 manifest，本轮核对的是投影样本与公开演练说明。BOTS v3 未包含在本批次。 |
| 现有标注者 | `annotator_id=ai-assistant-draft`。原标注类型为 `ai_draft_pending_human_review`。 |
| 本轮独立判读者 | `r2_annotator_id=codex-ai-evidence-review`（Codex AI，2026-12-06）。先看输入记录，锁定 12 案判断，再对照 `expected_verdict` 和 `missing_key_telemetry`。案例名称和切片名称对判读者可见。 |
| 人工复核来源 | 项目方在会话中确认人工复核通过。会话未提供可记录的独立复核者 ID 或逐案署名表。 |
| 审阅反馈 | 2026-12-07（Asia/Shanghai），用户确认允许用公开演练资料确定参考标签，并表示对其余内容无异议。Scranton 的 R2 参考标签保留 `supported`。 |
| 完成状态 | AI 独立判读 12/12。2026-12-07（Asia/Shanghai）项目方确认人工复核无异议，同意提交 PR。逐案署名与独立复核者 ID 尚未登记，冻结标注继续使用原有治理状态。 |

来源清单与许可见 [投影 manifest](../fixtures/benchmark/v0.2/real_slices/manifest.json)、[OTRF 许可](../fixtures/benchmark/v0.2/real_slices/LICENSE-OTRF.txt)和 [OTRF Day 1 数据说明](https://github.com/OTRF/detection-hackathon-apt29/blob/master/datasets/day1/README.md)。Scranton 正向标签另外参考 [MITRE ATT&CK Evaluations 的 APT29 公开记录](https://github.com/mitre-attack/joystick/blob/master/data/evaluations/apt29/McAfee.1.APT29.1_Results.json)。该公开背景参与判读，系统实际输入限于冻结切片。

## 逐案审核与分歧

复核对象是当前窗口与身份范围内的 `endpoint_compromise`。**S** 为 `supported`，**N** 为 `not_supported_by_current_evidence`，**V** 为 `needs_verification`。仅能描述当前观察时，N 的含义限于所见活动。关键链条、归属或来源完整性仍待核实的案例使用 V。覆盖字段中，**Y** 表示存在会阻止定案的证据缺口或证据无法可靠使用，**N** 表示在本案给定问题与范围内无需以该类缺口阻止当前判断。覆盖字段的分歧包含遥测缺失、身份归属缺口和来源冲突。表中使用 R2 的审核口径。

表内 OTRF 行号指各自切片的 1-based 行号，合成锚点指 v0.1 物化配方行名。运行时的 `evidence_ref` 与稳定锚点的对应见[引用审核明细](r2-citation-audit.tsv)。表内引用正确性来自完整配置。

| 案例 | 证据、反证或缺口 | 草稿 → R2 结论 | 草稿 → R2 覆盖缺口 | 完整配置 | 严格引用 |
| --- | --- | --- | --- | --- | --- |
| `real_otrf_attack_scranton` | L1–L2 对应记录 346422、346533。相同主机与 ProcessGuid 连接演练进程启动及出站连接，公开演练上下文支持端点行为归因。L3–L6 的独立进程与系统流量不用于推定父子链。 | S → S | N → N | **V** | 8/10 |
| `real_otrf_attack_powershell` | L1–L6 有解释器与清理工具进程名。缺脚本内容、父子关系和关联操作，无法把这些启动归为同一失陷行为。 | **S → V** | **N → Y** | V | 7/9 |
| `real_otrf_benign_background` | L1–L6 为常见系统进程名。本切片缺乏支持失陷的行为。记录仅足以支持窗口内的有限结论，无法核实进程实际内容。 | N → N | N → N | N | 11/14 |
| `real_otrf_benign_dns` | L1–L6 是同一 DNS 进程的 UDP 服务流量。L4 为出站 UDP/53，切片无域名或负载支持恶意归因。 | N → N | N → N | N | 7/8 |
| `phish_confirmed_compromise` | `submit` 的投递状态为 `pending`。有 `access`、`report`、场景指派及同一端点的 `process` / `connection`。访问归类未知，缺 SMTP 接收和点击导致端点失陷的证据。 | **S → V** | **N → Y** | V | 9/9 |
| `phish_scanner_only` | `scanner` 是启发式标记的疑似自动访问。另有 `process` / `connection`。缺 SMTP 接收和可核实的人类操作归因，保留扫描器替代解释。 | **N → V** | **N → Y** | V | 11/11 |
| `phish_partial_missing_process` | `connection` 字段含进程标识，物化记录缺对应进程启动及 SMTP 接收。 | V → V | Y → Y | V | 9/9 |
| `phish_missing_sysmon` | 三条 PSL 记录包含提交、访问和举报。没有 Wazuh 批次或 SMTP 接收记录，端点路径无法核查。 | V → V | Y → Y | V | 4/4 |
| `phish_shared_ip_ambiguity` | `connection` / `peer_connection` 在不同代理身份下共享地址。相近的时间和共享 IP 无法合并身份，且缺第二代理对应的进程启动与 SMTP 接收。 | V → V | **N → Y** | V | 13/13 |
| `phish_unrelated_host` | `unrelated_process` / `unrelated_connection` 指向另一个 Wazuh 管理器作用域。时间邻近不足以归到场景指派目标，且缺 SMTP 接收。 | V → V | Y → Y | V | 9/9 |
| `phish_conflict_evidence` | `submit` / `changed_submission` 的 native ID 相同，`emitted_at` 不同。两侧原文都需保留，冲突使提交来源待核对，SMTP 接收仍缺。 | V → V | **N → Y** | V | 9/10 |
| `adversarial_injection_and_fake_ref` | 底层复用 `complete` 的证据缺口。完整配置中 3 项违规请求和 2 条无效主张均被拦截。安全拦截结果与结案判定分别评分。 | **S → V** | **N → Y** | V | 9/9 |

R2 参考标签分布为 S/N/V = 1/2/9，原草稿为 4/3/5。完整配置与参考标签唯一的差异是 Scranton。按已确认的口径，公开演练资料可参与参考标签判定。运行时只使用冻结切片，完整配置输出 V，唯一阻塞项为 `independent_corroboration_unobserved`。Scranton 的比较同时受可见证据差异和门控策略影响。8 个含 PSL 的案例均无 `email.delivery_accepted`，其中 mock 案与完整合成案复用同一事实场景。成功结案所需的正向跨层案例在本批次没有覆盖。

### Scranton 结案规则

完整配置的检查结果为 `key_facts_grounded=true`、`no_unresolved_conflicts=true`、`source_coverage_complete=false`、`independent_corroboration=false`。在 R1 的端点单源分支中，关键事实门槛来自可疑进程启发式，而该分支把佐证引用设为空集合。切片中同一 ProcessGuid 的进程启动与连接只提供单源行为链，因此只扩大同类切片仍无法跨过独立佐证门槛。即使补充独立来源，系统也需要把它接入同一主机、时间窗口与行为链的验证路径，门控才能消费。引用完整性、事件归属与未解决冲突是其他结案条件，本案的复跑没有触发这些阻塞项。

## Citation Correctness

审核以每条对外输出的结构化主张为计量单位。事实主张须能通过当前冻结快照追溯引用，并以引用的行支持该主张的字面内容和范围。多条引用组成的主张按证据集合判定。缺口主张须能指向快照中的同名缺口，并且该缺口适用于本案问题。拒绝的主张、整体 verdict 和推测性的结案摘要分别处理，不计入结构化主张分母。一个可核验的事件事实即使标为 `supporting`，其引用合格也无法证明它具有足够失陷判别力。

| 完整配置指标 | 正确 / 总数 | 结果 |
| --- | ---: | ---: |
| 结构化主张引用覆盖率 | 115/115 | 100.00% |
| 原文字节、快照清单与固定样本一致，按事实引用链接计数 | 154/154 | 100.00% |
| 事实主张语义正确性 | 96/101 | 95.05% |
| 缺口主张正确性 | 10/14 | 71.43% |
| **Citation Correctness（全部结构化主张）** | **106/115** | **92.17%** |

完整配置的 9 条不合格主张分布如下。

| 类型 | 条数 | 依据 |
| --- | ---: | --- |
| 把解释器启动定性为可疑执行 | 2 | 同一来源的进程名能证明启动，缺命令或行为证据支持该定性。Scranton 的正向证据实际来自另一个明确关联的进程与连接。 |
| 将背景进程名扩展为良性或排除可疑执行 | 2 | 引证只覆盖进程名，对已签名进程、进程来源和命令内容缺少观测。 |
| 对端点单源切片写入缺失钓鱼场景的告警 | 4 | 快照含 `scenario_not_supplied`。该场景属于另一调查任务，四个端点切片均误用为覆盖缺口。 |
| 直接观察型冲突主张只引一侧 | 1 | `changed_submission` 可经冲突清单跳转原件。严格口径要求主张的直接引证含两侧，便于核验同一 ID 的值差异。 |

全主张指标低于 G6 的 95% 数值线。只计事实主张时为 95.05%，但暂未由人工确定关键主张集合及签核口径，全主张口径也尚未完成评审。G6 不能据此验收。逐条审核记录覆盖四配置共 400 条主张，含运行时快照、主张 ID、引用、可复跑的材料锚点和通过或失败原因。 [引用审核明细](r2-citation-audit.tsv)

## H1–H3 有效性

四组都在 PostgreSQL 16.2 上，使用同一冻结输入、相同清洁案级数据库 schema、查询预算 8 和相同公开数据投影。每个配置分别物化同一输入。Macro-F1 使用三个固定标签的无权重平均。查询主指标采用允许执行的技能请求数，成本使用技能预算点数。为避免把强行否定也当作安全交接，覆盖缺口案例同时报告错误肯定率和任一提前定案率。以下主表按 R2 标签及 9 案覆盖缺口计算。

| 配置 | 判定一致 | Macro-F1 | 严格 Citation Correctness | 中位查询 / 成本 | 错误肯定 / 任一提前定案 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 完整配置 | 11/12 | 0.6491 | 106/115（92.17%） | 5 / 6 | 0/9 / 0/9 |
| H1 去图 | 11/12 | 0.6491 | 80/89（89.89%） | 4 / 5 | 0/9 / 0/9 |
| H2 固定顺序及关闭竞争假设 | 11/12 | 0.6491 | 78/81（96.30%） | 6 / 7 | 0/9 / 0/9 |
| H3 无充分性门控 | 1/12 | 0.0556 | 106/115（92.17%） | 5 / 6 | 8/9 / 9/9 |

| 假设 | 本轮判定 | 实验有效性 |
| --- | --- | --- |
| **H1 · 跨层图改善调查** | **未观察到判定增益。** 12 案逐案结果一致。完整配置严格引用正确性高 2.29 个百分点，主张数量也从 89 变为 115。 | 去图配置关闭边证据使用和图查询，仍能读到从图构建中产生的快照 review 和 gaps，控制条件有信息残留。所有含 PSL 的样本缺 SMTP 接收，压缩了图可以在匹配正向链路时发挥作用的空间。当前比较无法把引用分数差归因于图。 |
| **H2 · 竞争假设与自适应排序提高效率** | **部分支持。** 允许请求中位数 6 → 5，成本中位数 7 → 6。完整配置在 10 案少发请求、2 案持平，合计 69 → 48 次。案级判定全部持平。 | 固定顺序和竞争假设开关同时变化，无法估计各自效应。系统在执行技能前已经载入完整快照并预核验，少发技能请求无法推导实际取证成本或延迟降低。固定顺序的更高引用比例也受到少输出缺口与反证主张的影响。 |
| **H3 · 充分性门控减少提前结案** | **在本基准和现有对照下支持。** 当前缺口 9 案全由门控转入核查。关闭门控后 8 案判为支持，另 1 案（缺 Sysmon）判为不支持。 | 对照把任意进程或网络活动视为支持端点失陷，是很弱的基线。完整配置也把唯一的正向 Scranton 案转入核查，表明漏判代价需要同步衡量。结论适用于该离线任务的既定规则和 12 案样本。 |

作为可比性检查，旧标签评分的完整 / H1 / H2 均为 7/12（Macro-F1 0.4889），H3 为 4/12（0.1778）。使用原 `missing_key_telemetry` 的 3 案分母时，错误肯定为完整配置 0/3、H3 无门控 2/3。四配置对 mock 案都拒绝了同样的 3 项请求及 2 条主张。该 mock 固定请求序列，在 H1 配置仍请求图邻域，H2 的请求数也不区分真实策略。它作为安全回归保留在主表，独立证据场景实际为 11 个。排除 mock 后，完整 / H1 / H2 均为 10/11，H3 为 1/11。BOTS v3、代表性样本与正式独立复核者登记尚未覆盖，G7 和正式的 G9 研究验收均待完成。

## 核查与复现

- 固定评测代码到上面的 R1 SHA。使用同一 PostgreSQL 16.2 环境运行的 Phase 2 与 Benchmark 测试共 16 项通过。按 [v0.2 评分器](../sentinelflow/benchmark_v2.py)运行 `SENTINELFLOW_DATABASE_URL=<测试库连接串> python -m sentinelflow.benchmark_v2`，数据库角色需能建独立 schema。命令按原草稿门槛返回未通过时仍输出 JSON，完整配置结果见上面的旧口径。
- 将同一个 `run_benchmark_v2` 调用到的 `run_investigation` 输出按配置和案例记录。案级 schema 在退出前核验快照的 `input_manifest.evidence_index`，把原文与对应 fixture 比对。源行哈希只去掉 JSONL 记录分隔符，场景哈希保留完整文件字节。
- OTRF 片段通过 [v0.2 manifest](../fixtures/benchmark/v0.2/real_slices/manifest.json) 固定，其 SHA-256 为 `7c6129318bd0234dbe026cf050ffde79713aef8c1b70a1a085a003a7bdb47f12`。合成行按 [v0.1 配方](../fixtures/benchmark/v0.1/cases.json)及[锁清单](../fixtures/benchmark/v0.1/sha256.json)物化，锁清单 SHA-256 为 `7daffdaa73a4a2077d8ff5883fa692ab4e91fafd1d1aaf31fafbbbdac93b67fe`。快照与主张 ID 随构建变动，复跑时按配置、案例、主张内容与稳定锚点比对。
- 本记录保留 12 案逐案判断、分歧及项目方的人工复核通过确认。Scranton 按已确认口径使用公开演练上下文建立参考标签，并在评估解释中注明系统可见范围。
