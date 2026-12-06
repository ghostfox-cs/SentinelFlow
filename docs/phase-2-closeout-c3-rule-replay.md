# Phase 2 C3 离线规则重放验收

重放重新执行调查所用的只读技能、调查策略和充分性规则。对照项包括三态结论、完整检查表、阻塞原因、建议补证、证据作用域、假设、主张及引用、技能与 Guardrails 决策和预算。重放沿用原运行 ID 以便逐条比较，技能请求 ID 和执行时间随运行重生成。

## 生成与重放

在已迁移且含冻结快照的 PostgreSQL 环境生成重放包。`SNAPSHOT_ID` 为调查快照 ID，`FROZEN_SHA` 可取自独立保存的冻结快照摘要。

```bash
python -m sentinelflow.cli investigate "$SNAPSHOT_ID" --replay-bundle-out case.replay.json
```

重放机器需要匹配包内记录的策略及规则版本，可以使用以下命令离线核验。

```bash
python -m sentinelflow.cli replay-package case.replay.json --expected-snapshot-sha256 "$FROZEN_SHA"
```

返回 `0` 表示各项一致，`1` 表示校验或结果比对失败，`2` 表示输入错误或版本不兼容。`comparison` 列出逐项结果。H3 无充分性门控的研究对照需显式传入 `--allow-ungated`，结果标记 `sufficiency_gate_enabled=false`。既有 `verify-package` 命令继续校验正式调查包的充分性条件。

## 重放输入与证据边界

普通调查包继续使用现有格式。重放包由显式参数生成，内含普通调查包、规则配置、原运行所用的规范事件及其完整性观察。历史调查包可照常校验；要执行规则重放，需在证据仍可用时从对应快照重新调查并生成重放包。

重放时按冻结快照内的规范事件摘要逐条核对规范载荷，并按证据作用域检查引用、冲突对和可用性状态。证据是否可用采用捕获时的观测，重放端不需要数据库，也不会探测当前原始来源。重放包可含规范事件中的敏感属性，应按原案证据权限保管。包内摘要用于一致性验证，来源信任依据应独立保留，例如通过 `--expected-snapshot-sha256` 提供已知快照摘要。

## 整批验收

以下两个入口为每个基准配置和 BOTS v3 案例生成单独的重放包。Benchmark v0.2 仍按冻结草稿计算退出状态，退出 `1` 时会输出评分报告和重放包。

```bash
python -m sentinelflow.benchmark_v2 --replay-dir /tmp/sf-c3-benchmark > benchmark-v02.json
python -m scripts.replay_botsv3 --out /tmp/sf-c3-bots --capture-replay
```

离线运行 `replay-package` 检查生成的 `*.replay.json`，仅对 `ablation_no_sufficiency_gate_H3-*` 添加 `--allow-ungated`。

| 组别 | 一致数 | 验收说明 |
| --- | ---: | --- |
| Benchmark v0.2 完整配置 | 12/12 | 含记录式 Mock 和被拒绝的主张。 |
| H1 去图、H2 固定顺序、H3 无充分性门控 | 36/36 | 每组 12 份。普通调查包校验仍拒绝违反充分性门控的 H3 结论。 |
| BOTS v3 | 2/2 | 两案重放均为 `needs_verification`，保留邮件到终端归属缺口。 |
| 一键 Demo | 1/1 | `supported`，四项充分性检查成立。 |

全部 51 份重放在无有效数据库连接串的环境中通过。额外覆盖重放输入摘要篡改、重算外层摘要后的规范载荷篡改，以及用改动过的规则配置生成可识别的比对差异。通过表示原运行可复现，案件标签和主张语义仍以相应人工复核记录为准。
