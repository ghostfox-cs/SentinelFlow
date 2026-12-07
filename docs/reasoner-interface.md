# Reasoner 规划接口 v1.0.0

`sentinelflow.planner.InvestigationPlanner` 是 Phase 3 的调查规划入口。通过 `run_investigation(..., planner=...)` 传入实现。现有规则 Reasoner 和已归档的离线回放可继续使用。

| 数据 | 约定 |
| --- | --- |
| 规划器身份 | `planner_id` 是稳定标识，长度最多 64 字符，随运行记录保存 |
| 输入 | 冻结快照 ID、接口版本、调查域、事件与缺口计数、剩余预算、当前可选技能及已执行步骤的数值摘要 |
| 证据 | 最多 64 条当前快照内已校验的时间线引用和事件类型。上下文不包含原始日志、账号、命令行或文件内容 |
| 输出 | `PlanStep(skill=...)` 选择一个只读技能，或返回 `None` 停止 |
| 执行 | 运行器绑定快照 ID，按既有 Guardrails 校验技能、参数及预算，并将结果加入调查审计 |
| 结论 | 确定性评估器校验证据并生成假设、主张与门控决定。规划器输出只能选择下一步技能 |
| 回放 | `capture_replay=True` 记录通过 Guardrails 规范化的技能选择及冻结输入，可离线复现，无须加载原规划器 |

```python
from sentinelflow.planner import PlanStep


class CoveragePlanner:
    planner_id = "coverage-review-v1"

    def plan(self, context):
        if context.history or context.remaining_budget < 1:
            return None
        return PlanStep("check_source_coverage")
```

接口面向本进程中的受信任实现。接入外部模型时，适配器负责把受控上下文序列化，并将模型输出解析成 `PlanStep`。离线回放包按现有规则存放经过校验的 canonical 数据，适用原始证据的数据访问限制。

LANL 身份调查使用 1.4.0 规则集，既有 Phase 2 快照继续使用 1.3.0。LANL 身份调查把指定网络登录观察与账号失陷判定分别写入报告。同一源的成功登录记录可以支持网络登录观察。账号失陷仍需独立的身份或目标主机会话证据。公平评测时，应将 `case.json` 的参考标签与 `scenario.json` 的调查输入分开。
