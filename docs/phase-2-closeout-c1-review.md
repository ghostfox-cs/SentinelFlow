# Phase 2 Closeout C1 人工标注

先阅读两份证据切片并独立填写下面的逐案记录。判断目标是**该邮件导致目标终端失陷**。可选结论为 `supported`、`not_supported_by_current_evidence`、`needs_verification`。请用 `文件名:L行号` 引用证据，并写明每条引用能支持的事实、反证或缺口。可以在 C1 PR 的 **Files changed** 对表格或证据行添加评论。

## 逐案标注

| 案例 | 对应证据 | 人工结论 | 支持证据 | 反证或缺口 | 理由 |
| --- | --- | --- | --- | --- | --- |
| `birthday-link` | [birthday-link.jsonl](../fixtures/benchmark/v0.2/botsv3/birthday-link.jsonl) | `needs_verification` | `birthday-link.jsonl:L1–L2` 的 Message-ID 相同。Exchange 记录送达，SMTP 传感器观测到 `250`。`birthday-link.jsonl:L4–L5` 记录同一浏览器进程创建两个不同文件。`birthday-link.jsonl:L7–L8` 的主机和进程代号相同。 | `birthday-link.jsonl:L8` 的 Sysmon `UtcTime` 与 Splunk `_time` 相差约 21 小时 34 分 22 秒。按 `_time` 排序，L8 比 L7 晚 5 秒，按 `UtcTime` 排序则在进程启动之前。还缺收件人与主机的归属、邮件交互与文件或进程活动的关联证据。 | 先核对原始 Sysmon 事件及 Splunk 对时间字段的解析，再判断进程启动和网络连接的顺序。现有切片无法把邮件交互、目标终端和失陷迹象连起来。 |
| `financial-plan` | [financial-plan.jsonl](../fixtures/benchmark/v0.2/botsv3/financial-plan.jsonl) | `not_supported_by_current_evidence` | `financial-plan.jsonl:L1` 记录一封邮件被隔离。`financial-plan.jsonl:L2–L3` 记录另一 Message-ID 的邮件送达，且对应 SMTP 事务返回 `250`。`financial-plan.jsonl:L4` 记录一次 `svchost.exe` 启动。 | `financial-plan.jsonl:L1–L3` 中两封邮件的 Message-ID 不同，缺少关联两条邮件跟踪的记录。`financial-plan.jsonl:L4` 缺少能判定进程性质的上下文，也缺少收件人到主机的归属、邮件交互和进程因果证据。 | 当前四条记录无法证明被隔离的邮件后来送达，也无法将终端活动与任一封邮件关联。结论限于当前证据覆盖的范围。 |

人工标注确认者：`ghostfox-cs`。确认日期：2026-12-07（Asia/Shanghai，UTC+08:00）。评审提交 SHA：`0c90d57991c63e047eecf537f5193a6714d9fd9208bc67720d5d21af63208f4c`。两案的人工标注结论已确认。

## 证据核对点

| 案例 / 行 | 核对内容 |
| --- | --- |
| 生日链接 L1–L2 | 比较 Message-ID 代号。分别判断 Exchange 的 `Delivered` 和 SMTP 传感器的 `250` 各能说明什么。 |
| 生日链接 L3–L7 | 按事件类型、主机代号、进程代号和 UTC 核对文件创建及进程启动。判断可否从部分下载、文件创建和进程发生时间推断点击或因果关系。 |
| 生日链接 L7–L8 | 核对相同的进程代号与两个时间字段。Sysmon 的 `UtcTime` 与 Splunk 的 `_time` 相差约 21 小时 34 分。请记录这个差异对排序及引用的影响。 |
| 财务计划 L1–L3 | 同一收件人代号对应两条邮件跟踪。核对各自的 Message-ID 和状态，再比对 SMTP 记录。判断是否存在支持“同一封被隔离的邮件后来又送达”的证据。 |
| 财务计划 L4 | 核对同窗口的服务宿主进程。说明需要哪类额外记录才能证明收件人归属、邮件交互或进程因果。 |

## 来源与重放

来自 Splunk Boss of the SOC v3 公开演练。归档内许可为 [CC0 1.0](../fixtures/benchmark/v0.2/botsv3/LICENSE-BOTSV3.txt)。[切片输入清单](../fixtures/benchmark/v0.2/botsv3/selection.json) 固定官方归档 SHA-256、Splunk bucket 和选中事件原始字节的 SHA-256。[切片校验清单](../fixtures/benchmark/v0.2/botsv3/manifest.json) 固定投影输出的行数、字节数和 SHA-256。BOTS v3 项目和数据下载地址见 [Splunk 官方仓库](https://github.com/splunk/botsv3)。

投影保留邮件状态、协议响应、事件发生时间、Splunk `_time`、Sysmon 事件类型和复核所需的关联字段。收件人、主机、消息、进程、文件及对端标识采用确定性代号。进程代号按主机与 Sysmon ProcessGuid 计算。切片仅包含投影记录。归档、导出的完整日志、邮件正文、URL、命令行及文件内容均留在仓库之外。证据入库后验证投影字节，归档重切验证上游来源。

| 数据源 | Canonical Event | 关联边界 |
| --- | --- | --- |
| Exchange Online Message Trace | `email.trace_observed` | 表示指定 Message-ID 和收件人的服务端状态。 |
| Splunk Stream SMTP | `email.smtp_transaction_observed` | 通过同租户、同调查范围内的 Message-ID 与邮件跟踪对照。SMTP 响应对应观测到的事务。 |
| Windows Sysmon 1 / 11 / 3 | `process.created` / `file.created` / `network.flow_observed` | 端点关联以主机和 ProcessGuid 为准。时间差超过 5 分钟时保留原值并提示复核。 |

在仓库根目录，使用 Python 3.12、项目依赖、本地 PostgreSQL 和 Splunk `exporttool`。用于生成提交切片的 Splunk 版本为 9.4.1。解出固定 bucket 并离线重切后，可逐文件比对 `manifest.json`。

```bash
python -m scripts.slice_botsv3 --archive /path/to/botsv3_data_set.tgz --splunk /path/to/splunk/bin/splunk --out /tmp/botsv3-slices
python -m scripts.replay_botsv3 --out /tmp/sentinelflow-c1
```

重放读取仓库中的固定切片，为每个案例使用独立 PostgreSQL schema。沿用来源注册、导入去重、实体解析、快照冻结、调查和 package 校验。输出 `report.json` 和两个 package。报告通过 `文件名:行号` 对照引用，单次运行的快照及引用 ID 由该运行的证据批次产生。

两份切片属于同一公开演练，适用于检查跨层导入和证据边界。此表的人工标注在评审记录中收集，后续签核后可用于研究评分。
