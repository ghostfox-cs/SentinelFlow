# SentinelFlow v0.1.0-rc.1 发布候选

## 冻结范围

| 项目 | 版本或标识 |
|---|---|
| 发布候选 | `v0.1.0-rc.1` |
| 代码版本 | 以本次空库复验的完整 Git SHA 为准，待 CI 归档 |
| 应用版本 | `0.1.0` |
| 数据库迁移 | Alembic `0006` |
| Benchmark Dataset | `v0.1`，固定种子 `7607` |
| 数据锁清单 SHA-256 | `7daffdaa73a4a2077d8ff5883fa692ab4e91fafd1d1aaf31fafbbbdac93b67fe` |

数据锁记录人工标注、固定源文件和 12 个案件各批次的字节级 SHA-256。评分器在运行前验证清单。[Benchmark 数据锁](../fixtures/benchmark/v0.1/sha256.json)

## 交付物核对

| 编号 | 交付物 | 仓库位置 |
|---|---|---|
| D01 | 统一事件 Schema v1.0.0 | [Canonical Schema](../schemas/v1/canonical-event.schema.json) · [规范事件参考样本](../fixtures/contracts/cases/awareness-001/canonical.jsonl) |
| D02 | 演练事件 Schema v1.0.0 | [PSL Schema](../schemas/v1/phishing-simulation-event.schema.json) · [演练事件参考样本](../fixtures/contracts/cases/awareness-001/psl.jsonl) |
| D03 | 本地安全意识演练 | [演练模块](../sentinelflow/lab.py) · [G1 复验记录](verification.md#task-03-lab-replay-g1) |
| D04 | Wazuh / PSL 导入 | [源连接器](../sentinelflow/connectors.py) · [导入验收记录](verification.md#task-04-offline-import-d04) |
| D05 | 事件规范化、去重与冲突处理 | [规范化实现](../sentinelflow/normalization.py) · [D05 验收记录](verification.md#task-05-canonical-normalization-d05) |
| D06 | 作用域实体解析 | [实体解析实现](../sentinelflow/entities.py) · [实体键定义](data-contracts.md#scoped-entity-resolution) |
| D07 | 可追溯证据图谱 | [图谱实现](../sentinelflow/graph.py) · [图谱验收记录](verification.md#task-08-evidence-graph-d07) |
| D08 | 原始证据与 SHA-256 核验 | [证据实现](../sentinelflow/evidence.py) · [完整性验收记录](verification.md#task-06-raw-evidence-verification-d08) |
| D09 | 只读调查 API 与基准评测 | [API 契约](data-contracts.md#read-only-investigation-api) · [数据集](../fixtures/benchmark/v0.1/) · [评分器](../sentinelflow/benchmark.py) |
| D10 | 端到端演示、部署和报告 | [Compose 配置](../compose.yaml) · [演示脚本](../sentinelflow/acceptance.py) · [预验收记录](verification.md#task-11-end-to-end-pre-acceptance-d10) |

## 空库复验

Phase 1 Acceptance 工作流校验实际检出的 Git SHA，为该次运行启动独立的 Compose 项目和数据库，执行自动化测试、演练回放、导入、图谱和 API 原文核验，再运行固定基准。工作流保存验收 JSON、JUnit 报告、部署日志和版本记录。[验收工作流](../.github/workflows/phase-1-acceptance.yml)

**结项状态**　等待发布候选的空库复验和验收报告归档。

## 复现步骤

在 Windows CMD 下检出表中的完整 Git SHA，并使用新的 Compose 项目名，创建本次验收专用的数据库卷。

```cmd
set "SF_REVISION=替换为冻结范围表中的完整GitSHA"
set "SF_PROJECT=sentinelflow-rc1-%RANDOM%-%RANDOM%"
git switch --detach %SF_REVISION%
docker compose -p %SF_PROJECT% up --build --wait
docker compose -p %SF_PROJECT% exec -T app python -m sentinelflow.benchmark --check-fixtures
docker compose -p %SF_PROJECT% exec -T app python -m sentinelflow.acceptance --revision %SF_REVISION% > acceptance-report.json
```
