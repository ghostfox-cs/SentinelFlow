# SentinelFlow v0.1.0-rc.1 发布候选

## 冻结范围

| 项目 | 版本或标识 |
|---|---|
| 发布候选 | `v0.1.0-rc.1` |
| 代码版本 | `9363d29bd74a2412245383261a7de726d136d36081dd64a323bee749abc41e78` |
| Git tree | `c9231f2372747233d064bc6aa089ac59d07d346f43c5f4bf013a4dd6f102e114` |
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

| 门槛 | 预期 | 实测 | 结论 |
|---|---|---|---|
| G1 演练 | 同一活动可回放两次并导出一致结果 | 两次导出逐字节相同。PSL 5 条、Wazuh 2 条，跨源请求返回 `403` | 通过 |
| G2 接入 | 合法记录通过 Schema 校验，预设重复不新增事件 | 7/7 条现场导出通过规范 Schema，7/7 条重复指回原事件，新增 0 条。基准的预设冲突和非法时间也得到预期结果 | 通过 |
| G3 图谱 | 实体和关系 Precision 各 ≥95%，核心关系齐全，确认边证据覆盖率 100% | 完整场景输出 7/7 条核心关系。基准实体 TP/FP/FN 为 83/0/0，关系为 76/0/0，两项 Precision 和 Recall 均为 100%，证据覆盖 76/76 | 通过 |
| G4 溯源 | 原记录可回查，未改动字节匹配，改动有核验记录 | API 核验了 7 条事件原文和 1 份场景原文。基准来源链接 57/57，故意改动的一条记录触发 SHA-256 不匹配并留下诊断 | 通过 |
| G5 复现 | 全新 Docker 部署、自动化测试通过，至少运行 1 个完整场景和 9 个反例 | Ubuntu 上从独立空库启动 Compose。Alembic 迁移退出码为 0，应用和数据库就绪。30/30 项测试通过，12/12 个基准案件通过，其中 10 个是反例 | 通过 |

**结项状态**　D01–D10 已核对，固定候选的 G1–G5 全部通过。复验覆盖本地合成演练、冻结样本及 GitHub Actions Ubuntu 上的 Docker Compose。

**验收归档**　`acceptance.json` 保存逐案评分和实际事件计数，`tests.xml` 保存测试结果。归档同时包含 Compose 状态、日志、检出的 Git SHA、数据锁摘要。ZIP 的 SHA-256 为 `22729f4b33074fd2ec88cf6341632c4dbc12026f768a9efe5c489d3640648c8b`。[CI 运行](https://github.com/ghostfox-cs/SentinelFlow/actions/runs/47554648317) · [完整验收归档](https://github.com/ghostfox-cs/SentinelFlow/actions/runs/47554648317/artifacts/15946764418)

## 复现步骤

在 Windows CMD 下检出表中的完整 Git SHA，并使用新的 Compose 项目名，创建本次验收专用的数据库卷。

```cmd
set "SF_REVISION=9363d29bd74a2412245383261a7de726d136d36081dd64a323bee749abc41e78"
set "SF_PROJECT=sentinelflow-rc1-%RANDOM%-%RANDOM%"
git switch --detach %SF_REVISION%
docker compose -p %SF_PROJECT% up --build --wait
docker compose -p %SF_PROJECT% exec -T app python -m sentinelflow.benchmark --check-fixtures
docker compose -p %SF_PROJECT% exec -T app python -m sentinelflow.acceptance --revision %SF_REVISION% > acceptance-report.json
```
