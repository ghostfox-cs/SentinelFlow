# 贡献指南

从最新的 `main` 创建分支。契约变更请同时更新对应样例并运行 `python scripts/validate_contracts.py`。有 PostgreSQL 测试库时，设置 `SENTINELFLOW_TEST_DATABASE_URL` 后运行 `python -m pytest`。

新增工作先建立 Issue，明确范围、负责人和验收标准；每项工作用独立分支和 PR 提交，避免直接推送 `main`。合并前由另一位成员评审，并检查适用的 CI 结果。涉及核心架构、数据库迁移或冻结数据契约的改动，须先完成设计评审。

Phase 2 的分工与评测治理见[协作与独立评测计划](docs/phase-2-collaboration.md)。人工标签审核使用[独立复核模板](docs/benchmark-independent-review-template.md)，不得将模型草稿或工程测试结果冒充人工签核或研究准确率。

请在 PR 中记录适用的迁移、回归测试和部署验证。提交的样例和发布归档应只包含合成数据。发布验收见[发布说明](docs/release-v0.1.1.md)。
