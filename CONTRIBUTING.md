# 贡献指南

从最新的 `main` 创建分支。契约变更请同时更新对应样例并运行 `python scripts/validate_contracts.py`。有 PostgreSQL 测试库时，设置 `SENTINELFLOW_TEST_DATABASE_URL` 后运行 `python -m pytest`。

请在 PR 中记录适用的迁移、回归测试和部署验证。提交的样例和发布归档应只包含合成数据。发布验收见[发布说明](docs/release-v0.1.1.md)。
