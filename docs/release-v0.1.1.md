# SentinelFlow v0.1.1 发布验收

本说明随候选代码提交。最终候选以 Task 18 联验通过后的确切 Git SHA 为准。

## Linux 验收记录

GitHub Actions 的 Phase 1 Acceptance 在合成数据上执行空卷部署、旧库升级、
恢复演练、调查和基准。验收归档须使用与候选相同的 revision，包含以下文件。

| 项目 | 归档 |
| --- | --- |
| 检出代码与依赖、数据锁 | `revision.txt`、`inputs-sha256.txt` |
| 迁移、就绪及实际绑定 | `migration-head.txt`、`readiness.json`、`binding.txt` |
| 0006 旧库、升级、回滚阻断、恢复 | `upgrade-recovery.json`，含事件与图谱行数、旧原文校验和及备份摘要 |
| 契约、测试、基准、G1–G5 | `contracts.log`、`tests.xml`、`benchmark.json`、`benchmark.xml`、`acceptance.json` |
| 镜像与平台 | `images.txt`、`sentinelflow-image.tar.gz`、Docker 与 Compose 版本 |
| 归档校验 | `SHA256SUMS`，在归档目录运行 `sha256sum -c SHA256SUMS` |

应用镜像固定 Python 3.12.16 官方多架构索引。PostgreSQL 固定 16.16 官方索引。
应用由本次构建的 OCI 镜像配置 ID、平台及镜像归档摘要共同定位。
本轮冻结和审批仍需要同一候选的受控 API 验收记录。

## 旧库升级和恢复演练

`scripts/release_upgrade.py` 从指定的 v0.1.0-rc.1 SHA 初始化 0006 库，
通过旧 CLI 导入两种输入、生成有边的图谱和原文摘要，备份后升级并对账。
它还在独立空库模拟迁移失败并验证 503，在另一套独立库还原备份并重新抽核。
生产或受控环境中先停止写入并保留原卷与日志。验证独立恢复库后，才切换到旧镜像和恢复库。
已经执行原文清理的环境应遵守备份有效期与保全策略。

Windows CMD 部署命令已提供。Windows Docker Desktop 实测状态为待登记。

## 受控 API 联验

Task 18 候选同一次 Ubuntu workflow 还记录 `controlled-readiness.json`、
`controlled-binding.txt`、`controlled-acceptance.json` 和
`controlled-audit-counts.txt`。受控 Compose 使用独立 PostgreSQL 角色，
该账户无权修改原文目录。联验检查匿名 401、授权原文及其摘要，并与本地
演练和双层基准使用同一代码 SHA。权限矩阵、限流复位和审计写失败场景
随 `tests.xml` 归档。批准后从实际通过的 SHA 选择最终发布候选。
