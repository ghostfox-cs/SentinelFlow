# SentinelFlow v0.1.1 发布验收

正式候选是已经进入 `main` 的一个完整 Git SHA。Linux CI 和 Windows Docker Desktop 要验证同一个 SHA。PR 联验用于合并审查，发布使用 `main` 上通过的 Phase 1 Acceptance。

## 部署

Windows、macOS 使用 Docker Desktop 的 Linux 容器模式。Ubuntu 使用 Docker Engine 和 Compose 插件。在仓库根目录执行：

```text
docker compose up --build --wait
curl -fsS http://127.0.0.1:8000/ready
```

Windows CMD 使用 `curl.exe`。若端口被占用，可在本地 `.env` 文件中设置 `SENTINELFLOW_HOST_PORT`。应用仅绑定回环。通常可用 `docker compose port app 8000` 查到实际端口。服务就绪后可访问演练页面。`docker compose stop` 暂停服务，数据保存在 PostgreSQL 数据卷中。

## Windows Docker Desktop 验收

在待验收提交的干净检出上运行以下 PowerShell 命令。脚本使用独立的 Compose 项目、空数据卷和自动分配的回环端口，验证 Windows 到容器的实际连通、迁移版本、镜像 revision、演练和双层基准。脚本结束后清理本次演练的容器与数据卷。

```powershell
.\scripts\windows_release_check.ps1
```

结果写入 `release-output/windows/`，包含 `windows.json`、`readiness.json`、`acceptance.json`、`benchmark.json` 和 `SHA256SUMS`。再次验收用 `-OutputDirectory` 指定新目录。

## Linux CI 验收

`main` 的每次推送触发 Phase 1 Acceptance，也可在 `main` 上手动运行。检查运行的提交、分支和结论，下载 `phase-1-acceptance`。归档包括：

| 项目 | 文件 |
| --- | --- |
| 候选来源、检出和依赖锁 | `release-context.json`、`revision.txt`、`inputs-sha256.txt` |
| 迁移、就绪、实际绑定 | `migration-head.txt`、`readiness.json`、`binding.txt` |
| 旧库升级、迁移失败、恢复演练 | `upgrade-recovery.json` |
| 契约、测试、演练和双层基准 | `contracts.log`、`tests.xml`、`acceptance.json`、`benchmark.json`、`benchmark.xml` |
| 受控 API 的匿名 401、授权原文和审计 | `controlled-readiness.json`、`controlled-binding.txt`、`controlled-acceptance.json`、`controlled-audit-counts.txt` |
| 固定 Python/PostgreSQL 镜像来源、应用镜像及平台 | `images.txt`、`sentinelflow-image.tar.gz`、Docker 与 Compose 版本 |
| 依赖漏洞与高严重度静态分析 | `dependency-audit.json`、`static-analysis.json` |
| 归档校验 | `SHA256SUMS` |

应用构建使用固定的 Python 3.12.16 镜像索引，数据库使用固定的 PostgreSQL 16.16 镜像索引。Linux 归档包含应用镜像、配置 ID 和平台。运行失败时保存的诊断归档也可下载，发布仅采用通过的运行。

## 旧库升级和恢复

`scripts/release_upgrade.py` 从已归档的 v0.1.0-rc.1 提交初始化 0006 数据库，导入两种参考输入、生成有边的图谱并核对原文摘要。备份并升级后，它检查行数、历史快照与原文，演练失败迁移返回 503，并在独立数据库恢复备份。

升级前先停止写入并备份应用所用的 PostgreSQL 数据库。保存旧镜像和原卷，验证独立恢复库后再切换。已执行原文清理的部署须遵守原有备份期限和保全策略。

## 发布 v0.1.1

在完成维护者审批和版权核对后，按以下顺序操作：

1. 选择 `main` 上通过联验的具体 SHA。在 GitHub Actions 上确认运行名称、分支、SHA 和成功结论。
2. 下载该次 Linux 归档，把同一 SHA 的 Windows 归档放在 `release-output/windows/`。以 Bash 执行校验，保留 `release-verification.json` 作为发布记录。

```bash
set -e
revision=FULL_SHA
run_id=LINUX_RUN_ID
git fetch --no-tags origin main
git merge-base --is-ancestor "$revision" origin/main
git switch --detach "$revision"
gh run view "$run_id" --json workflowName,event,headBranch,headSha,conclusion |
  jq -e --arg revision "$revision" '
    .workflowName == "Phase 1 Acceptance" and .headBranch == "main" and
    .headSha == $revision and .conclusion == "success" and
    (.event == "push" or .event == "workflow_dispatch")
  '
gh run download "$run_id" --name phase-1-acceptance --dir release-output/linux
python -m scripts.verify_release_evidence --revision "$revision" \
  --linux release-output/linux --windows release-output/windows > release-output/release-verification.json
```

3. 校验成功后，归档 Linux/Windows 证据，创建精确指向该 SHA 的版本标签和 GitHub 发布草稿。若标签已经存在，先验证其提交；发现不同的提交立即停止。发布草稿中的记录和附件经核对后，维护者可在 GitHub 点击 Publish release。

```bash
set -e
tar -czf release-output/linux-evidence.tar.gz -C release-output/linux .
tar -czf release-output/windows-evidence.tar.gz -C release-output/windows .
if git show-ref --verify --quiet refs/tags/v0.1.1; then
  test "$(git rev-parse 'v0.1.1^{commit}')" = "$revision"
else
  git tag -a v0.1.1 "$revision" -m "SentinelFlow v0.1.1"
fi
git push origin refs/tags/v0.1.1
gh release create v0.1.1 --verify-tag --draft --title "SentinelFlow v0.1.1" \
  --notes-file CHANGELOG.md \
  release-output/linux-evidence.tar.gz release-output/windows-evidence.tar.gz \
  release-output/release-verification.json
```

在 GitHub Release 页面核对标签解析到的 SHA 和三个附件。发布后以 Release URL 作为最终验收记录。
