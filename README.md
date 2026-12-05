# SentinelFlow

**证据驱动的自主安全调查平台** · Evidence-Driven Autonomous Security Investigation Platform

当前版本支持离线安全意识演练、合成终端事件回放，以及 Wazuh 和 PSL JSONL 导入。应用使用 PostgreSQL 保存演练事件、导入记录和逐行处理结果。

## Windows 本地部署

安装 Git 和 [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/)，启动 Docker Desktop 并等待引擎就绪。以下命令在 **Windows 命令提示符（CMD）** 中执行。

首次部署时，从你希望存放项目的目录克隆仓库。

```cmd
git clone https://github.com/ghostfox-cs/SentinelFlow.git
cd SentinelFlow
```

更新已有仓库时，进入仓库根目录并运行 `git status --short --branch`。确认工作区干净后，运行 `git switch main` 和 `git pull --ff-only origin main`。如果需要保留本地改动，可以将仓库另外克隆到 `SentinelFlow-local`。

在包含 `compose.yaml` 的目录启动应用。

```cmd
docker compose up --build --wait
curl.exe -fsS http://127.0.0.1:8000/ready
```

Compose 依次启动 PostgreSQL、运行 Alembic 迁移和启动应用。收到 `{"status":"ready"}` 后，打开 [演练页面](http://127.0.0.1:8000/lab)。暂停可运行 `docker compose stop`，再次启动可运行 `docker compose up --wait`，数据保存在 PostgreSQL 数据卷中。

如果启动失败，先用 `docker info` 确认引擎就绪，再用 `dir compose.yaml` 确认当前目录。用以下命令查看容器状态和日志。

```cmd
docker compose ps -a
docker compose logs --tail 60 db migrate app
```

迁移容器显示 `Exited (0)` 表示迁移成功。

## 运行演练与导入样本

在演练页面创建并启动活动，然后点击 **回放演练**。参考回放生成 1 次模拟投递、1 次培训页查看、1 次举报和 2 条合成终端记录。同一活动重复回放时，统计和导出保持一致。页面提供 PSL 和终端事件的 JSONL 下载。

在仓库根目录执行以下命令以导入内置样本。

```cmd
docker compose exec -T app python -m sentinelflow.cli ingest-wazuh fixtures/contracts/cases/awareness-001/wazuh.jsonl
docker compose exec -T app python -m sentinelflow.cli ingest-psl fixtures/contracts/cases/awareness-001/psl.jsonl
```

导入从页面下载的 PSL 文件时，将下方文件名换成实际路径。

```cmd
docker compose cp .\events.jsonl app:/tmp/events.jsonl
docker compose exec -T app python -m sentinelflow.cli ingest-psl /tmp/events.jsonl
```

导入结果包含 `batch_id`、接收数、接受数和逐行拒收原因。将占位 UUID 换成实际 `batch_id`，即可查询已保存的导入清单。

```cmd
docker compose exec -T app python -m sentinelflow.cli import-report 00000000-0000-0000-0000-000000000000
```

## Python 开发模式

准备 Python 3.12 和可连接的 PostgreSQL。将示例连接地址换成你的开发库地址。

```cmd
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
set "SENTINELFLOW_DATABASE_URL=postgresql+psycopg://user:password@127.0.0.1:5432/sentinelflow"
.venv\Scripts\python.exe -m alembic upgrade head
.venv\Scripts\python.exe -m uvicorn sentinelflow.main:app --host 127.0.0.1 --port 8000
```

在另一个 CMD 窗口进入仓库根目录运行验证。测试账号需要有创建临时 schema 的权限。

```cmd
set "SENTINELFLOW_TEST_DATABASE_URL=postgresql+psycopg://user:password@127.0.0.1:5432/sentinelflow_test"
.venv\Scripts\python.exe scripts\validate_contracts.py
.venv\Scripts\python.exe -m pytest -q
```

## 项目文档

- [一期架构与数据流](docs/architecture.md)
- [数据契约、导入格式与参考样本](docs/data-contracts.md)
- [里程碑验收与复现方法](docs/verification.md)
