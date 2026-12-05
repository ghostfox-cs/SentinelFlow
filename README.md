# SentinelFlow

**证据驱动的自主安全调查平台**

Evidence-Driven Autonomous Security Investigation Platform

当前版本包含 v1.0.0 数据契约、离线安全意识演练，以及 Wazuh 和 PSL 的本地 JSONL 导入。演练与导入结果保存在 PostgreSQL 中。

## Windows 本地部署

准备 Git 和 Docker Desktop。启动 Docker Desktop 并等待 Docker Engine 就绪。以下命令适用于 **Windows 命令提示符（CMD）**。 [Docker Desktop 安装说明](https://docs.docker.com/desktop/setup/install/windows-install/)

### 更新已有仓库

如果 `D:\AI for security\SentinelFlow` 是已克隆的仓库，先检查工作区。

```cmd
cd /d "D:\AI for security\SentinelFlow"
git status --short --branch
```

如果只有分支状态一行，切换到 `main` 并拉取代码。

```cmd
git switch main
git pull --ff-only origin main
dir compose.yaml
```

如果有需要保留的本地改动，或者该目录此前没有用 Git 克隆，可以把本次代码克隆到旁边的 `SentinelFlow-local` 目录。

```cmd
cd /d "D:\AI for security"
git clone https://github.com/ghostfox-cs/SentinelFlow.git SentinelFlow-local
cd SentinelFlow-local
dir compose.yaml
```

首次安装且目标目录尚不存在时，可以将第二段命令中的目录名改为 `SentinelFlow`。

### 启动服务

在能看到 `compose.yaml` 的仓库根目录执行。

```cmd
docker info
docker compose version
docker compose up --build --wait
docker compose ps -a
curl.exe -fsS http://127.0.0.1:8000/ready
```

Compose 先启动 PostgreSQL，再执行 Alembic 迁移，最后启动应用。`migrate` 显示 `Exited (0)` 表示迁移执行成功。就绪接口返回 `{"status":"ready"}` 后，在本机浏览器打开 [演练页面](http://127.0.0.1:8000/lab)。

暂停时可以运行 `docker compose stop`。再次启动可运行 `docker compose up --wait`，活动和导入清单会保存在 PostgreSQL 数据卷中。

### 常见启动问题

| 现象 | 检查与处理 |
|---|---|
| CMD 提示找不到 `Set-Location` | 使用 `cd /d "D:\AI for security\SentinelFlow"` 进入项目目录。 |
| Compose 提示 `no configuration file provided: not found` | 执行 `dir compose.yaml`。如果文件缺失，先按上面的步骤拉取或克隆仓库。 |
| `docker info` 无法连接 Docker Engine | 打开 Docker Desktop，等 Engine 启动后再运行该命令。 |
| 浏览器显示 `ERR_CONNECTION_REFUSED` | 先在 CMD 调用 `/ready`。如果 PowerShell 或 CMD 能收到就绪响应，用 Windows 上的 Edge 或 Chrome 打开演练页。 |
| 构建失败、应用未就绪或迁移退出非零 | 查看下面的容器状态和日志，保留第一条报错。 |

```cmd
docker compose ps -a
docker compose logs --tail 60 db migrate app
```

## 本地演练

在页面点击 **创建演练活动**，然后点击 **启动活动**。模拟收件箱提供 **查看培训提示** 和 **举报消息**。**回放演练** 会补齐参考动作并生成两条合成终端记录。页面分别提供 PSL 和终端事件的 JSONL 下载。

同一活动重复回放时，导出内容和活动统计保持一致。参考回放包括 1 次模拟投递、1 次培训页查看、1 次举报和 2 条合成终端事件。查看事件的访问分类为 `unknown`。样本和实测结果见 [Task 02 参考案例](fixtures/contracts/cases/awareness-001/README.md) 与 [G1 验收记录](docs/verification/task03-g1.md)。

## 导入 Wazuh 和 PSL JSONL

在同一个 CMD 窗口、仓库根目录导入内置样本。

```cmd
docker compose exec -T app python -m sentinelflow.cli ingest-wazuh fixtures/contracts/cases/awareness-001/wazuh.jsonl
docker compose exec -T app python -m sentinelflow.cli ingest-psl fixtures/contracts/cases/awareness-001/psl.jsonl
```

如需导入活动下载的 PSL 文件，把它复制到当前目录后执行。

```cmd
docker compose cp .\events.jsonl app:/tmp/events.jsonl
docker compose exec -T app python -m sentinelflow.cli ingest-psl /tmp/events.jsonl
```

导入结果会打印 `batch_id`、接收数、接受数和逐行拒收原因。将下方 UUID 替换为实际的 `batch_id` 即可查询保存的清单。

```cmd
docker compose exec -T app python -m sentinelflow.cli import-report 00000000-0000-0000-0000-000000000000
```

字段要求、退出码与验证结果见 [离线导入说明](docs/contracts/offline-source-import.md) 和 [D04 验收记录](docs/verification/task04-d04.md)。

## Python 开发模式

本机有 Python 3.12 和可连接的 PostgreSQL 时，可以直接运行。将示例数据库地址换成你的开发库连接地址。

```cmd
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
set "SENTINELFLOW_DATABASE_URL=postgresql+psycopg://user:password@127.0.0.1:5432/sentinelflow"
.venv\Scripts\python.exe -m alembic upgrade head
.venv\Scripts\python.exe -m uvicorn sentinelflow.main:app --host 127.0.0.1 --port 8000
```

在另一个 CMD 窗口运行验证。测试数据库账号需要有创建临时 schema 的权限。

```cmd
cd /d "D:\AI for security\SentinelFlow"
set "SENTINELFLOW_TEST_DATABASE_URL=postgresql+psycopg://user:password@127.0.0.1:5432/sentinelflow_test"
.venv\Scripts\python.exe scripts\validate_contracts.py
.venv\Scripts\python.exe -m pytest -q
```
