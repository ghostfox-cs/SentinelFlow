# SentinelFlow

**证据驱动的自主安全调查平台** · Evidence-Driven Autonomous Security Investigation Platform

SentinelFlow 帮助 SOC 分析人员将邮件、终端等遥测关联到同一案件，查看冻结证据和竞争假设，并追溯「支持」「当前证据不支持」或「待核实」三态结论的依据。钓鱼调查提供一键端到端演示，OTRF APT29 样本覆盖端点单源调查，BOTS v3 样本覆盖邮件与终端的跨来源核查。

**Phase 2 工程验收已通过，`v0.2.0` 待发布。** `main` 已包含 BOTS v3、离线规则重放、专用验收工作流和类型化 Guardrails。独立人工签核按项目安排暂缓。 [Phase 2 结项报告](docs/phase-2-closeout-report.md)

v0.1.1 起冻结纯基础设施加固。后续底座改动由调查闭环的实际需求或阻断性缺陷驱动。

## Phase 2 调查与离线核验

`investigate` 和 `export-package` 要求已冻结且摘要有效的快照。历史 `legacy_partial` 快照仍可通过图谱接口查看，需重建后才能调查。规则集 1.0.0 的历史调查需重新运行。若旧快照的输入包含 SMTP 记录，但图谱尚无对应关系，先用原批次重建快照。

钓鱼调查分别记录邮件提交、SMTP 接收和 SMTP 拒绝。SMTP 接收只证明邮件服务器接收。充分性门控要求同一邮件与收件人、受控资产归属以及同一进程的创建与连接形成有序链路。链接访问到进程创建、进程创建到网络连接两个区间各采用五分钟默认窗口。多条来自同一遥测源的记录和场景映射均不构成独立来源佐证。

```bash
python -m sentinelflow.cli export-package <snapshot_id> > investigation.json
python -m sentinelflow.cli verify-package investigation.json
python -m sentinelflow.cli verify-package investigation.json --expected-snapshot-sha256 <trusted_sha256>
```

调查包 1.2 包含冻结快照、时间线和证据索引。`verify-package` 复算包与快照摘要、核对引用，并按结构化结论重建 Markdown。执行调查时会按冻结摘要重新核验原始遥测字节。旧版 1.0 包仅支持外层摘要检查。

需要重新执行原调查规则时，先在可连接原证据库的环境生成重放包。以下 Bash 命令使用已冻结的 `SNAPSHOT_ID` 和独立保存的 `SNAPSHOT_SHA256`。第二条命令可在离线环境执行。

```bash
python -m sentinelflow.cli investigate "$SNAPSHOT_ID" --replay-bundle-out case.replay.json
python -m sentinelflow.cli replay-package case.replay.json --expected-snapshot-sha256 "$SNAPSHOT_SHA256"
```

规则重放逐项比对结论、充分性检查、阻塞原因、假设、主张和技能决策。重放包可能含规范事件的敏感属性，应按案件证据的权限保管。 [重放说明](docs/phase-2-closeout-c3-rule-replay.md)

## 一键钓鱼调查 Demo

使用 Docker Compose，在仓库根目录的 Bash 或 Windows Git Bash 执行。

```bash
bash scripts/run-phishing-demo.sh
```

命令启动本地服务并运行内置合成调查。每次成功运行会在 `demo-output/phishing-demo.*` 下生成独立的调查包 `investigation.json`、报告 `investigation.md` 和验证摘要 `verification.json`。同一数据库中重复运行会复用同一批合成证据，追加一轮可审计的调查。使用同一版本时，两轮指向同一个冻结快照。

已经启动 Compose 时，在 Windows CMD 或其他终端可直接执行以下单条命令。

```bash
docker compose exec -T app python -m sentinelflow.demo --package-out /tmp/investigation.json --report-out /tmp/investigation.md
```

使用已迁移的本地 PostgreSQL 时，也可运行 `python -m sentinelflow.demo --package-out investigation.json --report-out investigation.md`。脱离数据库核对两个导出文件时执行以下命令，可额外传入可信的 `--expected-snapshot-sha256`。

```bash
python -m sentinelflow.cli verify-package investigation.json --report investigation.md
```

打开[调查工作台](http://127.0.0.1:8000/analyst)，选择 `phishing-demo` 快照。时间线与主张的引用按钮可查看来源及当前证据完整性。报告验证通过后可查看 Markdown 文本。受控模式使用现有调查 API 令牌和案件授权，令牌保存在当次页面的内存里。

## 研发路线图

| 阶段 | 状态 | 核心能力 |
|---|---|---|
| **Phase 1（v0.1.0 / v0.1.1）** | 已完成（底座冻结） | 契约优先数据模型、PSL 离线演练、Wazuh/PSL 导入、字节级证据目录与核验、来源身份注册、不可变快照、受控只读调查 API、20 案流水线基准 |
| **Phase 2（v0.2.0）** | 工程验收通过，待发布 | 多源证据调查、竞争假设、充分性门控、H1–H3 消融、可验证报告和离线规则重放。 [结项报告](docs/phase-2-closeout-report.md) |
| **Phase 3（研究扩展）** | 数据准备与方案规划 | 已接入 [LANL 身份调查](fixtures/benchmark/v0.3/lanl-identity/README.md) 和 [Reasoner 规划接口](docs/reasoner-interface.md)。后续扩充端点、身份和网络调查，采集专家轨迹，满足准入条件后再开展训练实验。 |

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

Compose 依次启动 PostgreSQL、运行 Alembic 迁移和启动应用。收到 `{"status":"ready"}` 后，打开 [调查工作台](http://127.0.0.1:8000/)。暂停可运行 `docker compose stop`，再次启动可运行 `docker compose up --wait`，数据保存在 PostgreSQL 数据卷中。

如果启动失败，先用 `docker info` 确认引擎就绪，再用 `dir compose.yaml` 确认当前目录。用以下命令查看容器状态和日志。

```cmd
docker compose ps -a
docker compose logs --tail 60 db migrate app
```

迁移容器显示 `Exited (0)` 表示迁移成功。

若本机已有应用占用 8000，可在本地 `.env` 设置 `SENTINELFLOW_HOST_PORT`。发布用的空卷演练和证据归档见 [v0.1.1 发布验收](docs/release-v0.1.1.md)。

## 在工作台提交 PSL 案件

1. 点击 **新建案件**，填写案件名称，选择 **钓鱼邮件演练（PSL）**。
2. 数据来源默认是 **生成新的演练数据**，也可以选择一条已回放的演练。提交后系统会导入模拟邮件和合成终端事件，冻结快照并运行调查。
3. 工作台自动打开调查结果。可在事件泳道和时间线核对证据，点击 **查看调查报告** 核验报告，或 **导出调查包**。之后可以从案件列表重新打开结果。

案件提交适用于默认的本地 Compose 模式。受控模式按账户角色开放核实与复核，保留冻结快照的只读权限。后续调查模块在 `sentinelflow/intake.py` 的 `MODULES` 注册来源查询和调查入口，沿用提交接口与快照结果页。

## 在实验室运行演练

在 [演练实验室](http://127.0.0.1:8000/lab) 创建活动，然后点击 **回放演练**。参考回放生成 1 次模拟投递、1 次培训页查看、1 次举报和 2 条合成终端记录。同一活动重复回放时，统计和导出保持一致。点击 **使用此演练新建案件** 可把当前活动带入工作台。页面也提供 PSL 和合成终端事件的 JSONL 下载。

## 通过 CLI 导入 Wazuh 和 PSL JSONL

启动 Compose 后，在包含 `compose.yaml` 的仓库根目录打开 **Windows CMD**。可以先用内置样本验证两种导入命令。

```cmd
docker compose exec -T app python -m sentinelflow.cli ingest-wazuh fixtures/contracts/cases/awareness-001/wazuh.jsonl
docker compose exec -T app python -m sentinelflow.cli ingest-psl fixtures/contracts/cases/awareness-001/psl.jsonl
```

导入自己的文件时，先将 JSONL 复制到应用容器。下面以项目目录中的 `wazuh.jsonl` 和 `psl.jsonl` 为例。PSL 可使用演练页下载的 PSL 文件，合成终端下载则使用 Wazuh 命令。路径含空格时保留引号。

```cmd
docker compose cp ".\wazuh.jsonl" app:/tmp/wazuh.jsonl
docker compose cp ".\psl.jsonl" app:/tmp/psl.jsonl
docker compose exec -T app python -m sentinelflow.cli ingest-wazuh /tmp/wazuh.jsonl
docker compose exec -T app python -m sentinelflow.cli ingest-psl /tmp/psl.jsonl
```

两种导入均要求 UTF-8 JSONL，每行一个 JSON 对象。Wazuh 输入为包含 Sysmon Event ID 1 或 3 的管理器告警对象，PSL 输入为 v1.0.0 事件。完整字段要求见 [离线导入契约](docs/data-contracts.md#offline-source-import)。

| 结果 | 含义 |
|---|---|
| `accepted` | 新增规范事件 |
| `duplicate` | 同一来源标识、内容一致，计入导入清单 |
| `conflict` | 同一来源标识、内容有变，保留原事件和冲突输入 |
| `rejected` | 输入或事件校验失败，清单记录行号和原因 |

把命令输出的实际 `batch_id` 填入下方 `set` 命令。第一条 CLI 命令查询导入清单。第二条将本批新增的 Canonical Event v1.0.0 写到当前目录。

```cmd
set "BATCH_ID=00000000-0000-0000-0000-000000000000"
docker compose exec -T app python -m sentinelflow.cli import-report %BATCH_ID%
docker compose exec -T app python -m sentinelflow.cli export-canonical %BATCH_ID% > canonical.jsonl
```

导入退出码 `0` 表示处理完成，`1` 表示批次已保存且包含冲突或拒收，`2` 表示命令、文件或数据库错误。只有重复记录的批次成功时返回 `0`，规范事件导出为空。

使用旧版 Task 04 数据库时，Compose 启动会应用迁移。原批次仍可查询。如需为旧批次生成规范事件，请重新导入原 JSONL，以便保留源行字节。

## 通过 CLI 定位和核验证据

使用前面设置的 `%BATCH_ID%`，选择首次新增规范事件的批次。清单会列出证据编号、事件编号、原文件行号和 SHA-256。下面第二条命令核验数据库中的原始字节。

```cmd
docker compose exec -T app python -m sentinelflow.cli evidence-manifest %BATCH_ID%
docker compose exec -T app python -m sentinelflow.cli verify-evidence %BATCH_ID%
```

加上 `--file` 可同时对照一个 JSONL 文件。下面使用容器中的 Wazuh 内置样本，请对应使用该文件的导入批次。核验自己的文件时，先按上文复制到容器，再传入相应的容器路径。

```cmd
docker compose exec -T app python -m sentinelflow.cli verify-evidence %BATCH_ID% --file fixtures/contracts/cases/awareness-001/wazuh.jsonl
```

把核验结果中的 `verification_id` 和证据清单中的 `event_id` 分别填入下面的命令。核验报告会保存在数据库中。导出的文件包含单条已核验的原始记录字节。

```cmd
set "VERIFICATION_ID=00000000-0000-0000-0000-000000000000"
set "EVENT_ID=00000000-0000-0000-0000-000000000000"
docker compose exec -T app python -m sentinelflow.cli evidence-report %VERIFICATION_ID%
docker compose exec -T app python -m sentinelflow.cli export-evidence %EVENT_ID% > evidence.json
```

`verify-evidence` 返回 `0` 表示全部通过，`1` 表示存在摘要不符、缺失行或无效引用，`2` 表示批次无规范事件或命令执行出错。重复导入的批次可通过原批次做核验。

## 通过 CLI 解析实体

使用 Wazuh 和 PSL 首次新增规范事件的批次 ID。下面的命令运行内置参考案例。将两个占位 UUID 换成对应的导入批次 ID，结果会保存到当前目录的 `entities.json`。

```cmd
set "WAZUH_BATCH=00000000-0000-0000-0000-000000000000"
set "PSL_BATCH=00000000-0000-0000-0000-000000000000"
docker compose exec -T app python -m sentinelflow.cli resolve-entities %WAZUH_BATCH% %PSL_BATCH% --scenario fixtures/contracts/cases/awareness-001/scenario.json > entities.json
```

`resolve-entities` 接受一个或多个批次。解析自己的日志时可省略 `--scenario`。参考案例用该文件提供可追溯的 URL 观察，命令只读取文件内容。报告包括实体、逐事件引用、网络端点和待复核项。报告将共享 IP、同名账户和跨来源时间接近列为复核项，实体仍按各自的作用域标识。

## 通过 CLI 生成证据图谱

沿用实体解析示例中的 `WAZUH_BATCH` 和 `PSL_BATCH`。命令将图谱快照保存到 PostgreSQL，并把节点、关系、证据和缺口输出到当前目录的 `graph.json`。

```cmd
docker compose exec -T app python -m sentinelflow.cli build-graph %WAZUH_BATCH% %PSL_BATCH% --scenario fixtures/contracts/cases/awareness-001/scenario.json > graph.json
```

将图谱输出中的 `snapshot_id` 填入下方命令，即可读取已保存的图谱和场景原文件。

```cmd
set "SNAPSHOT_ID=00000000-0000-0000-0000-000000000000"
docker compose exec -T app python -m sentinelflow.cli show-graph %SNAPSHOT_ID%
docker compose exec -T app python -m sentinelflow.cli export-graph-scenario %SNAPSHOT_ID% > graph-scenario.json
```

在 `edges[].evidence_refs` 中找到证据编号，再用图谱的 `evidence` 清单查找来源。事件证据列出原文件、行号和 `event_id`，可用前文的 `export-evidence` 导出。场景证据使用 `export-graph-scenario`。仅分析单源或缺少场景文件时，可传入已有批次并省略 `--scenario`，通过 `gaps` 查看证据缺口。

## 使用只读调查 API

服务运行后，用 Windows CMD 查询已保存的案件快照。沿用生成图谱时取得的 `SNAPSHOT_ID`，或从案件列表的 `items[].snapshot_id` 获取。

```cmd
curl.exe -fsS "http://127.0.0.1:8000/api/v1/cases"
curl.exe -fsS "http://127.0.0.1:8000/api/v1/cases/%SNAPSHOT_ID%"
curl.exe -fsS "http://127.0.0.1:8000/api/v1/cases/%SNAPSHOT_ID%/timeline?limit=20"
curl.exe -fsS "http://127.0.0.1:8000/api/v1/cases/%SNAPSHOT_ID%/graph"
```

在图谱的 `edges[].evidence_refs` 中选取一个证据引用，再在 `evidence` 清单中找到同名条目的 `links.detail` 和 `links.raw`。详情展示最新的 SHA-256 核验结果，原文下载返回通过核验的字节。也可以将证据引用填入下方命令。

```cmd
set "EVIDENCE_REF=在这里填入对应的证据引用"
curl.exe -fsS "http://127.0.0.1:8000/api/v1/cases/%SNAPSHOT_ID%/evidence/%EVIDENCE_REF%"
curl.exe -fsS "http://127.0.0.1:8000/api/v1/cases/%SNAPSHOT_ID%/evidence/%EVIDENCE_REF%/raw" -o evidence.bin
```

列表和时间线支持 `limit` 和 `offset` 分页。有下一页时使用响应中的 `next_offset`。完整字段和状态码见 [调查 API 契约](docs/data-contracts.md#read-only-investigation-api)。

## 运行 Benchmark v0.1

启动 Compose 后，用 Windows CMD 检查固定样本的 SHA-256，再运行 12 案评分。第二条命令将报告写到当前目录。

```cmd
docker compose exec -T app python -m sentinelflow.benchmark --check-fixtures
docker compose exec -T app python -m sentinelflow.benchmark > benchmark-report.json
```

评分器在 PostgreSQL 中为每案创建临时 schema，独立迁移、导入和评分，结束后清理临时 schema。分数包含实体和关系的 TP、FP、FN、Precision、Recall、确认边证据覆盖率及去重结果。退出码 `0` 表示通过，`1` 表示评分或断言失败，`2` 表示样本或数据库错误。见 [数据集和评分规则](docs/data-contracts.md#benchmark-dataset-v01)。

## 运行 Benchmark v0.2

启动 Compose 后，在仓库根目录运行结论层基准。报告包含完整配置、H1–H3 消融、逐案判定、引用覆盖和门控结果。

```cmd
docker compose exec -T app python -m sentinelflow.benchmark_v2 > benchmark-v02.json
```

冻结草稿标签存在判定差异时，评分器返回 `1`，并仍输出 JSON。Phase 2 工程验收另行检查覆盖率、安全回归和完整重放。 [专用验收工作流](docs/phase-2-closeout-c4-acceptance.md) · [结项结果](docs/phase-2-closeout-report.md)

## 端到端预验收

在仓库根目录使用专用 Compose 项目运行。此流程会创建一场本地演练，把两次回放的导出用于导入和建图，再通过调查 API 下载证据并运行 12 案 Benchmark。

```cmd
for /f %i in ('git rev-parse HEAD') do set "SF_REVISION=%i"
docker compose -p sentinelflow-acceptance up --build --wait
docker compose -p sentinelflow-acceptance exec -T app python -m sentinelflow.acceptance --revision %SF_REVISION% > acceptance-report.json
```

报告包含代码和数据版本、活动统计、导入及去重计数、图谱快照、证据核验和逐案评分。GitHub 的 Phase 1 Acceptance 工作流从新检出启动 Compose，并保存自动化测试和验收报告。预验收状态见 [D10 验收记录](docs/verification.md#task-11-end-to-end-pre-acceptance-d10)。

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
- [v0.1.0-rc.1 候选版本与结项复验](docs/release-v0.1.0-rc.1.md)
- [v0.1.1 发布验收](docs/release-v0.1.1.md)
- [Phase 2 技术实施计划书（竞争假设、充分性门控与真实数据接入）](docs/phase-2-plan.md)
- [Phase 2 结项报告](docs/phase-2-closeout-report.md)
- [Phase 2 协作与独立评测计划](docs/phase-2-collaboration.md)

### v0.1.1 部署与升级

Linux 在仓库目录运行以下命令，以便把本次源码 SHA 写入镜像和快照。

```bash
export SENTINELFLOW_REVISION="$(git rev-parse HEAD)"
docker compose up --build --wait
curl -fsS http://127.0.0.1:8000/ready
```

Windows CMD 使用以下命令。Docker Desktop 使用 Linux containers。

```cmd
for /f %i in ('git rev-parse HEAD') do set "SENTINELFLOW_REVISION=%i"
docker compose up --build --wait
curl.exe -fsS http://127.0.0.1:8000/ready
```

从 0006 升级前先暂停使用旧实例写入并备份。沿用原 Compose 项目名和数据卷。
```bash
docker compose stop app
docker compose exec -T db pg_dump -U sentinelflow -Fc --no-owner -d sentinelflow > sentinelflow-0006.dump
docker compose up --build --wait
```

在 Windows CMD 也可使用上述备份重定向。请使用 CMD 保存二进制 dump。
`/ready` 返回 503 时，查看 `docker compose ps -a` 和 `docker compose logs migrate`。
可使用 `.env.example` 配置数据库连接。已有卷的密码应与现有数据库角色一致。
升级失败时，将备份恢复到独立 PostgreSQL 实例，抽核原证据后切换回已验证的旧镜像。
升级演练与日志的具体口径见 [v0.1.1 发布验收](docs/release-v0.1.1.md)。

### 受控调查账户和角色

默认 Compose 适合回环接口上的本地演练。使用受控配置时，为每个调查账户
生成独立的 bearer 凭证，并通过 `--case-id` 或 `--snapshot-id` 缩小案件范围。

| 账户角色 | 工作台权限 |
| --- | --- |
| `viewer` 查看者 | 查看授权案件、证据元数据和核实记录 |
| `analyst` 分析员 | 查看授权案件并提交证据、核实结论和依据 |
| `compliance_reviewer` 合规复核员 | 对另一账户提交的记录接受或退回补证 |
| `case_admin` 案件管理员 | 在指定案件提交核实或复核另一账户的记录 |

管理员通过验证文件开通、撤销账户和更改角色。旧账户沿用查看者角色。原始证据下载单独通过 `--raw` 授权。

```bash
python -m sentinelflow.credentials case-admin-01 --role case_admin --case-id YOUR_CASE_ID \
  --verifiers case-admin-01.verifiers.json --token-file case-admin-01.token
python -m sentinelflow.credentials reviewer-01 --role compliance_reviewer --case-id YOUR_CASE_ID \
  --verifiers reviewer-01.verifiers.json --token-file reviewer-01.token
```

将各 verifier 条目合并到部署用 `investigation-accounts.json` 的 `accounts` 对象。仅将个人令牌交给账户持有人。撤销账户时删除相应条目。轮换令牌时为同一账户添加新 verifier，完成切换后移除旧 verifier。更新文件后重启应用加载配置。

创建两个独立的 PostgreSQL 登录角色，例如 `sf_api` 与 `sf_review`。用迁移角色
升级后，对同一个库执行授权脚本。普通 API 登录可读取核实记录和写审计。评测登录
负责追加核实、复核和证据审计记录。

```bash
psql -v api_role=sf_api -v review_role=sf_review -f scripts/configure_investigation_role.sql
```

在 `.env` 设置 `SENTINELFLOW_API_ACCOUNTS_PATH` 和 `SENTINELFLOW_APP_DATABASE_URL`，
并配置账户文件对容器运行用户可读。要启用评测写入，将
`SENTINELFLOW_REVIEW_DATABASE_URL` 指向使用 `sf_review` 登录的同一数据库和 schema。
留空时工作台允许查看已有评测记录。

```text
docker compose -f compose.yaml -f compose.controlled.yaml up --build --wait
```

调用时发送 `Authorization: Bearer <account.token>`，并记录响应中的
`X-Request-ID` 以便查询审计。服务默认监听回环。经局域网或代理暴露调查
路径时，先启用受控配置与 TLS，显式设置受信任 Host，仅代理需要对外提供的
调查路径。应用按直连对端计入匿名预算，忽略转发头。旧本地演练继续使用
基础 Compose 配置。


### 核实阻断结案缺口

打开案件，在「关键事实」「来源覆盖」「独立佐证」或缺口旁点「核实」。分析员或案件管理员提交支持、反驳或证据不足的结论，写明依据或补证计划，并引用本案已校验的证据。使用另一案件管理员或合规复核员账户在同一页面接受记录或退回补证。系统在每个调查运行上保存操作人、时间、原始提交和复核决定，可通过 `GET /api/v1/reviews/{snapshot_id}?run_id={run_id}` 查询历史运行。人工评价与冻结快照的系统结论均可查看。

- **SMTP 接收记录**：用 Message-ID、收件人、时间窗和（如有）队列 ID 查找邮件服务器实际接收记录。演练样例只有模拟投递记录时，该缺口继续生效。若演练来源确实采集到了 `smtp.accepted` 事件，可使用 `ingest-psl` 导入对应的原始演练记录。真实网关日志需要接入其源适配器，保留原始证据及 Message-ID、收件人和接收时间。
- **跨来源关联**：引用来自至少两类来源的本案事件，说明它们共享的标识、时序和排除其他解释的依据。仅观察到时间相邻时，登记为证据不足。
- **补证后重跑**：导入补充证据后，对同一案件使用原关联场景，带上此前与新增导入批次，通过 `build-graph ... --scenario ... --supersedes <旧快照 ID>` 建立新快照，再运行 `investigate <新快照 ID>` 更新证据门控。
