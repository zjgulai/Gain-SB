# Gain-SB

个人公开暴露面合规自检工具（v1.1.0）——从离线元数据解析、手机号多格式变体展开、代理体检与正规公开 API 并发采集、本地只读邮箱审计，到 SQLite 历史留痕、差异对比、处置跟踪与 100% 离线单文件 HTML 报告的完整合规闭环。

## 项目定位与合规声明

- **用途限定**：仅用于本人已授权标识符的公开暴露面合规自查、隐私风险盘点与教学实验，严禁用于未经授权的第三方信息收集。
- **零泄露库 / 零爬虫**：不接入任何地下泄露库或社工库接口，不包含第三方站点爬虫或反爬绕过逻辑；仅在用户显式触发扫描或检测时调用正规官方公开 API 或执行本地只读审计。
- **100% 离线单文件 HTML 报告**：导出 HTML 采用纯内联样式的暖纸浅色排版，零渐变、零外部 CDN、零外链字体、零远程 `<script>` / `<link>` 资源；对标题与详情执行 HTML 转义，并拦截 `javascript:` 等非安全 URL 协议。
- **标准库 SQLite 零新增依赖**：历史运行、差异对比、发现项处置状态与 IMAP 注册服务清单全部通过 Python 标准库 `sqlite3` 持久化于本地 `data/gain_sb.db`，v1.0.0 **零新增**运行时或开发依赖。
- **不落盘、不回显凭据**：密码检测采用 HIBP k-Anonymity（仅发送 SHA-1 前 5 位）；IMAP 审计强制 `readonly=True` 仅解析邮件头；DeHashed 等采集器仅聚合泄露源名称与字段类别，绝不输出密码明文。
- **零真实隐私示例**：本仓库源码、文档、配置模板与测试用例仅使用虚构占位数据（如 `13800138000`、`+8613800138000`、`alice@example.com`、`test@example.com`、`demo_user`、`example.com`、`203.0.113.42`）。

## v1.0.0 架构总览

### 核心底座

- `src/gain_sb/config.py`：基于 Pydantic v2 与 `python-dotenv` 的 `Settings` 配置加载器（支持 `GAIN_SB_PROXY`）、`mask_secret()` 与 `mask_proxy_url()` 脱敏工具。
- `src/gain_sb/models.py`：`AuditTarget`（支持 `name` / `phone` / `email` / `username` / `domain` / `ip` 校验与脱敏）、`ExposureFinding`（含确定性 16 位哈希 `stable_key()`）、`RemediationStatus`（`open` / `in_progress` / `mitigated` / `false_positive`）、`CollectorStatus`、`CollectorRunResult`、`ScanReport`、`RegisteredService`、`RunSummary` 与 `RunDiff`。
- `src/gain_sb/engine.py`：异步并发 `ScanEngine`（`asyncio.Semaphore` 并发限流、支持 `GAIN_SB_PROXY` 与 `trust_env=True`、单采集器异常隔离、按 `(source_name, reference_url, title)` 去重并按风险优先级排序）。
- `src/gain_sb/cli.py`：基于 Typer + Rich 的命令行入口 `gain-sb`（v1.1.0 新增 `setup`、`doctor` 与 `scan --open` / Pivot Hints）。

### Wave 1 & Wave 5：纯离线解析、变体展开、环境体检与被动链接模块

- `src/gain_sb/modules/phone_meta.py`：基于 `phonenumbers` 的纯离线手机号段、归属地、运营商与类型解析（零网络请求）。
- `src/gain_sb/modules/phone_variants.py`：纯离线展开手机号 E.164 / 去加号纯数字 / 11 位本地号 / 短横分隔 / 空格分隔变体，提升「姓名 + 手机号」召回率。
- `src/gain_sb/modules/dork_builder.py`：境内（百度）与境外（Google / Bing / GitHub）被动检索 URL 构造器，含 `name + phone` 复合 Dork、Excel 表格排查及 Google「关于你的搜索结果」/ 国家企业信用信息公示系统直达入口。
- `src/gain_sb/modules/doctor.py`：离线环境/代理体检与可选 `--live` 境内外公开根端点延迟探测（零个人数据）。
- `src/gain_sb/modules/imap_audit.py`：本地只读邮箱「隐形账号」审计器，强制 `readonly=True`，仅使用 `BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)]` 读取邮件头，支持与已知泄露域名做本地交叉标红。

### Wave 2 & Wave 3：16 个内置采集器

全部采集器由 `src/gain_sb/collectors/` 注册，缺失密钥、输入或本地依赖时自动跳过，互不阻塞：

| 采集器 | 波次 | 区域 | 密钥 / 本地依赖 | 说明 |
| --- | --- | --- | --- | --- |
| `xposedornot` | Wave 2 | `overseas` | 免 Key | 邮箱公开泄露分析查询 |
| `hudsonrock` | Wave 2 | `overseas` | 免 Key | Hudson Rock Cavalier 窃密情报 OSINT 查询 |
| `leakcheck_public` | Wave 2 | `global` | 免 Key | LeakCheck 官方公开元数据查询 |
| `hibp` | Wave 2 | `overseas` | `HIBP_API_KEY`（必需） | Have I Been Pwned API v3 邮箱泄露事件查询 |
| `github_footprint` | Wave 2 | `overseas` | `GITHUB_TOKEN`（可选） | GitHub 公开资料与提交记录邮箱暴露排查 |
| `identity_profiles` | Wave 2 | `overseas` | 免 Key | Gravatar / Keybase / OpenPGP 公开身份档案核验 |
| `search_serper` | Wave 2 | `overseas` | `SERPER_API_KEY`（必需） | Google Serper 官方搜索 API |
| `search_serpapi` | Wave 2 | `domestic` | `SERPAPI_API_KEY`（必需） | SerpApi 百度搜索接口 |
| `search_bocha` | Wave 2 | `domestic` | `BOCHA_API_KEY`（必需） | Bocha 博查中文网页搜索 API |
| `domain_footprint` | Wave 3 | `global` | `URLSCAN_API_KEY`（可选） | 聚合 `crt.sh` / RDAP / Wayback CDX / URLScan.io |
| `ipqs` | Wave 3 | `overseas` | `IPQS_API_KEY`（必需） | IPQualityScore 手机号/邮箱风险与泄露画像 |
| `dehashed` | Wave 3 | `overseas` | `DEHASHED_API_KEY`（必需） | DeHashed API v2（仅提取库名与字段类别，禁出明文密码） |
| `osint_industries` | Wave 3 | `overseas` | `OSINT_INDUSTRIES_API_KEY`（必需） | OSINT Industries API v2 公开画像查询 |
| `shodan_leakix` | Wave 3 | `global` | `SHODAN_API_KEY` 或 `LEAKIX_API_KEY`（任一） | Shodan 与 LeakIX 暴露面查询 |
| `cn_enterprise` | Wave 3 | `domestic` | `CN_ENT_API_TOKEN`（必需，可配 `CN_ENT_API_URL`） | 国内企业工商开放平台接口（默认适配天眼查开放平台） |
| `maigret` | Wave 3 | `overseas` | 本地 `maigret` CLI（可选 `.[osint]`） | `maigret_adapter.py` 适配器，未安装自动标记 `skipped_missing_dependency` |

### Wave 4：本地闭环、持久化与离线报告模块

- `src/gain_sb/importers.py`：生成本地私有模板（`create_local_templates`），加载个人画像（`load_profile`）与人工官方核验回执（`load_manual_receipts`）；加载回执时自动跳过 `_example: true` 示例条目，并将真实记录归一化为 `module="manual_receipt"`。
- `src/gain_sb/storage.py`：标准库 SQLite 存储层 `AuditStore`（默认 `data/gain_sb.db`，可通过环境变量 `GAIN_SB_DATA_DIR` 覆盖），支持扫描存档、历史列表、双次运行差异对比（`diff_runs`）、`stable_key` 跨扫描处置状态持久化与 IMAP 服务清单读写。
- `src/gain_sb/reporter.py`：多格式报告渲染器（`render_markdown_report` / `render_json_report` / `render_html_report`），生成含采集器状态、风险汇总、境内/境外/全局发现项、处置状态与 IMAP 泄露交集标注的报告；HTML 100% 离线、零渐变、零外部 CDN 并内置 XSS 防护。

## 本地安装

需要 Python 3.11+。v1.0.0 未引入任何新增运行时或开发依赖。

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

也可以直接使用 `uv`：

```bash
uv venv .venv --python python3.12
uv pip install --python .venv/bin/python -e ".[dev]"
```

如需启用可选本地 CLI 采集器 `maigret`，再按需安装：

```bash
pip install -e ".[osint]"
```

## 「仅姓名 + 手机号」快速本地实测闭环（v1.1.0 推荐）

1. **交互式准备本地档案与 `.env`**（避免真实姓名/手机号残留于终端历史）：

```bash
gain-sb setup
```

2. **执行环境与代理体检**（可选加 `--live` 探测境内外公开端点连通性与延迟，零个人数据）：

```bash
gain-sb doctor
gain-sb doctor --live
```

如海外接口超时，可在本地 `.env` 中设置 `GAIN_SB_PROXY=http://127.0.0.1:7890`（未设置时自动沿用系统环境变量 `trust_env=True`）。

3. **一键扫描并自动在浏览器打开离线 HTML 报告**：

```bash
gain-sb scan --profile data/profile.local.json --all-formats --open
```

`--all-formats` 会同时导出 `reports/{run_id}.{md,html,json}`，并自动展开手机号多格式变体（`13800138000` / `138-0013-8000` / `8613800138000`）提升检索与 DeHashed 召回率；若缺少邮箱或网名，终端末尾会给出 Pivot Hints 深化提示。

## 标准端到端工作流（1 – 9 步）

以下命令按真实合规自检闭环顺序排列，示例全部使用虚构占位数据。

### 1. 环境核验与密钥配置检查

```bash
gain-sb info
cp .env.example .env
gain-sb config-check
```

按需在本地 `.env` 中填入官方 API Key（真实 `.env` 已被 `.gitignore` 忽略），留空字段会自动跳过。`config-check` 仅展示脱敏后的末尾 4 位。

### 2. 初始化本地私有档案与人工核验回执模板

```bash
gain-sb init-local
```

该命令在受 `.gitignore` 隔离的 `data/` 目录下创建两个本地文件（默认保留已存在文件不覆盖）：

- `data/profile.local.json`：本人待核验标识档案（虚构示例）：

```json
{
  "name": "示例用户",
  "phone": "+8613800138000",
  "email": "alice@example.com",
  "username": "demo_user",
  "domain": "example.com",
  "ip": "203.0.113.42"
}
```

- `data/manual_receipts.local.json`：预置 4 个官方人工核验回执槽位，填写真实核验结果后记得移除或将对应项的 `_example` 设为 `false`（带 `_example: true` 的示例项会在扫描时自动跳过）：
  - `miit_yizhengtongcha`：工信部一证通查人工核验回执
  - `google_results_about_you`：Google「关于你的搜索结果」人工核验回执
  - `cn_public_records`：境内公开政务/裁判/工商记录人工核验回执
  - `data_brokers`：境外数据经纪商（Data Brokers）退订/检索回执

> 若仅使用国内手机号占位示例，也可写作 `13800138000`（配合默认区域 `CN` 解析）。

### 3. 执行本地只读邮箱「隐形账号」审计

```bash
gain-sb imap-audit \
  --host imap.example.com \
  --user test@example.com \
  --limit 500
```

- 强制以 `readonly=True` 打开目录（默认 `INBOX`，可用 `--folder` 指定），仅读取 `FROM` / `SUBJECT` / `DATE` 邮件头，**绝不下载邮件正文**。
- 可通过 `--port`（默认读取 `IMAP_PORT` 或 `993`）、`--breach-domains`（本地已知泄露域名交叉标红）或 `--out reports/imap_services.md` 额外导出清单。
- 审计结果自动写入本地 SQLite（`data/gain_sb.db`），供后续综合扫描自动做泄露域名交集分析。
- 若 `.env` 未设置 `IMAP_PASSWORD`，终端会以隐藏输入方式提示输入授权码，不落盘、不回显。

### 4. 执行综合暴露面扫描并一次生成三格式报告

```bash
gain-sb scan --profile data/profile.local.json --all-formats
```

- 同时生成 `reports/{run_id}.md`、`reports/{run_id}.html` 与 `reports/{run_id}.json`。
- 自动合并 `data/manual_receipts.local.json` 中的真实人工回执（可用 `--manual-receipts` 指定路径），并与 SQLite 中最新 IMAP 注册服务清单执行泄露域名交集标注。
- 也支持直接传参或按需筛选采集器：`--phone` / `--email` / `--username` / `--domain` / `--ip` / `--only` / `--exclude` / `--no-include-passive` / `--out`。

### 5. 查看 SQLite 历史扫描记录

```bash
gain-sb history
```

列出本地 `data/gain_sb.db` 中已存档的 `run_id`、生成时间、脱敏目标与各风险等级计数（`high` / `medium` / `low` / `info`）。

### 6. 标记发现项处置状态（跨扫描持久化）

```bash
gain-sb mark <FINDING_KEY> --status mitigated --note "已开启二次验证并注销旧账号"
```

- `<FINDING_KEY>` 取自报告或终端输出中的 16 位确定性哈希 `stable_key()`。
- 可选状态：`open`（待处理）、`in_progress`（处理中）、`mitigated`（已缓解）、`false_positive`（误报）。
- 处置状态保存在 SQLite 中，后续新扫描或重导报告会自动继承。

### 7. 对比两次扫描的暴露面变化

```bash
gain-sb diff <BASE_RUN_ID> <TARGET_RUN_ID>
```

输出两次运行之间的新增项（`added`）、已消失/已解决项（`resolved`）与未变更条数（`unchanged_count`），按风险优先级排序。

### 8. 按需重导任意历史运行的最新报告

```bash
gain-sb report <RUN_ID> --format html --out reports/latest.html
```

支持 `--format` 取 `md` / `html` / `json`，重导时会自动带入最新的 `mark` 处置状态与 IMAP 交集信息，生成的 HTML 同样 100% 离线、可直接双击浏览。

### 9. 密码 k-Anonymity 检测与离线单元测试

```bash
gain-sb check-password
pytest -v
```

- `check-password` 仅向 HIBP 公共接口发送密码 SHA-1 哈希的前 5 位字符，完整密码与哈希后缀不出本机、不落盘、不回显。
- `pytest -v` 运行全部离线确定性测试；`tests/conftest.py` 会将 `GAIN_SB_DATA_DIR` 自动重定向至临时目录，**不会污染**本地 `data/gain_sb.db`。

### 补充：纯离线快速自检（零网络、零数据库写入）

如果只想快速解析手机号元数据并生成被动检索链接，可直接运行：

```bash
gain-sb quick-check \
  --phone "+8613800138000" \
  --email "test@example.com" \
  --username "demo_user" \
  --out reports/quick_check.md
```

## 隐私隔离表

`.gitignore` 已强制忽略所有本地私有输入、数据库、运行产物与密钥文件，防止误提交或推送到 GitHub：

| 忽略规则 | 典型内容 | 说明 |
| --- | --- | --- |
| `data/` | `data/profile.local.json`、`data/manual_receipts.local.json`、`data/gain_sb.db` | 本地个人档案、人工回执与 SQLite 历史库 |
| `reports/` | `reports/{run_id}.{md,html,json}`、`reports/latest.html` | 本地生成的 Markdown / HTML / JSON 报告 |
| `.env`（及 `.env.*`，保留 `.env.example`） | API Key、`IMAP_PASSWORD`、本地超时/并发覆盖 | 本地环境变量密钥文件，禁止入库 |
| `*.db`（及 `*.sqlite`、`*.sqlite*`） | `gain_sb.db` 及 WAL/SHM 附属文件 | 本地 SQLite 数据库文件 |
| `*.local.*`（含 `*.local.json`） | `profile.local.json`、`manual_receipts.local.json` | 本地私有覆盖配置与回执模板实例 |
| `.venv/` | 本地 Python 虚拟环境 | 不纳入版本控制 |
| `gsb/` | 本地临时截图/草稿目录 | 避免误推送本地辅助文件 |
