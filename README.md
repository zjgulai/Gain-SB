# Gain-SB

个人公开暴露面合规自检工具（仅限本地离线解析与被动检索链接生成）。

## 项目定位与合规声明

- **用途限定**：仅用于本人已授权标识符的公开暴露面合规自查、隐私风险盘点与教学实验。
- **纯本地与被动模式**：不接入任何泄露库或社工库接口，不包含第三方站点爬虫或反爬绕过逻辑，运行期零自动外发抓取。
- **零真实隐私示例**：仓库源码、配置与测试用例仅使用虚构占位数据（如 `+8613800138000`、`alice@example.com`、`test@example.com`、`demo_user`）。

## 模块结构（Wave 1 & Wave 2 / v0.2.0）

- `src/gain_sb/config.py`：基于 Pydantic v2 + `python-dotenv` 的 `Settings` 与 `mask_secret()` 密钥脱敏工具。
- `src/gain_sb/models.py`：`AuditTarget`（基础格式校验与 `masked_summary()`）、强溯源 `ExposureFinding`（含 `source_name`、`exposed_fields`、`observed_at`）、`CollectorStatus`、`CollectorRunResult` 与 `ScanReport`。
- `src/gain_sb/modules/phone_meta.py`：纯离线手机号元数据解析。
- `src/gain_sb/modules/dork_builder.py`：境内（百度）与境外（Google/Bing/GitHub）被动检索 URL 构造。
- `src/gain_sb/engine.py`：异步并发 `ScanEngine`（`asyncio.Semaphore` 限流、异常隔离、按 `(source_name, reference_url, title)` 去重及风险排序）。
- `src/gain_sb/collectors/`：9 个境内外官方公开 API 采集器插件：
  - 免 Key 源：`xposedornot`、`hudsonrock`、`leakcheck_public`、`github_footprint`（可选 `GITHUB_TOKEN`）、`identity_profiles`（Gravatar / Keybase / OpenPGP）。
  - 需 Key 源：`hibp`（`HIBP_API_KEY`）、`search_serper`（`SERPER_API_KEY`）、`search_serpapi`（`SERPAPI_API_KEY`，百度境内）、`search_bocha`（`BOCHA_API_KEY`，博查中文境内）。
- `src/gain_sb/cli.py`：提供 `info`、`quick-check`、`config-check`、`scan` 与 `check-password`（HIBP k-Anonymity，仅上传 SHA-1 前 5 位）。

## 后续模块规划

- 本地配置文件加载（仅读取被 `.gitignore` 隔离的 `*.local.*` / `data/`）。
- 导出报告模板扩展与更多合规公开渠道核验清单。

## 本地安装

需要 Python 3.11+。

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

## CLI 使用示例（虚构占位数据）

配置可选 API Key（先复制模板为本地 `.env`，真实 `.env` 已被 `.gitignore` 忽略）：

```bash
cp .env.example .env
gain-sb config-check
```

查看环境与合规声明：

```bash
gain-sb info
```

执行一次快速离线自检：

```bash
gain-sb quick-check \
  --phone "+8613800138000" \
  --email "test@example.com" \
  --username "demo_user"
```

执行异步并发综合扫描（支持 `--only` / `--exclude` / `--no-include-passive` / `--out`）：

```bash
gain-sb scan \
  --phone "+8613800138000" \
  --email "test@example.com" \
  --username "demo_user" \
  --out reports/self_check.md
```

使用 HIBP k-Anonymity 安全检测密码泄露次数（仅发送 SHA-1 前 5 位，不落盘、不回显）：

```bash
gain-sb check-password
```

运行全部离线确定性单元测试：

```bash
pytest -v
```

## 隐私隔离说明

为防止个人自查输入与生成报告误提交或推送至 GitHub，`.gitignore` 已强制忽略以下路径：

- `data/`：本地输入配置与缓存目录
- `reports/`：本地生成的自检报告目录
- `.env` / `.env.*`：本地环境变量文件
- `*.local.json` / `*.local.*`：本地覆盖配置
- `*.db` / `*.sqlite` / `*.sqlite*`：本地数据库文件
- `.venv/`：本地 Python 虚拟环境
