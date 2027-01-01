# Gain-SB

个人公开暴露面合规自检工具（仅限本地离线解析与被动检索链接生成）。

## 项目定位与合规声明

- **用途限定**：仅用于本人已授权标识符的公开暴露面合规自查、隐私风险盘点与教学实验。
- **纯本地与被动模式**：不接入任何泄露库或社工库接口，不包含第三方站点爬虫或反爬绕过逻辑，运行期零自动外发抓取。
- **零真实隐私示例**：仓库源码、配置与测试用例仅使用虚构占位数据（如 `+8613800138000`、`alice@example.com`、`test@example.com`、`demo_user`）。

## 模块结构（Wave 1）

- `src/gain_sb/models.py`：基于 Pydantic v2 的 `AuditTarget`（基础格式校验与 `masked_summary()` 脱敏输出）与 `ExposureFinding`（`domestic` / `overseas` / `global` 区域枚举与风险级别）。
- `src/gain_sb/modules/phone_meta.py`：基于 `phonenumbers` 的纯离线手机号元数据解析（有效性校验、E.164 标准化、国家/地区码、归属地、运营商、号码类型）。
- `src/gain_sb/modules/dork_builder.py`：仅生成合规、可点击人工核验的公开检索 URL：
  - **境内公开面**：百度精确检索及公开文档（`filetype:pdf` / `filetype:doc`）检索链接。
  - **境外公开面**：Google、Bing、GitHub Code 与 GitHub Commit 检索链接。
- `src/gain_sb/cli.py`：基于 `typer` + `rich` 提供 `gain-sb info` 与 `gain-sb quick-check` 命令，并支持 `--out` 导出脱敏后的本地 Markdown 报告至 `reports/`。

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

查看环境与合规声明：

```bash
gain-sb info
```

执行一次快速自检并按境内/境外分类输出终端表格：

```bash
gain-sb quick-check \
  --phone "+8613800138000" \
  --email "test@example.com" \
  --username "demo_user"
```

将结果导出为本地 Markdown 报告（相对路径默认写入 `reports/`）：

```bash
gain-sb quick-check \
  --name "测试用户" \
  --phone "+8613800138000" \
  --email "test@example.com" \
  --username "demo_user" \
  --domain "example.com" \
  --out reports/self_check.md
```

运行单元测试：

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
