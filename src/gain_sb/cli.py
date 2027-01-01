"""Typer + Rich command-line interface for Gain-SB."""

from __future__ import annotations

import asyncio
import imaplib
import json
import os
import platform
import shutil
import webbrowser
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any

import httpx
import typer
from pydantic import ValidationError
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from gain_sb import __version__
from gain_sb.collectors import build_default_collectors
from gain_sb.collectors.hibp import check_password_pwned
from gain_sb.config import Settings, mask_secret
from gain_sb.engine import ScanEngine
from gain_sb.importers import (
    create_local_templates,
    load_manual_receipts,
    load_profile,
    write_profile_json,
)
from gain_sb.models import (
    AuditTarget,
    CollectorStatus,
    ExposureFinding,
    ExposureRegion,
    RegisteredService,
    RemediationStatus,
    ScanReport,
)
from gain_sb.modules.doctor import probe_live_endpoints, run_offline_checks
from gain_sb.modules.dork_builder import build_passive_dorks
from gain_sb.modules.imap_audit import (
    audit_mailbox_registrations,
    cross_check_breached_domains,
)
from gain_sb.modules.phone_meta import analyze_phone
from gain_sb.reporter import (
    render_html_report,
    render_json_report,
    render_markdown_report,
)
from gain_sb.storage import AuditStore

app = typer.Typer(
    help="Gain-SB: 个人公开暴露面合规自检工具（纯本地解析 + 被动检索链接）",
    no_args_is_help=True,
)

_REGION_LABELS: dict[ExposureRegion, str] = {
    ExposureRegion.DOMESTIC: "境内公开面 (domestic)",
    ExposureRegion.OVERSEAS: "境外公开面 (overseas)",
    ExposureRegion.GLOBAL: "通用/全局结果 (global)",
}

_REGION_MD_HEADERS: dict[ExposureRegion, str] = {
    ExposureRegion.DOMESTIC: "## 境内公开面",
    ExposureRegion.OVERSEAS: "## 境外公开面",
    ExposureRegion.GLOBAL: "## 通用/全局结果",
}


def _default_data_dir() -> Path:
    return Path(os.environ.get("GAIN_SB_DATA_DIR", "data"))


def _resolve_db_path(db: Path | None) -> Path:
    return db if db is not None else _default_data_dir() / "gain_sb.db"


def _resolve_report_path(out: Path) -> Path:
    """Keep relative output paths inside the gitignored reports/ directory."""
    if out.is_absolute():
        return out
    if out.parts and out.parts[0] == "reports":
        return out
    return Path("reports") / out.name


def _format_from_suffix(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".html":
        return "html"
    if suffix == ".json":
        return "json"
    return "md"


def _plan_scan_outputs(
    out: Path | None,
    *,
    file_stem: str,
    all_formats: bool,
    html: Path | None,
) -> list[tuple[str, Path]]:
    if all_formats:
        if out is None:
            base_dir = Path("reports")
            targets = [
                (fmt, base_dir / f"{file_stem}.{fmt}")
                for fmt in ("md", "html", "json")
            ]
        else:
            resolved = _resolve_report_path(out)
            if resolved.is_dir() or not resolved.suffix:
                targets = [
                    (fmt, resolved / f"{file_stem}.{fmt}")
                    for fmt in ("md", "html", "json")
                ]
            else:
                targets = [
                    (fmt, resolved.with_suffix(f".{fmt}"))
                    for fmt in ("md", "html", "json")
                ]
    elif out is None:
        targets = [("md", Path("reports") / f"{file_stem}.md")]
    else:
        resolved = _resolve_report_path(out)
        targets = [(_format_from_suffix(resolved), resolved)]

    if html is not None:
        resolved_html = _resolve_report_path(html)
        if all(existing_path != resolved_html for _, existing_path in targets):
            targets.append(("html", resolved_html))
    return targets


def _render_report_content(
    fmt: str,
    report: ScanReport,
    *,
    run_id: str | None,
    finding_states: dict[str, tuple[str, str]],
    imap_services: list[RegisteredService],
) -> str:
    if fmt == "html":
        return render_html_report(
            report,
            run_id=run_id,
            finding_states=finding_states,
            imap_services=imap_services,
        )
    if fmt == "json":
        return render_json_report(
            report,
            run_id=run_id,
            finding_states=finding_states,
            imap_services=imap_services,
        )
    return render_markdown_report(
        report,
        run_id=run_id,
        finding_states=finding_states,
        imap_services=imap_services,
    )


def _render_diff_table(
    console: Console, title: str, findings: list[ExposureFinding], header_style: str
) -> None:
    if not findings:
        console.print(f"{title}：无")
        return
    table = Table(
        title=f"{title}（{len(findings)} 条）",
        show_header=True,
        show_lines=True,
        header_style=header_style,
        expand=True,
    )
    table.add_column("风险等级", no_wrap=True)
    table.add_column("来源", overflow="fold")
    table.add_column("标题", ratio=1, overflow="fold")
    table.add_column("finding_key", no_wrap=True)
    for item in findings:
        table.add_row(
            item.risk_level.value,
            item.source_name or item.module,
            item.title,
            item.stable_key(),
        )
    console.print(table)


def _escape_md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _load_settings() -> Settings:
    return Settings()


def _build_scan_engine(settings: Settings) -> ScanEngine:
    return ScanEngine(settings=settings)


def _build_http_client(settings: Settings) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=settings.timeout,
        headers={"User-Agent": f"Gain-SB/{__version__}"},
        proxy=settings.gain_sb_proxy,
        trust_env=True,
        follow_redirects=True,
    )


def _get_doctor_transport() -> httpx.AsyncBaseTransport | None:
    return None


def _get_imap_factory() -> Callable[[str, int], Any]:
    return imaplib.IMAP4_SSL


def _split_csv(value: str | None) -> list[str] | None:
    if not value:
        return None
    items = [part.strip() for part in value.split(",") if part.strip()]
    return items or None


def _render_collector_status_table(console: Console, report: ScanReport) -> None:
    table = Table(
        title="采集器执行状态回执",
        show_header=True,
        show_lines=True,
        header_style="bold magenta",
        expand=True,
    )
    table.add_column("采集器", no_wrap=True)
    table.add_column("区域", no_wrap=True)
    table.add_column("状态", no_wrap=True)
    table.add_column("耗时/说明", ratio=1, overflow="fold")

    for result in report.results:
        info_text = f"{result.duration_ms:.1f} ms | {result.message}"
        table.add_row(
            result.collector_name,
            result.region.value,
            result.status.value,
            info_text,
        )
    console.print(table)


def _render_markdown_report(
    target: AuditTarget, findings: list[ExposureFinding]
) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# Gain-SB 个人公开暴露面自检报告",
        "",
        f"- 生成时间：{timestamp}",
        f"- 工具版本：Gain-SB {__version__}",
        f"- 脱敏目标：{target.masked_summary()}",
        "- 合规声明：本报告仅包含纯离线元数据解析与人工可点击检索链接，未发起任何自动抓取或泄露库查询。",
        "",
    ]

    for region in (
        ExposureRegion.DOMESTIC,
        ExposureRegion.OVERSEAS,
        ExposureRegion.GLOBAL,
    ):
        scoped = [item for item in findings if item.region == region]
        if not scoped:
            continue
        lines.extend(
            [
                _REGION_MD_HEADERS[region],
                "",
                "| 模块 | 类别 | 风险 | 标题 | 说明 / 核验链接 |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for item in scoped:
            ref = f"[手动核验]({item.reference_url})" if item.reference_url else "-"
            detail = f"{item.detail} ({ref})" if item.reference_url else item.detail
            lines.append(
                f"| `{item.module}` | `{item.category}` | `{item.risk_level.value}` | "
                f"{_escape_md_cell(item.title)} | {_escape_md_cell(detail)} |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _render_region_table(
    console: Console, region: ExposureRegion, findings: list[ExposureFinding]
) -> None:
    table = Table(
        title=_REGION_LABELS[region],
        show_header=True,
        show_lines=True,
        header_style="bold cyan",
        expand=True,
    )
    table.add_column("模块", no_wrap=True)
    table.add_column("风险", no_wrap=True)
    table.add_column("标题 / 类别 / 说明 / 手动检索 URL", ratio=1, overflow="fold")

    for item in findings:
        header = f"[bold]{item.title}[/bold] [dim]({item.category})[/dim]"
        lines = [header]
        meta_parts: list[str] = []
        if item.source_name:
            meta_parts.append(f"来源: {item.source_name}")
        if item.exposed_fields:
            meta_parts.append(f"字段: {', '.join(item.exposed_fields)}")
        if item.observed_at:
            meta_parts.append(f"日期: {item.observed_at}")
        if meta_parts:
            lines.append(" | ".join(meta_parts))
        lines.append(item.detail)
        if item.reference_url:
            lines.append(item.reference_url)
        table.add_row(
            item.module,
            item.risk_level.value,
            "\n".join(lines),
        )
    console.print(table)


@app.command("info")
def info() -> None:
    """展示当前运行环境、隐私隔离配置与合规声明。"""
    console = Console(width=120)
    body = (
        f"[bold]Gain-SB[/bold] v{__version__}\n"
        f"Python 运行环境：{platform.python_version()} ({platform.platform()})\n"
        "执行模式：纯离线手机号元数据解析 + 被动公开检索 URL 构造（零自动爬虫、零泄露库接口）\n"
        "隐私隔离目录：data/、reports/、.env、*.local.*、*.db（均已通过 .gitignore 隔离）\n"
        "合规声明：仅限本人授权标识符的合规自查与实验，禁止用于未经授权的第三方信息收集。"
    )
    console.print(Panel(body, title="环境与合规声明", border_style="green"))


@app.command("init-local")
def init_local(
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="本地模板输出目录（默认读取 GAIN_SB_DATA_DIR 或 data/）"),
    ] = None,
    force: Annotated[
        bool,
        typer.Option("--force/--no-force", help="是否覆盖已存在的本地模板文件"),
    ] = False,
) -> None:
    """在本地数据目录初始化个人档案与人工核验回执模板。"""
    console = Console(width=120)
    target_dir = data_dir if data_dir is not None else _default_data_dir()
    existed_before = {
        "profile": (target_dir / "profile.local.json").exists(),
        "manual_receipts": (target_dir / "manual_receipts.local.json").exists(),
    }
    paths = create_local_templates(target_dir, force=force)

    console.print(
        Panel(
            "已执行本地模板初始化。`data/` 与 `*.local.json` 已通过 `.gitignore` 隔离，"
            "请勿将真实档案提交至版本库，也严禁在任何本地配置文件中填写明文密码。",
            title="Gain-SB 本地模板与隐私提醒",
            border_style="yellow",
        )
    )
    for key, path in paths.items():
        if force or not existed_before.get(key, False):
            console.print(f"[green]已创建/更新：[/green]{path}")
        else:
            console.print(f"[cyan]已保留现有文件：[/cyan]{path}")


@app.command("setup")
def setup(
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="本地档案写入目录（默认读取 GAIN_SB_DATA_DIR 或 data/）"),
    ] = None,
) -> None:
    """交互式准备本地实测档案与 .env，避免个人标识残留于命令行历史。"""
    console = Console(width=120)
    target_dir = data_dir if data_dir is not None else _default_data_dir()

    env_path = Path(".env")
    env_example = Path(".env.example")
    if not env_path.exists() and env_example.is_file():
        should_copy = typer.confirm(
            "未检测到本地 .env，是否从 .env.example 复制创建？",
            default=True,
        )
        if should_copy:
            shutil.copyfile(env_example, env_path)
            console.print(f"[green]已创建本地配置：[/green]{env_path}")

    console.print("[bold cyan]请按提示输入待自检标识（可留空回车跳过）：[/bold cyan]")
    name_in = typer.prompt("姓名（可选）", default="", show_default=False)
    phone_in = typer.prompt("手机号（如 +8613800138000，可选）", default="", show_default=False)
    email_in = typer.prompt("常用邮箱（可选）", default="", show_default=False)
    username_in = typer.prompt("常用网名/账号（可选）", default="", show_default=False)
    domain_in = typer.prompt("自有域名（可选）", default="", show_default=False)
    ip_in = typer.prompt("自有公网 IP（可选）", default="", show_default=False)

    try:
        target = AuditTarget(
            name=name_in,
            phone=phone_in,
            email=email_in,
            username=username_in,
            domain=domain_in,
            ip=ip_in,
        )
    except ValidationError as exc:
        console.print("[bold red]输入校验失败：[/bold red]")
        for err in exc.errors():
            field = ".".join(str(part) for part in err["loc"])
            console.print(f"- {field}: {err['msg']}")
        raise typer.Exit(code=2) from exc

    paths = write_profile_json(target_dir, target)
    profile_path = paths["profile"]
    console.print(
        Panel(
            f"已写入：{profile_path}（脱敏目标：{target.masked_summary()}）\n"
            f"人工回执模板：{paths['manual_receipts']}（未覆盖已有内容）\n\n"
            "下一步可直接运行：\n"
            f"gain-sb scan --profile {profile_path} --all-formats --open",
            title="Gain-SB 本地实测向导完成",
            border_style="green",
        )
    )


@app.command("doctor")
def doctor(
    live: Annotated[
        bool,
        typer.Option("--live/--no-live", help="是否并发探测境内外公开根端点连通性与延迟（零个人数据）"),
    ] = False,
) -> None:
    """检查本地运行环境、密钥就绪度、代理配置与可选在线连通性。"""
    console = Console(width=140)
    settings = _load_settings()
    report = run_offline_checks(settings, data_dir=_default_data_dir())

    env_table = Table(
        title=f"Gain-SB v{report.version} 环境与配置体检",
        show_header=True,
        show_lines=True,
        header_style="bold cyan",
        expand=True,
    )
    env_table.add_column("检查项", no_wrap=True)
    env_table.add_column("状态", no_wrap=True)
    env_table.add_column("详情", ratio=1, overflow="fold")
    for item in report.items:
        env_table.add_row(item.name, item.status, item.detail)
    console.print(env_table)

    if live:
        results = asyncio.run(
            probe_live_endpoints(settings, transport=_get_doctor_transport())
        )
        probe_table = Table(
            title="境内外公开端点连通性探测（零个人数据）",
            show_header=True,
            show_lines=True,
            header_style="bold magenta",
            expand=True,
        )
        probe_table.add_column("区域", no_wrap=True)
        probe_table.add_column("端点", ratio=1, overflow="fold")
        probe_table.add_column("状态码/结果", no_wrap=True)
        probe_table.add_column("延迟 (ms)", justify="right", no_wrap=True)
        for res in results:
            status_text = (
                f"HTTP {res.status_code}"
                if res.status_code is not None
                else f"失败 ({res.error})"
            )
            probe_table.add_row(
                res.region,
                res.url,
                status_text,
                f"{res.latency_ms:.1f}",
            )
        console.print(probe_table)


@app.command("quick-check")
def quick_check(
    name: Annotated[str | None, typer.Option("--name", help="本人姓名或常用称呼")] = None,
    phone: Annotated[str | None, typer.Option("--phone", help="本人手机号（如 +8613800138000）")] = None,
    email: Annotated[str | None, typer.Option("--email", help="本人邮箱（如 test@example.com）")] = None,
    username: Annotated[str | None, typer.Option("--username", help="本人常用网名或账号 ID")] = None,
    domain: Annotated[str | None, typer.Option("--domain", help="本人持有域名（如 example.com）")] = None,
    default_region: Annotated[
        str, typer.Option("--default-region", help="无国家码手机号的默认解析区域")
    ] = "CN",
    out: Annotated[
        Path | None,
        typer.Option("--out", help="可选导出 Markdown 报告路径（相对路径默认写入 reports/）"),
    ] = None,
) -> None:
    """执行纯离线手机号解析与被动公开面检索链接生成。"""
    console = Console(width=140)
    try:
        target = AuditTarget(
            name=name,
            phone=phone,
            email=email,
            username=username,
            domain=domain,
        )
    except ValidationError as exc:
        console.print("[bold red]输入参数校验失败：[/bold red]")
        for err in exc.errors():
            field = ".".join(str(part) for part in err["loc"])
            console.print(f"- {field}: {err['msg']}")
        raise typer.Exit(code=2) from exc

    if not target.has_any_target():
        console.print(
            "[bold yellow]请至少提供一项待自检标识（--name / --phone / --email / --username / --domain）。[/bold yellow]"
        )
        raise typer.Exit(code=1)

    findings: list[ExposureFinding] = []
    if target.phone:
        findings.extend(analyze_phone(target.phone, default_region=default_region))
    findings.extend(build_passive_dorks(target))

    console.print(
        Panel(
            f"脱敏目标：{target.masked_summary()}\n"
            f"共生成 {len(findings)} 条本地解析/被动核验项（未发起任何网络请求）。",
            title=f"Gain-SB v{__version__} 快速自检",
            border_style="blue",
        )
    )

    for region in (
        ExposureRegion.DOMESTIC,
        ExposureRegion.OVERSEAS,
        ExposureRegion.GLOBAL,
    ):
        scoped = [item for item in findings if item.region == region]
        if scoped:
            _render_region_table(console, region, scoped)

    if out is not None:
        resolved_out = _resolve_report_path(out)
        resolved_out.parent.mkdir(parents=True, exist_ok=True)
        resolved_out.write_text(
            _render_markdown_report(target, findings), encoding="utf-8"
        )
        console.print(f"[green]本地 Markdown 报告已保存：[/green]{resolved_out}")


@app.command("config-check")
def config_check() -> None:
    """检查全部内置采集器的就绪状态、本地依赖与脱敏密钥配置。"""
    console = Console(width=140)
    settings = _load_settings()
    collectors = build_default_collectors()

    table = Table(
        title=f"Gain-SB v{__version__} 采集器与密钥配置检查（共 {len(collectors)} 个）",
        show_header=True,
        show_lines=True,
        header_style="bold cyan",
        expand=True,
    )
    table.add_column("采集器", no_wrap=True)
    table.add_column("区域", no_wrap=True)
    table.add_column("就绪状态", no_wrap=True)
    table.add_column("密钥/依赖要求与脱敏预览", ratio=1, overflow="fold")

    for collector in collectors:
        key_lines: list[str] = []
        if collector.required_binary:
            if collector.is_binary_installed():
                status = "本地依赖就绪"
                key_lines.append(f"二进制 {collector.required_binary}: 已安装")
            else:
                status = f"缺本地依赖 ({collector.required_binary})"
                key_lines.append(
                    f"需安装 {collector.required_binary}: pip install {collector.required_binary}"
                )
        elif collector.required_env_vars:
            missing = collector.missing_env_vars(settings)
            status = "就绪" if not missing else "缺必需 Key"
            key_lines.extend(
                f"{var} (必需): {mask_secret(settings.get_env_value(var))}"
                for var in collector.required_env_vars
            )
        elif collector.required_any_env_vars:
            status = "就绪" if collector.has_any_required_env_vars(settings) else "需任一 Key"
            key_lines.extend(
                f"{var} (任一必需): {mask_secret(settings.get_env_value(var))}"
                for var in collector.required_any_env_vars
            )
        else:
            status = "免 Key 就绪"
            key_lines.append("免 Key（可直接运行）")

        for opt_var in collector.optional_env_vars:
            key_lines.append(
                f"{opt_var} (可选): {mask_secret(settings.get_env_value(opt_var))}"
            )

        table.add_row(
            collector.name,
            collector.region.value,
            status,
            "\n".join(key_lines),
        )

    console.print(
        Panel(
            f"超时：{settings.timeout}s | 最大并发：{settings.concurrency} | 仅展示脱敏 Key 末尾 4 位",
            title="运行参数",
            border_style="green",
        )
    )
    console.print(table)


@app.command("scan")
def scan(
    name: Annotated[str | None, typer.Option("--name", help="本人姓名或常用称呼")] = None,
    phone: Annotated[str | None, typer.Option("--phone", help="本人手机号")] = None,
    email: Annotated[str | None, typer.Option("--email", help="本人邮箱")] = None,
    username: Annotated[str | None, typer.Option("--username", help="本人常用网名或账号 ID")] = None,
    domain: Annotated[str | None, typer.Option("--domain", help="本人持有域名")] = None,
    ip: Annotated[str | None, typer.Option("--ip", help="本人公网 IP（IPv4/IPv6）")] = None,
    profile: Annotated[
        Path | None,
        typer.Option("--profile", help="可选本地档案 JSON（显式 CLI 参数优先级更高）"),
    ] = None,
    manual_receipts: Annotated[
        Path | None,
        typer.Option("--manual-receipts", help="可选人工核验回执 JSON（未指定时自动探测 data/manual_receipts.local.json）"),
    ] = None,
    include_manual: Annotated[
        bool,
        typer.Option("--include-manual/--no-include-manual", help="是否合并人工核验回执"),
    ] = True,
    default_region: Annotated[
        str, typer.Option("--default-region", help="无国家码手机号的默认解析区域")
    ] = "CN",
    only: Annotated[
        str | None, typer.Option("--only", help="仅运行指定采集器（逗号分隔）")
    ] = None,
    exclude: Annotated[
        str | None, typer.Option("--exclude", help="排除指定采集器（逗号分隔）")
    ] = None,
    include_passive: Annotated[
        bool,
        typer.Option("--include-passive/--no-include-passive", help="是否一并附带 Wave 1 离线元数据与被动检索链接"),
    ] = True,
    save_db: Annotated[
        bool,
        typer.Option("--save-db/--no-save-db", help="是否将扫描结果写入本地 SQLite 历史库"),
    ] = True,
    db: Annotated[
        Path | None,
        typer.Option("--db", help="本地 SQLite 数据库路径（默认 GAIN_SB_DATA_DIR/gain_sb.db）"),
    ] = None,
    include_imap_db: Annotated[
        bool,
        typer.Option("--include-imap-db/--no-include-imap-db", help="报告中是否关联最新 IMAP 快照做泄露交集高亮"),
    ] = True,
    out: Annotated[
        Path | None,
        typer.Option("--out", help="报告输出路径（按后缀 .md/.html/.json 分发，相对路径默认写入 reports/）"),
    ] = None,
    html: Annotated[
        Path | None,
        typer.Option("--html", help="可选额外导出离线单文件 HTML 报告路径"),
    ] = None,
    all_formats: Annotated[
        bool,
        typer.Option("--all-formats", help="同时导出 .md、.html 和 .json 三种格式报告"),
    ] = False,
    open_browser: Annotated[
        bool,
        typer.Option("--open/--no-open", help="若生成了 HTML 报告，完成后自动在本地浏览器打开"),
    ] = False,
) -> None:
    """并发调度官方公开 API 采集器，输出状态回执与境内外风险汇总报告。"""
    console = Console(width=140)
    merged: dict[str, str | None] = {
        "name": name,
        "phone": phone,
        "email": email,
        "username": username,
        "domain": domain,
        "ip": ip,
    }
    if profile is not None:
        try:
            profile_target = load_profile(profile)
        except (OSError, ValueError, ValidationError) as exc:
            console.print(f"[bold red]读取档案失败（{profile}）：[/bold red]{exc}")
            raise typer.Exit(code=2) from exc
        for field in ("name", "phone", "email", "username", "domain", "ip"):
            if merged[field] is None:
                merged[field] = getattr(profile_target, field)

    try:
        target = AuditTarget(**merged)
    except ValidationError as exc:
        console.print("[bold red]输入参数校验失败：[/bold red]")
        for err in exc.errors():
            field = ".".join(str(part) for part in err["loc"])
            console.print(f"- {field}: {err['msg']}")
        raise typer.Exit(code=2) from exc

    if not target.has_any_target():
        console.print(
            "[bold yellow]请至少提供一项待自检标识（--name / --phone / --email / --username / --domain / --ip 或 --profile）。[/bold yellow]"
        )
        raise typer.Exit(code=1)

    extra_findings: list[ExposureFinding] = []
    if include_passive:
        if target.phone:
            extra_findings.extend(
                analyze_phone(target.phone, default_region=default_region)
            )
        extra_findings.extend(build_passive_dorks(target))

    if include_manual:
        receipts_path: Path | None = manual_receipts
        if receipts_path is None:
            default_receipts = _default_data_dir() / "manual_receipts.local.json"
            if default_receipts.is_file():
                receipts_path = default_receipts
        if receipts_path is not None:
            try:
                extra_findings.extend(load_manual_receipts(receipts_path))
            except (OSError, ValueError, ValidationError) as exc:
                console.print(
                    f"[bold red]读取人工核验回执失败（{receipts_path}）：[/bold red]{exc}"
                )
                raise typer.Exit(code=2) from exc

    settings = _load_settings()
    engine = _build_scan_engine(settings)

    try:
        report = asyncio.run(
            engine.scan(
                target,
                only=_split_csv(only),
                exclude=_split_csv(exclude),
                extra_findings=extra_findings,
            )
        )
    except ValueError as exc:
        console.print(f"[bold red]参数错误：[/bold red]{exc}")
        raise typer.Exit(code=2) from exc

    db_path = _resolve_db_path(db)
    run_id: str | None = None
    finding_states: dict[str, tuple[str, str]] = {}
    imap_services: list[RegisteredService] = []
    if save_db:
        store = AuditStore(db_path)
        run_id = store.save_scan_report(report)
        finding_states = store.get_finding_states()
        if include_imap_db:
            _, imap_services = store.get_latest_imap_services()
    elif db_path.exists():
        store = AuditStore(db_path)
        finding_states = store.get_finding_states()
        if include_imap_db:
            _, imap_services = store.get_latest_imap_services()

    panel_lines = [
        f"脱敏目标：{report.target_masked}",
        f"调度采集器：{len(report.results)} 个 | 汇总去重条目：{len(report.findings)} 条",
    ]
    if run_id is not None:
        panel_lines.append(f"运行编号：{run_id} | 数据库：{db_path}")
    console.print(
        Panel(
            "\n".join(panel_lines),
            title=f"Gain-SB v{__version__} 综合暴露面扫描",
            border_style="blue",
        )
    )
    _render_collector_status_table(console, report)

    for region in (
        ExposureRegion.DOMESTIC,
        ExposureRegion.OVERSEAS,
        ExposureRegion.GLOBAL,
    ):
        scoped = [item for item in report.findings if item.region == region]
        if scoped:
            _render_region_table(console, region, scoped)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    file_stem = run_id or f"scan_{stamp}"
    output_targets = _plan_scan_outputs(
        out,
        file_stem=file_stem,
        all_formats=all_formats,
        html=html,
    )
    html_path_saved: Path | None = None
    for fmt, target_path in output_targets:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        content = _render_report_content(
            fmt,
            report,
            run_id=run_id,
            finding_states=finding_states,
            imap_services=imap_services if include_imap_db else [],
        )
        target_path.write_text(content, encoding="utf-8")
        console.print(f"[green]报告已保存 ({fmt})：[/green]{target_path}")
        if fmt == "html":
            html_path_saved = target_path

    if open_browser and html_path_saved is not None:
        webbrowser.open(html_path_saved.resolve().as_uri())

    if target.email is None or target.username is None:
        missing_labels = []
        if target.email is None:
            missing_labels.append("邮箱 (--email)")
        if target.username is None:
            missing_labels.append("网名 (--username)")
        skipped_input_count = sum(
            1
            for item in report.results
            if item.status == CollectorStatus.SKIPPED_MISSING_INPUT
        )
        console.print(
            Panel(
                f"当前目标缺少 {'、'.join(missing_labels)}，本次共跳过 {skipped_input_count} 个需额外标识的采集器。\n"
                "深化建议：\n"
                "1) 在本地档案 data/profile.local.json 中补充 email/username 后重新运行 scan；\n"
                "2) 或先运行 gain-sb imap-audit 从本地邮箱只读还原隐形注册账号与历史泄露交集。",
                title="智能标识扩展提示 (Pivot Hints)",
                border_style="yellow",
            )
        )


@app.command("check-password")
def check_password() -> None:
    """使用 HIBP k-Anonymity 检测密码是否曾出现在公开泄露库中（不落盘、不回显）。"""
    console = Console(width=120)
    password = typer.prompt("请输入要检测的密码（输入不可见）", hide_input=True)
    if not password:
        console.print("[bold yellow]密码为空，已取消检测。[/bold yellow]")
        raise typer.Exit(code=1)

    settings = _load_settings()

    async def _run_check() -> int:
        async with _build_http_client(settings) as client:
            return await check_password_pwned(password, client)

    try:
        hit_count = asyncio.run(_run_check())
    except httpx.HTTPError as exc:
        console.print(f"[bold red]HIBP k-Anonymity 查询失败：[/bold red]{type(exc).__name__}")
        raise typer.Exit(code=2) from exc

    if hit_count > 0:
        console.print(
            f"[bold red]风险提示：[/bold red]该密码在 HIBP 公开密码库中命中 {hit_count} 次，建议立即更换。"
        )
    else:
        console.print("[green]未命中：[/green]该密码未出现在 HIBP 公开泄露密码库中。")


def _mask_mailbox_user(user: str) -> str:
    try:
        return AuditTarget(email=user).masked_summary()
    except ValidationError:
        return "user=***"


def _render_imap_markdown_report(
    masked_user: str, folder: str, services: list[RegisteredService]
) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# Gain-SB 本地只读邮箱隐形账号审计报告",
        "",
        f"- 生成时间：{timestamp}",
        f"- 工具版本：Gain-SB {__version__}",
        f"- 脱敏账号：{masked_user}",
        f"- 审计目录：{folder}（readonly=True，仅解析邮件头，未下载正文）",
        "",
        "| 首次时间 | 最近时间 | 平台域名 | 邮件数 | 分类 | 泄露交集风险 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for svc in services:
        cats = ", ".join(svc.matched_categories) if svc.matched_categories else "-"
        breaches = ", ".join(svc.breach_hits) if svc.breach_hits else "-"
        lines.append(
            f"| {svc.first_seen or '-'} | {svc.last_seen or '-'} | `{svc.domain}` | "
            f"{svc.email_count} | {_escape_md_cell(cats)} | {_escape_md_cell(breaches)} |"
        )
    lines.append("")
    return "\n".join(lines).rstrip() + "\n"


@app.command("imap-audit")
def imap_audit(
    host: Annotated[str | None, typer.Option("--host", help="IMAP 服务器地址（留空读取 .env IMAP_HOST）")] = None,
    port: Annotated[int | None, typer.Option("--port", help="IMAP SSL 端口（默认读取 IMAP_PORT 或 993）")] = None,
    user: Annotated[str | None, typer.Option("--user", help="邮箱账号（留空读取 .env IMAP_USER）")] = None,
    folder: Annotated[str, typer.Option("--folder", help="待审计邮箱目录")] = "INBOX",
    limit: Annotated[int, typer.Option("--limit", help="仅遍历最近 N 封邮件头")] = 500,
    breach_domains: Annotated[
        str | None, typer.Option("--breach-domains", help="可选已知泄露域名列表（逗号分隔，用于本地交叉标红）")
    ] = None,
    save_db: Annotated[
        bool,
        typer.Option("--save-db/--no-save-db", help="是否将脱敏后的 IMAP 服务清单写入本地 SQLite"),
    ] = True,
    db: Annotated[
        Path | None,
        typer.Option("--db", help="本地 SQLite 数据库路径（默认 GAIN_SB_DATA_DIR/gain_sb.db）"),
    ] = None,
    out: Annotated[
        Path | None, typer.Option("--out", help="可选导出 .md 或 .json 报告路径（相对路径默认写入 reports/）")
    ] = None,
) -> None:
    """以只读模式仅解析本地邮件头，还原历史注册过的平台清单（数据不出本机）。"""
    console = Console(width=140)
    settings = _load_settings()
    resolved_host = (host or settings.imap_host or "").strip()
    resolved_port = port if port is not None else settings.imap_port
    resolved_user = (user or settings.imap_user or "").strip()

    if not resolved_host or not resolved_user:
        console.print(
            "[bold red]缺少 IMAP 服务器或账号信息，请通过 --host/--user 或 .env 中的 IMAP_HOST/IMAP_USER 配置。[/bold red]"
        )
        raise typer.Exit(code=2)

    resolved_password = settings.imap_password
    if not resolved_password:
        resolved_password = typer.prompt(
            "请输入邮箱授权码/应用专用密码（输入不可见）", hide_input=True
        )
    if not resolved_password:
        console.print("[bold yellow]授权码为空，已取消审计。[/bold yellow]")
        raise typer.Exit(code=1)

    try:
        services = audit_mailbox_registrations(
            host=resolved_host,
            port=resolved_port,
            user=resolved_user,
            password=resolved_password,
            folder=folder,
            limit=limit,
            imap_factory=_get_imap_factory(),
        )
    except Exception as exc:
        console.print(f"[bold red]IMAP 只读审计失败：[/bold red]{type(exc).__name__}")
        raise typer.Exit(code=2) from exc

    breach_list = _split_csv(breach_domains)
    if breach_list:
        services = cross_check_breached_domains(services, set(breach_list))

    masked_user = _mask_mailbox_user(resolved_user)
    if save_db:
        db_path = _resolve_db_path(db)
        snapshot_id = AuditStore(db_path).save_imap_services(masked_user, services)
        console.print(
            f"[green]IMAP 审计快照已保存：[/green]#{snapshot_id} -> {db_path}"
        )

    console.print(
        Panel(
            f"脱敏账号：{masked_user}\n"
            f"目录：{folder} (readonly=True) | 还原服务域名：{len(services)} 个（未下载任何邮件正文）",
            title=f"Gain-SB v{__version__} 本地只读邮箱隐形账号审计",
            border_style="blue",
        )
    )

    table = Table(
        title="历史注册平台清单",
        show_header=True,
        show_lines=True,
        header_style="bold cyan",
        expand=True,
    )
    table.add_column("首次时间", no_wrap=True)
    table.add_column("平台域名", no_wrap=True)
    table.add_column("邮件数", no_wrap=True)
    table.add_column("分类", ratio=1, overflow="fold")
    table.add_column("泄露交集风险", ratio=1, overflow="fold")

    for svc in services:
        risk_cell = (
            f"[bold red]命中: {', '.join(svc.breach_hits)}[/bold red]"
            if svc.breach_hits
            else "-"
        )
        table.add_row(
            svc.first_seen or "-",
            svc.domain,
            str(svc.email_count),
            ", ".join(svc.matched_categories) or "-",
            risk_cell,
        )
    console.print(table)

    if out is not None:
        resolved_out = _resolve_report_path(out)
        resolved_out.parent.mkdir(parents=True, exist_ok=True)
        if resolved_out.suffix.lower() == ".json":
            payload = {
                "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "version": __version__,
                "account_masked": masked_user,
                "folder": folder,
                "services": [svc.model_dump() for svc in services],
            }
            resolved_out.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        else:
            resolved_out.write_text(
                _render_imap_markdown_report(masked_user, folder, services),
                encoding="utf-8",
            )
        console.print(f"[green]脱敏邮箱审计清单已保存：[/green]{resolved_out}")


@app.command("history")
def history(
    db: Annotated[
        Path | None,
        typer.Option("--db", help="本地 SQLite 数据库路径（默认 GAIN_SB_DATA_DIR/gain_sb.db）"),
    ] = None,
    limit: Annotated[
        int,
        typer.Option("--limit", help="返回最近 N 次扫描记录"),
    ] = 20,
) -> None:
    """列出本地 SQLite 中保存的历史扫描记录。"""
    console = Console(width=160)
    db_path = _resolve_db_path(db)
    if not db_path.exists():
        console.print(f"[yellow]未找到本地数据库：[/yellow]{db_path}（请先运行 gain-sb scan）。")
        return

    runs = AuditStore(db_path).list_runs(limit=limit)
    if not runs:
        console.print(f"[yellow]暂无历史扫描记录：[/yellow]{db_path}")
        return

    table = Table(
        title=f"Gain-SB 历史扫描记录（共 {len(runs)} 条）",
        show_header=True,
        show_lines=True,
        header_style="bold cyan",
        expand=True,
    )
    table.add_column("run_id", no_wrap=True)
    table.add_column("generated_at", no_wrap=True)
    table.add_column("target_masked", ratio=1, overflow="fold")
    table.add_column("total", justify="right", no_wrap=True)
    table.add_column("high", justify="right", no_wrap=True)
    table.add_column("medium", justify="right", no_wrap=True)
    table.add_column("low", justify="right", no_wrap=True)
    table.add_column("info", justify="right", no_wrap=True)

    for row in runs:
        table.add_row(
            row.run_id,
            row.generated_at,
            row.target_masked,
            str(row.total_findings),
            str(row.high_count),
            str(row.medium_count),
            str(row.low_count),
            str(row.info_count),
        )
    console.print(table)


@app.command("diff")
def diff(
    base_run_id: Annotated[str, typer.Argument(help="基准运行编号（BASE_RUN_ID）")],
    target_run_id: Annotated[str, typer.Argument(help="对比目标运行编号（TARGET_RUN_ID）")],
    db: Annotated[
        Path | None,
        typer.Option("--db", help="本地 SQLite 数据库路径（默认 GAIN_SB_DATA_DIR/gain_sb.db）"),
    ] = None,
) -> None:
    """对比两次历史扫描结果，展示新增、已移除与未变更条目。"""
    console = Console(width=160)
    db_path = _resolve_db_path(db)
    if not db_path.exists():
        console.print(f"[bold red]未找到本地数据库：[/bold red]{db_path}")
        raise typer.Exit(code=2)

    try:
        run_diff = AuditStore(db_path).diff_runs(base_run_id, target_run_id)
    except KeyError as exc:
        console.print(f"[bold red]运行编号不存在：[/bold red]{exc}")
        raise typer.Exit(code=2) from exc

    console.print(
        Panel(
            f"基准：{run_diff.base_run_id} -> 目标：{run_diff.target_run_id}\n"
            f"新增：{len(run_diff.added)} | 已消退：{len(run_diff.resolved)} | 未变更：{run_diff.unchanged_count}",
            title="Gain-SB 扫描差异对比",
            border_style="blue",
        )
    )
    _render_diff_table(console, "新增发现 (added)", run_diff.added, "bold red")
    _render_diff_table(console, "已消退发现 (resolved)", run_diff.resolved, "bold green")


@app.command("mark")
def mark(
    finding_key: Annotated[str, typer.Argument(help="发现项稳定键（finding_key）")],
    status: Annotated[
        RemediationStatus,
        typer.Option("--status", help="处置状态：open | in_progress | mitigated | false_positive"),
    ],
    note: Annotated[
        str,
        typer.Option("--note", help="可选处置备注"),
    ] = "",
    db: Annotated[
        Path | None,
        typer.Option("--db", help="本地 SQLite 数据库路径（默认 GAIN_SB_DATA_DIR/gain_sb.db）"),
    ] = None,
) -> None:
    """更新指定发现项的本地整改处置状态与备注。"""
    console = Console(width=120)
    db_path = _resolve_db_path(db)
    AuditStore(db_path).update_finding_status(finding_key, status, note=note)
    detail = f"{finding_key} -> {status.value}"
    if note:
        detail += f"（备注：{note}）"
    console.print(f"[green]已更新处置状态：[/green]{detail} | 数据库：{db_path}")


@app.command("report")
def export_report(
    run_id: Annotated[str, typer.Argument(help="历史扫描运行编号（RUN_ID）")],
    fmt: Annotated[
        str,
        typer.Option("--format", help="导出格式：html | md | json"),
    ] = "html",
    out: Annotated[
        Path | None,
        typer.Option("--out", help="输出路径（默认 reports/{run_id}.{fmt}）"),
    ] = None,
    db: Annotated[
        Path | None,
        typer.Option("--db", help="本地 SQLite 数据库路径（默认 GAIN_SB_DATA_DIR/gain_sb.db）"),
    ] = None,
) -> None:
    """从本地 SQLite 重新渲染指定运行编号的离线报告。"""
    console = Console(width=120)
    fmt_norm = fmt.strip().lower()
    if fmt_norm not in {"html", "md", "json"}:
        console.print(
            f"[bold red]不支持的导出格式：[/bold red]{fmt}（仅支持 html | md | json）"
        )
        raise typer.Exit(code=2)

    db_path = _resolve_db_path(db)
    if not db_path.exists():
        console.print(f"[bold red]未找到本地数据库：[/bold red]{db_path}")
        raise typer.Exit(code=2)

    store = AuditStore(db_path)
    report_data = store.get_run_report(run_id)
    if report_data is None:
        console.print(f"[bold red]未找到运行编号：[/bold red]{run_id}")
        raise typer.Exit(code=2)

    finding_states = store.get_finding_states()
    _, imap_services = store.get_latest_imap_services()

    rendered = _render_report_content(
        fmt_norm,
        report_data,
        run_id=run_id,
        finding_states=finding_states,
        imap_services=imap_services,
    )
    resolved_out = (
        Path("reports") / f"{run_id}.{fmt_norm}"
        if out is None
        else _resolve_report_path(out)
    )
    resolved_out.parent.mkdir(parents=True, exist_ok=True)
    resolved_out.write_text(rendered, encoding="utf-8")
    console.print(f"[green]离线报告已导出 ({fmt_norm})：[/green]{resolved_out}")
