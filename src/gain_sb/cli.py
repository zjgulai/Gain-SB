"""Typer + Rich command-line interface for Gain-SB."""

from __future__ import annotations

import asyncio
import imaplib
import json
import platform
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
from gain_sb.models import (
    AuditTarget,
    ExposureFinding,
    ExposureRegion,
    RegisteredService,
    ScanReport,
)
from gain_sb.modules.dork_builder import build_passive_dorks
from gain_sb.modules.imap_audit import (
    audit_mailbox_registrations,
    cross_check_breached_domains,
)
from gain_sb.modules.phone_meta import analyze_phone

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


def _resolve_report_path(out: Path) -> Path:
    """Keep relative output paths inside the gitignored reports/ directory."""
    if out.is_absolute():
        return out
    if out.parts and out.parts[0] == "reports":
        return out
    return Path("reports") / out.name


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
        follow_redirects=True,
    )


def _get_imap_factory() -> Callable[[str, int], Any]:
    return imaplib.IMAP4_SSL


def _split_csv(value: str | None) -> list[str] | None:
    if not value:
        return None
    items = [part.strip() for part in value.split(",") if part.strip()]
    return items or None


def _render_scan_markdown_report(report: ScanReport) -> str:
    lines = [
        "# Gain-SB 个人公开暴露面综合扫描报告",
        "",
        f"- 生成时间：{report.generated_at}",
        f"- 工具版本：Gain-SB {__version__}",
        f"- 脱敏目标：{report.target_masked}",
        "- 合规声明：本报告仅汇总正规官方公开 API 与纯离线/被动核验结果，不含泄露密码明文。",
        "",
        "## 采集器覆盖与状态",
        "",
        "| 采集器 | 区域 | 状态 | 耗时 (ms) | 命中数 | 说明 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for result in report.results:
        lines.append(
            f"| `{result.collector_name}` | `{result.region.value}` | `{result.status.value}` | "
            f"{result.duration_ms:.1f} | {len(result.findings)} | {_escape_md_cell(result.message)} |"
        )
    lines.append("")

    for region in (
        ExposureRegion.DOMESTIC,
        ExposureRegion.OVERSEAS,
        ExposureRegion.GLOBAL,
    ):
        scoped = [item for item in report.findings if item.region == region]
        if not scoped:
            continue
        lines.extend(
            [
                _REGION_MD_HEADERS[region],
                "",
                "| 风险 | 来源 | 暴露字段 | 观测日期 | 标题 | 说明 / 出处链接 |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for item in scoped:
            source = item.source_name or item.module
            fields = ", ".join(item.exposed_fields) if item.exposed_fields else "-"
            observed = item.observed_at or "-"
            ref = f"[出处]({item.reference_url})" if item.reference_url else "-"
            detail = f"{item.detail} ({ref})" if item.reference_url else item.detail
            lines.append(
                f"| `{item.risk_level.value}` | {_escape_md_cell(source)} | "
                f"{_escape_md_cell(fields)} | {_escape_md_cell(observed)} | "
                f"{_escape_md_cell(item.title)} | {_escape_md_cell(detail)} |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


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
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Markdown 报告输出路径（默认写入 reports/ 下带时间戳文件）"),
    ] = None,
) -> None:
    """并发调度官方公开 API 采集器，输出状态回执与境内外风险汇总报告。"""
    console = Console(width=140)
    try:
        target = AuditTarget(
            name=name,
            phone=phone,
            email=email,
            username=username,
            domain=domain,
            ip=ip,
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

    extra_findings: list[ExposureFinding] = []
    if include_passive:
        if target.phone:
            extra_findings.extend(
                analyze_phone(target.phone, default_region=default_region)
            )
        extra_findings.extend(build_passive_dorks(target))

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

    console.print(
        Panel(
            f"脱敏目标：{report.target_masked}\n"
            f"调度采集器：{len(report.results)} 个 | 汇总去重条目：{len(report.findings)} 条",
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

    if out is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        resolved_out = Path("reports") / f"scan_{stamp}.md"
    else:
        resolved_out = _resolve_report_path(out)

    resolved_out.parent.mkdir(parents=True, exist_ok=True)
    resolved_out.write_text(_render_scan_markdown_report(report), encoding="utf-8")
    console.print(f"[green]综合 Markdown 报告已保存：[/green]{resolved_out}")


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
