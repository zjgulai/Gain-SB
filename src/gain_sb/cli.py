"""Typer + Rich command-line interface for Gain-SB."""

from __future__ import annotations

import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from gain_sb import __version__
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion
from gain_sb.modules.dork_builder import build_passive_dorks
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
        lines = [f"[bold]{item.title}[/bold] [dim]({item.category})[/dim]", item.detail]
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
