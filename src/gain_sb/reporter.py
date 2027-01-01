"""Offline Markdown, JSON, and single-file HTML report renderers for Gain-SB.

Stdlib only (plus internal Gain-SB models and IMAP domain normalization).
HTML output is 100% offline with zero external CDNs, zero gradients, and strict
escaping plus HTTP(S) URL scheme allowlisting against XSS.
"""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from gain_sb import __version__
from gain_sb.models import (
    CollectorStatus,
    ExposureFinding,
    ExposureRegion,
    RegisteredService,
    RemediationStatus,
    RiskLevel,
    ScanReport,
)
from gain_sb.modules.imap_audit import (
    cross_check_breached_domains,
    normalize_registrable_domain,
)

_REGION_ORDER: tuple[ExposureRegion, ...] = (
    ExposureRegion.DOMESTIC,
    ExposureRegion.OVERSEAS,
    ExposureRegion.GLOBAL,
)

_REGION_HEADERS: dict[ExposureRegion, str] = {
    ExposureRegion.DOMESTIC: "境内公开面",
    ExposureRegion.OVERSEAS: "境外公开面",
    ExposureRegion.GLOBAL: "通用/全局结果",
}

_RISK_LABELS: dict[RiskLevel, str] = {
    RiskLevel.HIGH: "高风险",
    RiskLevel.MEDIUM: "中风险",
    RiskLevel.LOW: "低风险",
    RiskLevel.INFO: "提示",
}

_STATUS_LABELS: dict[str, str] = {
    RemediationStatus.OPEN.value: "待处理",
    RemediationStatus.IN_PROGRESS.value: "处理中",
    RemediationStatus.MITIGATED.value: "已缓解",
    RemediationStatus.FALSE_POSITIVE.value: "误报",
}

_DONE_STATUSES = frozenset(
    {
        RemediationStatus.MITIGATED.value,
        RemediationStatus.FALSE_POSITIVE.value,
    }
)

_SKIPPED_STATUSES = frozenset(
    {
        CollectorStatus.SKIPPED_MISSING_KEY,
        CollectorStatus.SKIPPED_MISSING_INPUT,
        CollectorStatus.SKIPPED_MISSING_DEPENDENCY,
    }
)

_OK_STATUSES = frozenset(
    {
        CollectorStatus.OK,
        CollectorStatus.NO_FINDINGS,
    }
)

_BREACH_CATEGORIES = frozenset({"data_breach", "breach", "infostealer"})
_EXPLICIT_DOMAIN_RE = re.compile(r"涉及(?:站点|域名)\s*[：:]\s*([^\s|;,，；]+)")
_DOMAIN_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![A-Za-z0-9-])"
)
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def _esc(value: object) -> str:
    """Escape dynamic text and attribute values for safe HTML interpolation."""
    return html.escape(str(value), quote=True)


def _escape_md_cell(text: object) -> str:
    """Escape Markdown table cell delimiters and line breaks."""
    return str(text).replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()


def _safe_http_url(url: str | None) -> str | None:
    """Allow only absolute http/https URLs with a non-empty network location."""
    if not url:
        return None
    cleaned = url.strip()
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() in {"http", "https"} and parsed.netloc:
        return cleaned
    return None


def _format_md_url(url: str | None, *, label: str = "出处") -> str:
    safe_url = _safe_http_url(url)
    if safe_url is not None:
        encoded = safe_url.replace("(", "%28").replace(")", "%29")
        return f"[{label}]({encoded})"
    if url and url.strip():
        return f"已拦截非HTTP链接: `{url.strip()}`"
    return "-"


def _resolve_state(
    finding: ExposureFinding,
    finding_states: dict[str, tuple[str, str]] | None,
) -> tuple[str, str]:
    if not finding_states:
        return (RemediationStatus.OPEN.value, "")
    raw = finding_states.get(finding.stable_key())
    if not raw:
        return (RemediationStatus.OPEN.value, "")
    status, note = raw
    return (status or RemediationStatus.OPEN.value, note or "")


def _status_display(status: str) -> str:
    label = _STATUS_LABELS.get(status, status)
    return f"{label} ({status})"


def _status_group(status: str) -> str:
    return "handled" if status in _DONE_STATUSES else "unhandled"


def _is_breach_finding(finding: ExposureFinding) -> bool:
    category = finding.category.strip().lower()
    if category in _BREACH_CATEGORIES:
        return True
    return "breach" in category or "stealer" in category


def _extract_breach_candidates(
    finding: ExposureFinding,
) -> tuple[set[str], set[str], str]:
    """Return (raw_domains, registrable_domains, display_label) for one finding."""
    raw_domains: set[str] = set()
    reg_domains: set[str] = set()

    def _add_domain(candidate: str) -> None:
        cleaned = candidate.strip().lower().strip(".").strip("()[]{}<>\"',;:")
        if not cleaned or "." not in cleaned or " " in cleaned:
            return
        parsed = urlparse(cleaned if "://" in cleaned else f"https://{cleaned}")
        host = (parsed.hostname or "").strip().lower().strip(".")
        if not host or not _DOMAIN_TOKEN_RE.fullmatch(host):
            return
        raw_domains.add(host)
        reg = normalize_registrable_domain(host)
        if reg:
            reg_domains.add(reg)

    for match in _EXPLICIT_DOMAIN_RE.finditer(finding.detail):
        _add_domain(match.group(1))
    for match in _DOMAIN_TOKEN_RE.finditer(finding.detail):
        _add_domain(match.group(0))
    for match in _DOMAIN_TOKEN_RE.finditer(finding.source_name):
        _add_domain(match.group(0))

    label = finding.source_name.strip() or (
        sorted(raw_domains)[0] if raw_domains else finding.title.strip()
    )
    return raw_domains, reg_domains, label


def _brand_stem(domain: str) -> str:
    reg = normalize_registrable_domain(domain)
    return reg.split(".", 1)[0] if reg else ""


def _enrich_imap_services(
    report: ScanReport,
    imap_services: list[RegisteredService] | None,
) -> list[RegisteredService]:
    """Cross-check IMAP services against breach findings without dropping existing hits."""
    if not imap_services:
        return []

    candidate_records: list[tuple[set[str], set[str], str, str]] = []
    cross_check_domains: set[str] = set()

    for finding in report.findings:
        if not _is_breach_finding(finding):
            continue
        raw_domains, reg_domains, label = _extract_breach_candidates(finding)
        source_norm = _NON_ALNUM_RE.sub("", finding.source_name.strip().lower())
        candidate_records.append((raw_domains, reg_domains, source_norm, label))
        cross_check_domains.update(raw_domains)
        cross_check_domains.update(reg_domains)

    # Reuse the shared IMAP cross-check helper while preserving pre-existing hits.
    checked_services = cross_check_breached_domains(imap_services, cross_check_domains)

    enriched: list[RegisteredService] = []
    for orig, checked in zip(imap_services, checked_services, strict=True):
        svc_raw = orig.domain.strip().lower().strip(".")
        svc_reg = normalize_registrable_domain(svc_raw)
        svc_stem = _NON_ALNUM_RE.sub("", _brand_stem(svc_raw))

        merged_hits: list[str] = []
        seen_lower: set[str] = set()

        def _append_hit(hit: str) -> None:
            cleaned = hit.strip()
            if not cleaned:
                return
            low = cleaned.lower()
            if low not in seen_lower:
                seen_lower.add(low)
                merged_hits.append(cleaned)

        for existing in orig.breach_hits:
            _append_hit(existing)

        matched_by_record = False
        for raw_domains, reg_domains, source_norm, label in candidate_records:
            domain_match = (
                svc_raw in raw_domains
                or svc_raw in reg_domains
                or svc_reg in reg_domains
            )
            stem_match = bool(
                source_norm
                and svc_stem
                and len(svc_stem) >= 4
                and source_norm == svc_stem
            )
            if domain_match or stem_match:
                matched_by_record = True
                _append_hit(label)

        if not matched_by_record:
            for hit in checked.breach_hits:
                _append_hit(hit)

        enriched.append(orig.model_copy(update={"breach_hits": merged_hits}))

    return enriched


def _compute_metrics(
    report: ScanReport,
    enriched_imap: list[RegisteredService],
) -> dict[str, int]:
    high_count = sum(1 for f in report.findings if f.risk_level == RiskLevel.HIGH)
    medium_count = sum(1 for f in report.findings if f.risk_level == RiskLevel.MEDIUM)
    low_count = sum(1 for f in report.findings if f.risk_level == RiskLevel.LOW)
    info_count = sum(1 for f in report.findings if f.risk_level == RiskLevel.INFO)
    domestic_count = sum(1 for f in report.findings if f.region == ExposureRegion.DOMESTIC)
    overseas_count = sum(1 for f in report.findings if f.region == ExposureRegion.OVERSEAS)
    global_count = sum(1 for f in report.findings if f.region == ExposureRegion.GLOBAL)

    collector_ok = sum(1 for r in report.results if r.status in _OK_STATUSES)
    collector_skipped = sum(1 for r in report.results if r.status in _SKIPPED_STATUSES)
    collector_error = sum(
        1
        for r in report.results
        if r.status not in _OK_STATUSES and r.status not in _SKIPPED_STATUSES
    )
    imap_breach_count = sum(1 for svc in enriched_imap if svc.breach_hits)

    return {
        "total": len(report.findings),
        "high": high_count,
        "medium": medium_count,
        "low": low_count,
        "info": info_count,
        "domestic": domestic_count,
        "overseas": overseas_count,
        "global": global_count,
        "collector_total": len(report.results),
        "collector_ok": collector_ok,
        "collector_skipped": collector_skipped,
        "collector_error": collector_error,
        "imap_total": len(enriched_imap),
        "imap_breach": imap_breach_count,
    }


def render_markdown_report(
    report: ScanReport,
    *,
    run_id: str | None = None,
    finding_states: dict[str, tuple[str, str]] | None = None,
    imap_services: list[RegisteredService] | None = None,
) -> str:
    """Render an offline Markdown compliance audit report."""
    enriched_imap = _enrich_imap_services(report, imap_services)
    metrics = _compute_metrics(report, enriched_imap)

    lines = [
        "# Gain-SB 个人公开暴露面综合扫描报告",
        "",
    ]
    if run_id:
        lines.append(f"- 运行编号：{run_id}")
    lines.extend(
        [
            f"- 生成时间：{report.generated_at}",
            f"- 工具版本：Gain-SB {__version__}",
            f"- 脱敏目标：{report.target_masked}",
            "- 合规声明：本报告仅汇总正规官方公开 API 与纯离线/被动核验结果，不含泄露密码明文。",
            "",
            "## 汇总指标（KPI）",
            "",
            "| 指标 | 数值 |",
            "| --- | --- |",
            f"| 总命中数 | {metrics['total']} |",
            f"| 高风险 (high) | {metrics['high']} |",
            f"| 中风险 (medium) | {metrics['medium']} |",
            f"| 低风险 (low) | {metrics['low']} |",
            f"| 提示 (info) | {metrics['info']} |",
            f"| 境内 / 境外 / 全球 | {metrics['domestic']} / {metrics['overseas']} / {metrics['global']} |",
            f"| 采集器成功 / 跳过 / 异常 | {metrics['collector_ok']} / {metrics['collector_skipped']} / {metrics['collector_error']} |",
            f"| IMAP 泄露交集 / 总平台 | {metrics['imap_breach']} / {metrics['imap_total']} |",
            "",
        ]
    )

    high_findings = [f for f in report.findings if f.risk_level == RiskLevel.HIGH]
    if high_findings:
        lines.extend(
            [
                "## 高风险优先整改清单",
                "",
                "| 键 (finding_key) | 来源 | 暴露字段 | 处置状态 | 标题 | 建议操作 |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for item in high_findings:
            key = item.stable_key()
            status, note = _resolve_state(item, finding_states)
            state_text = _status_display(status) + (f"：{note}" if note else "")
            source = item.source_name or item.module
            fields = ", ".join(item.exposed_fields) if item.exposed_fields else "-"
            lines.append(
                f"| `{key}` | {_escape_md_cell(source)} | {_escape_md_cell(fields)} | "
                f"{_escape_md_cell(state_text)} | {_escape_md_cell(item.title)} | "
                f"`gain-sb mark {key} --status mitigated` |"
            )
        lines.append("")

    lines.extend(
        [
            "## 采集器覆盖与状态",
            "",
            "| 采集器 | 区域 | 状态 | 耗时 (ms) | 命中数 | 说明 |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for result in report.results:
        lines.append(
            f"| `{result.collector_name}` | `{result.region.value}` | `{result.status.value}` | "
            f"{result.duration_ms:.1f} | {len(result.findings)} | {_escape_md_cell(result.message)} |"
        )
    lines.append("")

    for region in _REGION_ORDER:
        scoped = [item for item in report.findings if item.region == region]
        if not scoped:
            continue
        lines.extend(
            [
                f"## {_REGION_HEADERS[region]}",
                "",
                "| 风险 | 键 (finding_key) | 来源 | 暴露字段 | 观测日期 | 处置状态 | 标题 | 说明 / 出处链接 |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for item in scoped:
            key = item.stable_key()
            status, note = _resolve_state(item, finding_states)
            state_text = _status_display(status) + (f"：{note}" if note else "")
            source = item.source_name or item.module
            fields = ", ".join(item.exposed_fields) if item.exposed_fields else "-"
            observed = item.observed_at or "-"
            ref_text = _format_md_url(item.reference_url)
            detail = f"{item.detail} ({ref_text})" if ref_text != "-" else item.detail
            lines.append(
                f"| `{item.risk_level.value}` | `{key}` | {_escape_md_cell(source)} | "
                f"{_escape_md_cell(fields)} | {_escape_md_cell(observed)} | "
                f"{_escape_md_cell(state_text)} | {_escape_md_cell(item.title)} | "
                f"{_escape_md_cell(detail)} |"
            )
        lines.append("")

    if enriched_imap:
        ordered_imap = sorted(
            enriched_imap,
            key=lambda svc: (0 if svc.breach_hits else 1, svc.first_seen or "9999-99-99", svc.domain),
        )
        lines.extend(
            [
                "## 隐形账号（IMAP）与泄露交集",
                "",
                "| 风险标记 | 平台域名 | 示例发件人 | 首次时间 | 最近时间 | 邮件数 | 分类 | 泄露交集命中 |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for svc in ordered_imap:
            flag = "高危交集" if svc.breach_hits else "常规"
            cats = ", ".join(svc.matched_categories) if svc.matched_categories else "-"
            hits = ", ".join(svc.breach_hits) if svc.breach_hits else "-"
            lines.append(
                f"| {flag} | `{_escape_md_cell(svc.domain)}` | "
                f"{_escape_md_cell(svc.sample_sender)} | {svc.first_seen or '-'} | "
                f"{svc.last_seen or '-'} | {svc.email_count} | "
                f"{_escape_md_cell(cats)} | {_escape_md_cell(hits)} |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_json_report(
    report: ScanReport,
    *,
    run_id: str | None = None,
    finding_states: dict[str, tuple[str, str]] | None = None,
    imap_services: list[RegisteredService] | None = None,
) -> str:
    """Render a structured JSON compliance report including enriched IMAP services."""
    enriched_imap = _enrich_imap_services(report, imap_services)
    serialized_states: dict[str, list[str]] = {
        key: [status, note] for key, (status, note) in (finding_states or {}).items()
    }
    payload: dict[str, Any] = {
        "run_id": run_id,
        "generated_at": report.generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "report": report.model_dump(mode="json"),
        "finding_states": serialized_states,
        "imap_services": [svc.model_dump(mode="json") for svc in enriched_imap],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


_HTML_CSS = """
:root {
  --bg: #F8F6F1;
  --card: #FFFFFF;
  --ink: #1F2328;
  --muted: #57606A;
  --border: #E2DDD5;
  --tint: #F2EFE9;
  --high-fg: #8E1F1A;
  --high-bg: #FDF2F2;
  --high-bd: #E8B8B6;
  --med-fg: #8A4B08;
  --med-bg: #FDF6EC;
  --med-bd: #E6CEA8;
  --low-fg: #1D4E78;
  --low-bg: #F1F6FA;
  --low-bd: #BFD3E6;
  --info-fg: #4A525A;
  --info-bg: #F4F2EE;
  --info-bd: #D9D4CC;
  --ok-fg: #1B5E3A;
  --ok-bg: #EEF6F1;
  --ok-bd: #B7D8C3;
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background-color: var(--bg);
  color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
  font-size: 14px;
  line-height: 1.55;
}
.container {
  max-width: 1240px;
  margin: 0 auto;
  padding: 28px 20px 48px;
}
.report-header {
  background-color: var(--card);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 22px 24px;
  margin-bottom: 18px;
}
.header-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
}
h1 {
  margin: 0 0 8px 0;
  font-size: 22px;
  font-weight: 700;
  letter-spacing: -0.01em;
}
h2 {
  margin: 0 0 12px 0;
  font-size: 16px;
  font-weight: 600;
}
h3 {
  margin: 18px 0 8px 0;
  font-size: 14px;
  font-weight: 600;
  color: var(--ink);
}
.meta-list {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 20px;
  color: var(--muted);
  font-size: 13px;
}
.meta-list strong { color: var(--ink); font-weight: 600; }
.badge-offline {
  display: inline-block;
  padding: 4px 10px;
  border-radius: 4px;
  background-color: var(--ok-bg);
  color: var(--ok-fg);
  border: 1px solid var(--ok-bd);
  font-size: 12px;
  font-weight: 600;
  white-space: nowrap;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 12px;
  margin-bottom: 18px;
}
.kpi-card {
  background-color: var(--card);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px 16px;
}
.kpi-label {
  font-size: 12px;
  color: var(--muted);
  margin-bottom: 6px;
}
.kpi-value {
  font-size: 24px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  line-height: 1.2;
}
.kpi-sub {
  margin-top: 4px;
  font-size: 12px;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}
.kpi-high .kpi-value { color: var(--high-fg); }
.kpi-med .kpi-value { color: var(--med-fg); }
.section-card {
  background-color: var(--card);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 18px 20px;
  margin-bottom: 18px;
}
.filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
}
.filter-bar input[type="search"],
.filter-bar select {
  padding: 7px 10px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background-color: var(--card);
  color: var(--ink);
  font-size: 13px;
}
.filter-bar input[type="search"] {
  flex: 1 1 260px;
  min-width: 200px;
}
.btn {
  padding: 7px 12px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background-color: var(--tint);
  color: var(--ink);
  font-size: 13px;
  cursor: pointer;
}
.btn:hover { background-color: #E9E4DB; }
.filter-count {
  font-size: 12px;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
  margin-left: auto;
}
.cli-banner {
  margin-top: 10px;
  padding: 8px 12px;
  border-radius: 6px;
  background-color: var(--tint);
  border: 1px solid var(--border);
  font-size: 12px;
  color: var(--ink);
}
.cli-banner code,
code.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  background-color: var(--tint);
  padding: 1px 5px;
  border-radius: 4px;
  border: 1px solid var(--border);
  word-break: break-all;
}
.table-wrap {
  width: 100%;
  overflow-x: auto;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
th, td {
  padding: 10px 10px;
  text-align: left;
  vertical-align: top;
  border-bottom: 1px solid var(--border);
}
th {
  background-color: var(--tint);
  font-weight: 600;
  white-space: nowrap;
  font-size: 12px;
  color: var(--ink);
}
tbody tr:last-child td { border-bottom: none; }
tr.hidden-row,
.region-group.hidden-group { display: none; }
tr.imap-breach-hit {
  background-color: var(--high-bg);
}
tr.imap-breach-hit td {
  border-bottom-color: var(--high-bd);
}
.badge {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 600;
  border: 1px solid transparent;
  white-space: nowrap;
}
.badge-high { color: var(--high-fg); background-color: var(--high-bg); border-color: var(--high-bd); }
.badge-medium { color: var(--med-fg); background-color: var(--med-bg); border-color: var(--med-bd); }
.badge-low { color: var(--low-fg); background-color: var(--low-bg); border-color: var(--low-bd); }
.badge-info { color: var(--info-fg); background-color: var(--info-bg); border-color: var(--info-bd); }
.badge-ok { color: var(--ok-fg); background-color: var(--ok-bg); border-color: var(--ok-bd); }
.badge-field {
  display: inline-block;
  margin: 2px 4px 0 0;
  padding: 1px 6px;
  border-radius: 4px;
  font-size: 11px;
  background-color: var(--tint);
  border: 1px solid var(--border);
  color: var(--ink);
}
.finding-title { font-weight: 600; margin-bottom: 3px; word-break: break-word; }
.finding-detail { color: var(--muted); font-size: 12px; word-break: break-word; }
.fields-row { margin-top: 4px; }
.note-text { margin-top: 4px; font-size: 12px; color: var(--muted); word-break: break-word; }
.cli-hint {
  display: none;
  margin-top: 6px;
  padding: 5px 7px;
  border-radius: 4px;
  background-color: var(--tint);
  border: 1px solid var(--border);
  font-size: 11px;
}
.cli-hint.visible { display: block; }
.unsafe-url {
  color: var(--muted);
  font-size: 12px;
  word-break: break-all;
}
a {
  color: var(--low-fg);
  text-decoration: underline;
  word-break: break-all;
}
.empty-note {
  color: var(--muted);
  font-size: 13px;
  padding: 12px 0;
}
.num { font-variant-numeric: tabular-nums; white-space: nowrap; }
.region-heading {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 6px 0 4px;
  border-bottom: 1px solid var(--border);
  margin-top: 14px;
}
.region-heading:first-of-type { margin-top: 4px; }
.region-count {
  font-size: 12px;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}
.report-footer {
  margin-top: 16px;
  font-size: 12px;
  color: var(--muted);
  text-align: center;
}
@media print {
  @page { margin: 12mm; }
  html, body { background-color: #FFFFFF; font-size: 11px; }
  .container { max-width: none; padding: 0; }
  .filter-section, .no-print, .cli-hint { display: none !important; }
  .section-card, .report-header, .kpi-card { break-inside: avoid; }
  thead { display: table-header-group; }
  tr { break-inside: avoid; }
  a { color: var(--ink); text-decoration: none; }
}
""".strip()

_HTML_JS = """
(function () {
  var searchInput = document.getElementById("filter-search");
  var regionSelect = document.getElementById("filter-region");
  var riskSelect = document.getElementById("filter-risk");
  var statusSelect = document.getElementById("filter-status");
  var resetBtn = document.getElementById("filter-reset");
  var printBtn = document.getElementById("btn-print");
  var countEl = document.getElementById("filter-count");
  var cliBanner = document.getElementById("cli-banner");
  var cliBannerText = document.getElementById("cli-banner-text");
  var emptyFiltered = document.getElementById("empty-filtered");

  var rows = Array.prototype.slice.call(document.querySelectorAll("tr.finding-row"));
  var groups = Array.prototype.slice.call(document.querySelectorAll(".region-group"));

  function applyFilters() {
    var kw = (searchInput ? searchInput.value : "").trim().toLowerCase();
    var region = regionSelect ? regionSelect.value : "all";
    var risk = riskSelect ? riskSelect.value : "all";
    var status = statusSelect ? statusSelect.value : "all";
    var shown = 0;

    rows.forEach(function (row) {
      var ok = true;
      if (region !== "all" && row.getAttribute("data-region") !== region) ok = false;
      if (ok && risk !== "all" && row.getAttribute("data-risk") !== risk) ok = false;
      if (ok && status !== "all" && row.getAttribute("data-status-group") !== status) ok = false;
      if (ok && kw) {
        var hay = row.getAttribute("data-search") || "";
        if (hay.indexOf(kw) === -1) ok = false;
      }
      if (ok) {
        row.classList.remove("hidden-row");
        shown += 1;
      } else {
        row.classList.add("hidden-row");
      }
    });

    groups.forEach(function (group) {
      var visibleInGroup = group.querySelectorAll("tr.finding-row:not(.hidden-row)").length;
      if (visibleInGroup === 0) {
        group.classList.add("hidden-group");
      } else {
        group.classList.remove("hidden-group");
      }
    });

    if (countEl) {
      countEl.textContent = "显示 " + shown + " / " + rows.length + " 条";
    }
    if (emptyFiltered) {
      emptyFiltered.style.display = (rows.length > 0 && shown === 0) ? "block" : "none";
    }
  }

  function showCliHint(checkbox) {
    var key = checkbox.getAttribute("data-key") || "";
    var targetStatus = checkbox.checked ? "mitigated" : "open";
    var cmd = "gain-sb mark " + key + " --status " + targetStatus;
    var row = checkbox.closest("tr.finding-row");
    if (row) {
      var hint = row.querySelector(".cli-hint");
      if (hint) {
        hint.textContent = "本地持久化命令：" + cmd;
        hint.classList.add("visible");
      }
    }
    if (cliBanner && cliBannerText) {
      cliBannerText.textContent = cmd;
      cliBanner.style.display = "block";
    }
  }

  Array.prototype.slice.call(document.querySelectorAll("input.review-toggle")).forEach(function (cb) {
    cb.addEventListener("change", function () {
      showCliHint(cb);
    });
  });

  if (searchInput) searchInput.addEventListener("input", applyFilters);
  if (regionSelect) regionSelect.addEventListener("change", applyFilters);
  if (riskSelect) riskSelect.addEventListener("change", applyFilters);
  if (statusSelect) statusSelect.addEventListener("change", applyFilters);
  if (resetBtn) {
    resetBtn.addEventListener("click", function () {
      if (searchInput) searchInput.value = "";
      if (regionSelect) regionSelect.value = "all";
      if (riskSelect) riskSelect.value = "all";
      if (statusSelect) statusSelect.value = "all";
      applyFilters();
    });
  }
  if (printBtn) {
    printBtn.addEventListener("click", function () {
      window.print();
    });
  }
  applyFilters();
})();
""".strip()


def _risk_badge_html(risk: RiskLevel) -> str:
    label = _RISK_LABELS.get(risk, risk.value)
    cls = f"badge badge-{risk.value}"
    return f'<span class="{cls}">{_esc(label)} ({_esc(risk.value)})</span>'


def _collector_status_badge_html(status: CollectorStatus) -> str:
    if status in _OK_STATUSES:
        cls = "badge badge-ok"
    elif status in _SKIPPED_STATUSES:
        cls = "badge badge-info"
    elif status == CollectorStatus.RATE_LIMITED:
        cls = "badge badge-medium"
    else:
        cls = "badge badge-high"
    return f'<span class="{cls}">{_esc(status.value)}</span>'


def _finding_status_badge_html(status: str) -> str:
    label = _STATUS_LABELS.get(status, status)
    if status in _DONE_STATUSES:
        cls = "badge badge-ok"
    elif status == RemediationStatus.IN_PROGRESS.value:
        cls = "badge badge-medium"
    else:
        cls = "badge badge-info"
    return f'<span class="{cls}">{_esc(label)} ({_esc(status)})</span>'


def _render_html_url_cell(url: str | None) -> str:
    safe_url = _safe_http_url(url)
    if safe_url is not None:
        return (
            f'<a href="{_esc(safe_url)}" target="_blank" '
            f'rel="noopener noreferrer">出处链接</a>'
        )
    if url and url.strip():
        return (
            f'<span class="unsafe-url" title="已拦截非 HTTP(S) 协议链接">'
            f"已拦截：{_esc(url.strip())}</span>"
        )
    return '<span class="unsafe-url">-</span>'


def _render_region_groups_html(
    report: ScanReport,
    finding_states: dict[str, tuple[str, str]] | None,
) -> str:
    if not report.findings:
        return '<p class="empty-note">本次扫描未命中公开暴露记录。</p>'

    blocks: list[str] = []
    for region in _REGION_ORDER:
        scoped = [item for item in report.findings if item.region == region]
        if not scoped:
            continue
        heading = _REGION_HEADERS[region]
        row_html_parts: list[str] = []
        for item in scoped:
            key = item.stable_key()
            status, note = _resolve_state(item, finding_states)
            status_grp = _status_group(status)
            checked_attr = " checked" if status_grp == "handled" else ""
            source = item.source_name or item.module
            fields_html = "".join(
                f'<span class="badge-field">{_esc(field)}</span>'
                for field in item.exposed_fields
            )
            fields_block = f'<div class="fields-row">{fields_html}</div>' if fields_html else ""
            note_block = f'<div class="note-text">备注：{_esc(note)}</div>' if note else ""
            search_blob = " ".join(
                [
                    key,
                    item.title,
                    item.detail,
                    source,
                    item.module,
                    item.category,
                    " ".join(item.exposed_fields),
                    item.observed_at or "",
                    status,
                    _STATUS_LABELS.get(status, ""),
                    note,
                    heading,
                ]
            ).lower()
            default_cmd = f"gain-sb mark {key} --status mitigated"

            row_html_parts.append(
                f'<tr class="finding-row" data-region="{_esc(region.value)}" '
                f'data-risk="{_esc(item.risk_level.value)}" '
                f'data-status-group="{_esc(status_grp)}" '
                f'data-search="{_esc(search_blob)}">'
                f'<td class="no-print"><input type="checkbox" class="review-toggle" '
                f'data-key="{_esc(key)}" aria-label="标记 {_esc(key)} 为已复核"{checked_attr}></td>'
                f"<td>{_risk_badge_html(item.risk_level)}</td>"
                f'<td><div class="finding-title">{_esc(item.title)}</div>'
                f'<div class="finding-detail">{_esc(item.detail)}</div>'
                f"{fields_block}</td>"
                f"<td><div>{_esc(source)}</div>"
                f'<div class="finding-detail">模块：{_esc(item.module)}</div>'
                f'<div style="margin-top:4px">{_render_html_url_cell(item.reference_url)}</div></td>'
                f'<td class="num">{_esc(item.observed_at or "-")}</td>'
                f'<td><code class="mono">{_esc(key)}</code>'
                f'<div style="margin-top:5px">{_finding_status_badge_html(status)}</div>'
                f"{note_block}"
                f'<div class="cli-hint">本地持久化命令：{_esc(default_cmd)}</div></td>'
                f"</tr>"
            )

        blocks.append(
            f'<div class="region-group" data-region="{_esc(region.value)}">'
            f'<div class="region-heading"><h3>{_esc(heading)}</h3>'
            f'<span class="region-count">{len(scoped)} 条</span></div>'
            f'<div class="table-wrap"><table><thead><tr>'
            f'<th class="no-print">复核</th>'
            f"<th>风险</th>"
            f"<th>标题 / 详情 / 暴露字段</th>"
            f"<th>来源与出处</th>"
            f"<th>观测日期</th>"
            f"<th>键 (finding_key) 与处置状态</th>"
            f"</tr></thead><tbody>"
            f'{"".join(row_html_parts)}'
            f"</tbody></table></div></div>"
        )

    blocks.append(
        '<p id="empty-filtered" class="empty-note" style="display:none">'
        "当前筛选条件下无匹配条目。</p>"
    )
    return "".join(blocks)


def _render_imap_section_html(enriched_imap: list[RegisteredService]) -> str:
    if not enriched_imap:
        return ""
    ordered = sorted(
        enriched_imap,
        key=lambda svc: (0 if svc.breach_hits else 1, svc.first_seen or "9999-99-99", svc.domain),
    )
    rows: list[str] = []
    for svc in ordered:
        is_hit = bool(svc.breach_hits)
        row_cls = ' class="imap-breach-hit"' if is_hit else ""
        badge = (
            '<span class="badge badge-high">泄露交集命中</span>'
            if is_hit
            else '<span class="badge badge-info">常规记录</span>'
        )
        cats = ", ".join(svc.matched_categories) if svc.matched_categories else "-"
        hits = ", ".join(svc.breach_hits) if svc.breach_hits else "-"
        hits_html = (
            f'<strong>{_esc(hits)}</strong>' if is_hit else _esc(hits)
        )
        rows.append(
            f"<tr{row_cls}>"
            f"<td>{badge}</td>"
            f'<td><code class="mono">{_esc(svc.domain)}</code></td>'
            f"<td>{_esc(svc.sample_sender)}</td>"
            f'<td class="num">{_esc(svc.first_seen or "-")} / {_esc(svc.last_seen or "-")}</td>'
            f'<td class="num">{_esc(svc.email_count)}</td>'
            f"<td>{_esc(cats)}</td>"
            f"<td>{hits_html}</td>"
            f"</tr>"
        )

    hit_count = sum(1 for svc in enriched_imap if svc.breach_hits)
    return (
        '<section class="section-card">'
        f"<h2>隐形账号（IMAP）与泄露交集（命中 {hit_count} / {len(enriched_imap)} 个平台）</h2>"
        '<div class="table-wrap"><table><thead><tr>'
        "<th>风险标记</th>"
        "<th>平台域名</th>"
        "<th>示例发件人</th>"
        "<th>首次 / 最近时间</th>"
        "<th>邮件数</th>"
        "<th>分类</th>"
        "<th>泄露交集命中</th>"
        "</tr></thead><tbody>"
        f'{"".join(rows)}'
        "</tbody></table></div></section>"
    )


def _render_collectors_section_html(report: ScanReport) -> str:
    rows: list[str] = []
    for res in report.results:
        rows.append(
            "<tr>"
            f'<td><code class="mono">{_esc(res.collector_name)}</code></td>'
            f"<td>{_esc(res.region.value)}</td>"
            f"<td>{_collector_status_badge_html(res.status)}</td>"
            f'<td class="num">{res.duration_ms:.1f} ms</td>'
            f'<td class="num">{len(res.findings)}</td>'
            f"<td>{_esc(res.message)}</td>"
            "</tr>"
        )
    body = (
        '<div class="table-wrap"><table><thead><tr>'
        "<th>采集器</th><th>区域</th><th>状态</th><th>耗时</th><th>命中数</th><th>说明</th>"
        f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
        if rows
        else '<p class="empty-note">无采集器执行回执。</p>'
    )
    return f'<section class="section-card"><h2>采集器覆盖与状态</h2>{body}</section>'


def render_html_report(
    report: ScanReport,
    *,
    run_id: str | None = None,
    finding_states: dict[str, tuple[str, str]] | None = None,
    imap_services: list[RegisteredService] | None = None,
) -> str:
    """Render a 100% offline, XSS-safe single-file HTML compliance report."""
    enriched_imap = _enrich_imap_services(report, imap_services)
    metrics = _compute_metrics(report, enriched_imap)
    display_run_id = run_id or "-"
    title = f"Gain-SB 个人公开暴露面合规自检报告 ({display_run_id})"

    imap_card_sub = (
        f"总平台 {metrics['imap_total']} 个"
        if enriched_imap
        else "未导入 IMAP 快照"
    )
    imap_card_cls = "kpi-card kpi-high" if metrics["imap_breach"] > 0 else "kpi-card"

    meta_parts = [
        f"<span><strong>运行编号：</strong>{_esc(display_run_id)}</span>",
        f"<span><strong>生成时间：</strong>{_esc(report.generated_at)}</span>",
        f"<span><strong>版本：</strong>Gain-SB {_esc(__version__)}</span>",
        f"<span><strong>脱敏目标：</strong>{_esc(report.target_masked)}</span>",
    ]

    imap_section = _render_imap_section_html(enriched_imap)
    region_groups = _render_region_groups_html(report, finding_states)
    collector_section = _render_collectors_section_html(report)

    return (
        "<!DOCTYPE html>\n"
        '<html lang="zh-CN">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{_esc(title)}</title>\n"
        f"<style>\n{_HTML_CSS}\n</style>\n"
        "</head>\n"
        "<body>\n"
        '<main class="container">\n'
        '  <header class="report-header">\n'
        '    <div class="header-top">\n'
        "      <div>\n"
        "        <h1>Gain-SB 个人公开暴露面合规自检报告</h1>\n"
        f'        <div class="meta-list">{"".join(meta_parts)}</div>\n'
        "      </div>\n"
        '      <span class="badge-offline">100% 离线单文件 · 零外链 · 无密码明文</span>\n'
        "    </div>\n"
        "  </header>\n"
        '  <section class="kpi-grid" aria-label="关键指标概览">\n'
        f'    <div class="kpi-card"><div class="kpi-label">总发现项</div><div class="kpi-value">{metrics["total"]}</div><div class="kpi-sub">低风险 {metrics["low"]} / 提示 {metrics["info"]}</div></div>\n'
        f'    <div class="kpi-card kpi-high"><div class="kpi-label">高风险 (high)</div><div class="kpi-value">{metrics["high"]}</div><div class="kpi-sub">建议优先整改</div></div>\n'
        f'    <div class="kpi-card kpi-med"><div class="kpi-label">中风险 (medium)</div><div class="kpi-value">{metrics["medium"]}</div><div class="kpi-sub">需人工复核</div></div>\n'
        f'    <div class="kpi-card"><div class="kpi-label">境内 / 境外 / 全球</div><div class="kpi-value">{metrics["domestic"]} / {metrics["overseas"]}</div><div class="kpi-sub">通用/全局结果 {metrics["global"]}</div></div>\n'
        f'    <div class="kpi-card"><div class="kpi-label">采集器成功 / 跳过</div><div class="kpi-value">{metrics["collector_ok"]} / {metrics["collector_skipped"]}</div><div class="kpi-sub">共 {metrics["collector_total"]} 个 · 异常/限流 {metrics["collector_error"]}</div></div>\n'
        f'    <div class="{imap_card_cls}"><div class="kpi-label">IMAP 泄露交集</div><div class="kpi-value">{metrics["imap_breach"]}</div><div class="kpi-sub">{_esc(imap_card_sub)}</div></div>\n'
        "  </section>\n"
        '  <section class="section-card filter-section" aria-label="交互筛选栏">\n'
        '    <div class="filter-bar">\n'
        '      <input type="search" id="filter-search" placeholder="搜索标题、详情、来源、字段或 finding_key..." aria-label="关键词搜索">\n'
        '      <select id="filter-region" aria-label="区域筛选">\n'
        '        <option value="all">全部区域</option>\n'
        '        <option value="domestic">境内公开面</option>\n'
        '        <option value="overseas">境外公开面</option>\n'
        '        <option value="global">通用/全局结果</option>\n'
        "      </select>\n"
        '      <select id="filter-risk" aria-label="风险筛选">\n'
        '        <option value="all">全部风险</option>\n'
        '        <option value="high">高风险 (high)</option>\n'
        '        <option value="medium">中风险 (medium)</option>\n'
        '        <option value="low">低风险 (low)</option>\n'
        '        <option value="info">提示 (info)</option>\n'
        "      </select>\n"
        '      <select id="filter-status" aria-label="处置状态筛选">\n'
        '        <option value="all">全部状态</option>\n'
        '        <option value="unhandled">未处理</option>\n'
        '        <option value="handled">已处理</option>\n'
        "      </select>\n"
        '      <button type="button" class="btn" id="filter-reset">重置筛选</button>\n'
        '      <button type="button" class="btn" id="btn-print">打印 / 导出 PDF</button>\n'
        '      <span class="filter-count" id="filter-count"></span>\n'
        "    </div>\n"
        '    <div class="cli-banner" id="cli-banner" style="display:none">提示：勾选仅用于本地审阅预览，请执行 <code id="cli-banner-text"></code> 以写入 SQLite 状态。</div>\n'
        "  </section>\n"
        '  <section class="section-card">\n'
        "    <h2>暴露面溯源明细</h2>\n"
        f"    {region_groups}\n"
        "  </section>\n"
        f"  {imap_section}\n"
        f"  {collector_section}\n"
        '  <footer class="report-footer">本报告由 Gain-SB 本地离线生成，不包含泄露密码明文，请妥善保管于已忽略目录中。</footer>\n'
        "</main>\n"
        f"<script>\n{_HTML_JS}\n</script>\n"
        "</body>\n"
        "</html>\n"
    )
