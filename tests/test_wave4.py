"""Wave 4 offline deterministic contract & end-to-end tests for Gain-SB v1.0.0.

Covers local importers, stdlib SQLite AuditStore, offline Markdown/JSON/HTML
reporters (including XSS & URL safety), new model contracts, and Wave 4 CLI
workflows. All HTTP traffic is mocked and all identifiers are fictional.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

import gain_sb.cli as cli_module
from gain_sb.config import Settings
from gain_sb.engine import ScanEngine
from gain_sb.importers import (
    create_local_templates,
    load_manual_receipts,
    load_profile,
)
from gain_sb.models import (
    RISK_PRIORITY,
    AuditTarget,
    CollectorRunResult,
    CollectorStatus,
    ExposureFinding,
    ExposureRegion,
    RegisteredService,
    RemediationStatus,
    RiskLevel,
    RunDiff,
    RunSummary,
    ScanReport,
)
from gain_sb.reporter import (
    render_html_report,
    render_json_report,
    render_markdown_report,
)
from gain_sb.storage import AuditStore

runner = CliRunner()

_EXPECTED_SLOTS = (
    "miit_yizhengtongcha",
    "google_results_about_you",
    "cn_public_records",
    "data_brokers",
)


def _sample_finding(
    *,
    module: str = "xposedornot",
    region: ExposureRegion = ExposureRegion.OVERSEAS,
    category: str = "breach",
    title: str = "Breach Hit: DemoBreach",
    detail: str = "Exposed email in DemoBreach",
    reference_url: str | None = "https://example.com/breach/demo",
    risk_level: RiskLevel = RiskLevel.HIGH,
    source_name: str = "DemoBreach",
    exposed_fields: list[str] | None = None,
    observed_at: str | None = "2025-05",
) -> ExposureFinding:
    return ExposureFinding(
        module=module,
        region=region,
        category=category,
        title=title,
        detail=detail,
        reference_url=reference_url,
        risk_level=risk_level,
        source_name=source_name,
        exposed_fields=["email"] if exposed_fields is None else exposed_fields,
        observed_at=observed_at,
    )


def _sample_report(
    findings: list[ExposureFinding],
    *,
    generated_at: str = "2027-01-01T12:00:00Z",
    target_masked: str = "email=a***e@e***e.com",
) -> ScanReport:
    return ScanReport(
        target_masked=target_masked,
        generated_at=generated_at,
        results=[
            CollectorRunResult(
                collector_name="xposedornot",
                region=ExposureRegion.OVERSEAS,
                status=CollectorStatus.OK,
                duration_ms=12.5,
                findings=[f for f in findings if f.module == "xposedornot"],
                message="mock ok",
            ),
            CollectorRunResult(
                collector_name="bocha",
                region=ExposureRegion.DOMESTIC,
                status=CollectorStatus.SKIPPED_MISSING_KEY,
                duration_ms=0.0,
                findings=[],
                message="missing BOCHA_API_KEY",
            ),
        ],
        findings=findings,
    )


def _sample_imap_services() -> list[RegisteredService]:
    return [
        RegisteredService(
            domain="breach.example.com",
            sample_sender="security@breach.example.com",
            first_seen="2023-04-01",
            last_seen="2026-09-15",
            email_count=4,
            matched_categories=["registration", "security"],
            breach_hits=["DemoBreach"],
        ),
        RegisteredService(
            domain="clean.example.org",
            sample_sender="noreply@clean.example.org",
            first_seen="2024-02-10",
            last_seen="2025-11-20",
            email_count=2,
            matched_categories=["newsletter"],
            breach_hits=[],
        ),
    ]


# ---------------------------------------------------------------------------
# Model contract tests
# ---------------------------------------------------------------------------


def test_models_wave4_stable_key_and_enums() -> None:
    assert [status.value for status in RemediationStatus] == [
        "open",
        "in_progress",
        "mitigated",
        "false_positive",
    ]

    f1 = _sample_finding(
        module=" xposedornot ",
        source_name=" DemoBreach ",
        reference_url=" https://example.com/breach/demo ",
        title=" Breach Hit: DemoBreach ",
    )
    f2 = _sample_finding()
    f3 = _sample_finding(title="Different Title")
    f4 = _sample_finding(reference_url=None)

    key1 = f1.stable_key()
    key2 = f2.stable_key()
    assert key1 == key2
    assert len(key1) == 16
    assert re.fullmatch(r"[0-9a-f]{16}", key1) is not None
    assert f3.stable_key() != key1
    assert f4.stable_key() != key1

    summary = RunSummary(
        run_id="run_001",
        generated_at="2027-01-01T12:00:00Z",
        target_masked="email=a***e@e***e.com",
    )
    assert summary.total_findings == 0
    assert summary.high_count == 0
    assert summary.medium_count == 0
    assert summary.low_count == 0
    assert summary.info_count == 0
    with pytest.raises(ValidationError):
        RunSummary(
            run_id="run_001",
            generated_at="2027-01-01T12:00:00Z",
            target_masked="email=a***e@e***e.com",
            unexpected="boom",  # type: ignore[call-arg]
        )

    diff = RunDiff(base_run_id="run_001", target_run_id="run_002")
    assert diff.added == []
    assert diff.resolved == []
    assert diff.unchanged_count == 0
    with pytest.raises(ValidationError):
        RunDiff(
            base_run_id="run_001",
            target_run_id="run_002",
            extra_field=1,  # type: ignore[call-arg]
        )


# ---------------------------------------------------------------------------
# Importers tests
# ---------------------------------------------------------------------------


def test_importer_create_local_templates_slots_and_force_flags(tmp_path: Path) -> None:
    data_dir = tmp_path / "local_data"
    create_local_templates(data_dir)

    profile_path = data_dir / "profile.local.json"
    receipts_path = data_dir / "manual_receipts.local.json"
    assert profile_path.is_file()
    assert receipts_path.is_file()

    profile_raw = json.loads(profile_path.read_text(encoding="utf-8"))
    assert isinstance(profile_raw, dict)
    for field in ("name", "phone", "email", "username", "domain", "ip"):
        assert field in profile_raw

    receipts_text = receipts_path.read_text(encoding="utf-8")
    receipts_raw = json.loads(receipts_text)
    assert isinstance(receipts_raw, dict)
    for slot in _EXPECTED_SLOTS:
        assert slot in receipts_raw
        assert isinstance(receipts_raw[slot], list)

    # Example-only template yields zero active manual findings.
    assert load_manual_receipts(receipts_path) == []

    # force=False preserves existing files.
    sentinel_profile = json.dumps({"email": "alice@example.com"}, ensure_ascii=False)
    sentinel_receipts = json.dumps(
        {
            "miit_yizhengtongcha": [
                {
                    "_example": False,
                    "region": "domestic",
                    "title": "Sentinel Receipt",
                    "detail": "Kept when force=False",
                }
            ],
            "google_results_about_you": [],
            "cn_public_records": [],
            "data_brokers": [],
        },
        ensure_ascii=False,
    )
    profile_path.write_text(sentinel_profile, encoding="utf-8")
    receipts_path.write_text(sentinel_receipts, encoding="utf-8")

    create_local_templates(data_dir, force=False)
    assert profile_path.read_text(encoding="utf-8") == sentinel_profile
    assert receipts_path.read_text(encoding="utf-8") == sentinel_receipts

    # force=True overwrites existing files back to clean templates.
    create_local_templates(data_dir, force=True)
    overwritten_receipts = receipts_path.read_text(encoding="utf-8")
    assert "Sentinel Receipt" not in overwritten_receipts
    for slot in _EXPECTED_SLOTS:
        assert slot in overwritten_receipts
    assert load_manual_receipts(receipts_path) == []


def test_importer_load_profile_normalizes_blanks(tmp_path: Path) -> None:
    profile_path = tmp_path / "profile.local.json"
    profile_path.write_text(
        json.dumps(
            {
                "name": "  测试用户  ",
                "phone": "  +8613800138000  ",
                "email": "  alice@example.com  ",
                "username": "   ",
                "domain": "  EXAMPLE.COM  ",
                "ip": "",
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    target = load_profile(profile_path)
    assert isinstance(target, AuditTarget)
    assert target.name == "测试用户"
    assert target.phone == "+8613800138000"
    assert target.email == "alice@example.com"
    assert target.username is None
    assert target.domain == "example.com"
    assert target.ip is None


def test_importer_load_manual_receipts_skips_examples_and_normalizes(
    tmp_path: Path,
) -> None:
    receipts_path = tmp_path / "manual_receipts.local.json"
    receipts_path.write_text(
        json.dumps(
            {
                "miit_yizhengtongcha": [
                    {
                        "_example": True,
                        "region": "domestic",
                        "title": "Example Placeholder",
                        "detail": "Should be ignored",
                        "source_name": "Example",
                        "risk_level": "info",
                    },
                    {
                        "_example": False,
                        "region": "domestic",
                        "title": "工信部一证通查回执",
                        "detail": "名下移动互联网账号数量核验正常",
                        "source_name": "工信部一证通查",
                        "reference_url": "",
                        "risk_level": "medium",
                        "exposed_fields": ["phone"],
                        "observed_at": "2027-01-01",
                    },
                ],
                "google_results_about_you": [
                    {
                        "region": "overseas",
                        "title": "Google 移除申请已受理",
                        "detail": "申请移除含测试邮箱的公开页面",
                        "source_name": "Google Results About You",
                        "reference_url": "https://example.com/removal/1",
                        "risk_level": "low",
                        "exposed_fields": ["email"],
                        "observed_at": "2027-01-02",
                    },
                ],
                "cn_public_records": [],
                "data_brokers": [],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    findings = load_manual_receipts(receipts_path)
    assert len(findings) == 2
    assert all(f.module == "manual_receipt" for f in findings)
    assert findings[0].region == ExposureRegion.DOMESTIC
    assert findings[0].risk_level == RiskLevel.MEDIUM
    assert findings[0].title == "工信部一证通查回执"
    assert findings[0].reference_url is None
    assert findings[1].region == ExposureRegion.OVERSEAS
    assert findings[1].risk_level == RiskLevel.LOW
    assert findings[1].reference_url == "https://example.com/removal/1"


# ---------------------------------------------------------------------------
# AuditStore (stdlib SQLite) tests
# ---------------------------------------------------------------------------


def test_store_roundtrip_history_diff_remediation_and_imap(tmp_path: Path) -> None:
    db_path = tmp_path / "gain_sb.db"
    store = AuditStore(db_path)

    shared_mid = _sample_finding(
        title="Shared Medium",
        detail="Present in both runs",
        reference_url="https://example.com/shared",
        risk_level=RiskLevel.MEDIUM,
    )
    resolved_low = _sample_finding(
        title="Resolved Low",
        detail="Only in run 1",
        reference_url="https://example.com/res-low",
        risk_level=RiskLevel.LOW,
    )
    resolved_high = _sample_finding(
        title="Resolved High",
        detail="Only in run 1 high",
        reference_url="https://example.com/res-high",
        risk_level=RiskLevel.HIGH,
    )
    added_info = _sample_finding(
        title="Added Info",
        detail="Only in run 2 info",
        reference_url="https://example.com/add-info",
        risk_level=RiskLevel.INFO,
    )
    added_high = _sample_finding(
        title="Added High",
        detail="Only in run 2 high",
        reference_url="https://example.com/add-high",
        risk_level=RiskLevel.HIGH,
    )

    report_1 = _sample_report(
        [resolved_high, shared_mid, resolved_low],
        generated_at="2027-01-01T10:00:00Z",
    )
    report_2 = _sample_report(
        [added_high, shared_mid, added_info],
        generated_at="2027-01-01T11:00:00Z",
    )

    run_id_1 = store.save_scan_report(report_1)
    run_id_2 = store.save_scan_report(report_2)
    assert run_id_1 and run_id_2 and run_id_1 != run_id_2

    runs = store.list_runs()
    assert len(runs) == 2
    by_id = {row.run_id: row for row in runs}
    assert set(by_id) == {run_id_1, run_id_2}
    assert by_id[run_id_1].total_findings == 3
    assert by_id[run_id_1].high_count == 1
    assert by_id[run_id_1].medium_count == 1
    assert by_id[run_id_1].low_count == 1
    assert by_id[run_id_1].info_count == 0
    assert by_id[run_id_2].info_count == 1

    loaded_1 = store.get_run_report(run_id_1)
    assert loaded_1 == report_1
    assert store.get_run_report("nonexistent-run-id") is None

    diff = store.diff_runs(run_id_1, run_id_2)
    assert isinstance(diff, RunDiff)
    assert diff.base_run_id == run_id_1
    assert diff.target_run_id == run_id_2
    assert diff.unchanged_count == 1
    assert [f.title for f in diff.added] == ["Added High", "Added Info"]
    assert [f.title for f in diff.resolved] == ["Resolved High", "Resolved Low"]
    assert [RISK_PRIORITY[f.risk_level] for f in diff.added] == sorted(
        RISK_PRIORITY[f.risk_level] for f in diff.added
    )
    assert [RISK_PRIORITY[f.risk_level] for f in diff.resolved] == sorted(
        RISK_PRIORITY[f.risk_level] for f in diff.resolved
    )

    with pytest.raises(KeyError):
        store.diff_runs("missing-base", run_id_2)
    with pytest.raises(KeyError):
        store.diff_runs(run_id_1, "missing-target")

    # Remediation status persists across scans and store re-instantiation.
    shared_key = shared_mid.stable_key()
    store.update_finding_status(
        shared_key,
        RemediationStatus.MITIGATED,
        note="已更换密码并开启双重验证",
    )
    reopened = AuditStore(db_path)
    states = reopened.get_finding_states()
    assert shared_key in states
    status, note = states[shared_key]
    assert status == RemediationStatus.MITIGATED.value
    assert note == "已更换密码并开启双重验证"

    # IMAP services persistence.
    services = _sample_imap_services()
    snapshot_id = reopened.save_imap_services("email=a***e@e***e.com", services)
    assert isinstance(snapshot_id, int)
    loaded_mailbox, loaded_services = reopened.get_latest_imap_services()
    assert loaded_mailbox == "email=a***e@e***e.com"
    assert loaded_services == services


# ---------------------------------------------------------------------------
# Reporter tests (Markdown / JSON / Offline HTML + XSS hygiene)
# ---------------------------------------------------------------------------


def test_report_markdown_json_and_offline_html_with_xss_protection() -> None:
    domestic_finding = _sample_finding(
        module="manual_receipt",
        region=ExposureRegion.DOMESTIC,
        category="manual_receipt",
        title="境内回执<script>alert(1)</script>",
        detail="详情<script>alert(1)</script>需人工复核",
        reference_url="javascript:alert(1)",
        risk_level=RiskLevel.MEDIUM,
        source_name="工信部一证通查",
        exposed_fields=["phone"],
        observed_at="2027-01-01",
    )
    overseas_finding = _sample_finding(
        module="xposedornot",
        region=ExposureRegion.OVERSEAS,
        category="breach",
        title="Breach Hit: DemoBreach",
        detail="Domain breach.example.com exposed",
        reference_url="https://example.com/breach/demo",
        risk_level=RiskLevel.HIGH,
        source_name="DemoBreach",
        exposed_fields=["email", "password"],
        observed_at="2025-05",
    )
    report = _sample_report([overseas_finding, domestic_finding])
    states = {
        overseas_finding.stable_key(): (
            RemediationStatus.MITIGATED.value,
            "已整改完成",
        )
    }
    imap_services = _sample_imap_services()
    run_id = "run_20270101_120000"

    # 1. Markdown report
    md_text = render_markdown_report(
        report,
        run_id=run_id,
        finding_states=states,
        imap_services=imap_services,
    )
    target_lines = [line for line in md_text.splitlines() if line.startswith("- 脱敏目标：")]
    assert len(target_lines) == 1
    assert "## 采集器覆盖与状态" in md_text
    assert "## 境内公开面" in md_text
    assert "## 境外公开面" in md_text
    assert overseas_finding.stable_key() in md_text
    assert "mitigated" in md_text
    assert "breach.example.com" in md_text
    assert "DemoBreach" in md_text
    assert "2" in md_text  # total findings KPI

    # 2. JSON report
    json_text = render_json_report(
        report,
        run_id=run_id,
        finding_states=states,
        imap_services=imap_services,
    )
    payload = json.loads(json_text)
    assert payload["run_id"] == run_id
    assert ScanReport.model_validate(payload["report"]) == report
    assert payload["finding_states"][overseas_finding.stable_key()] == [
        "mitigated",
        "已整改完成",
    ]
    assert payload["imap_services"][0]["domain"] == "breach.example.com"
    assert payload["imap_services"][0]["breach_hits"] == ["DemoBreach"]

    # 3. Standalone offline HTML report
    html_text = render_html_report(
        report,
        run_id=run_id,
        finding_states=states,
        imap_services=imap_services,
    )
    html_lower = html_text.lower()
    assert "<!doctype html>" in html_lower
    assert run_id in html_text
    assert report.target_masked in html_text
    assert "采集器覆盖与状态" in html_text
    assert "境内公开面" in html_text
    assert "境外公开面" in html_text
    assert overseas_finding.stable_key() in html_text
    assert "mitigated" in html_lower or "已缓解" in html_text or "已处理" in html_text
    assert "breach.example.com" in html_text
    assert "DemoBreach" in html_text
    # KPI block markers
    assert "高风险" in html_text or "high" in html_lower
    assert "中风险" in html_text or "medium" in html_lower

    # Strict palette and anti-slop offline guarantees
    for color in ("#f8f6f1", "#ffffff", "#1f2328", "#e2ddd5"):
        assert color in html_lower
    for forbidden in ("linear-gradient", "radial-gradient", "conic-gradient"):
        assert forbidden not in html_lower
    assert "https://cdn." not in html_lower
    assert "fonts.googleapis" not in html_lower
    assert re.search(r"<script\b[^>]*\bsrc\s*=", html_lower) is None
    assert re.search(r"<link\b[^>]*\bhref\s*=", html_lower) is None

    # XSS escaping & URL scheme allowlist
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    assert re.search(r"""href\s*=\s*["']\s*javascript:""", html_lower) is None
    assert re.search(
        r"""<a\b[^>]*href\s*=\s*["']https://example\.com/breach/demo["']""",
        html_text,
    ) is not None


# ---------------------------------------------------------------------------
# CLI Wave 4 end-to-end workflow test
# ---------------------------------------------------------------------------


def test_cli_wave4_full_offline_workflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "data"
    out_dir = tmp_path / "out"
    monkeypatch.setenv("GAIN_SB_DATA_DIR", str(data_dir))
    monkeypatch.setattr(
        cli_module,
        "_load_settings",
        lambda: Settings.load(env_file=None, environ={}),
    )

    # 1. init-local
    init_res = runner.invoke(cli_module.app, ["init-local"])
    assert init_res.exit_code == 0
    profile_path = data_dir / "profile.local.json"
    receipts_path = data_dir / "manual_receipts.local.json"
    assert profile_path.is_file()
    assert receipts_path.is_file()

    # Fill fictional profile and one real manual receipt.
    profile_path.write_text(
        json.dumps(
            {
                "name": "测试用户",
                "phone": "+8613800138000",
                "email": "alice@example.com",
                "username": "demo_user",
                "domain": "example.com",
                "ip": "203.0.113.42",
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    receipts_path.write_text(
        json.dumps(
            {
                "miit_yizhengtongcha": [
                    {
                        "_example": True,
                        "region": "domestic",
                        "title": "Ignored Example",
                        "detail": "Template item",
                    },
                    {
                        "_example": False,
                        "region": "domestic",
                        "title": "一证通查核验回执",
                        "detail": "名下账号数核验完毕",
                        "source_name": "工信部一证通查",
                        "risk_level": "low",
                        "exposed_fields": ["phone"],
                        "observed_at": "2027-01-01",
                    },
                ],
                "google_results_about_you": [],
                "cn_public_records": [],
                "data_brokers": [],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    # Seed IMAP services so scan can highlight breach-domain intersections.
    store = AuditStore(data_dir / "gain_sb.db")
    snapshot_id = store.save_imap_services(
        "email=a***e@e***e.com",
        [
            RegisteredService(
                domain="breach.example.com",
                sample_sender="noreply@breach.example.com",
                first_seen="2024-01-01",
                last_seen="2026-01-01",
                email_count=3,
                matched_categories=["registration"],
                breach_hits=[],
            )
        ],
    )
    assert isinstance(snapshot_id, int)

    def _make_mock_handler(breach_name: str, breach_domain: str):
        def _handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "api.xposedornot.com":
                return httpx.Response(
                    200,
                    json={
                        "ExposedBreaches": {
                            "breaches_details": [
                                {
                                    "breach": breach_name,
                                    "domain": breach_domain,
                                    "xposed_date": "2025-05",
                                    "xposed_data": "Email addresses;Usernames",
                                    "password_risk": "unknown",
                                }
                            ]
                        }
                    },
                )
            if request.url.host == "cavalier.hudsonrock.com":
                return httpx.Response(200, json={"stealers": []})
            if request.url.host == "leakcheck.io":
                return httpx.Response(200, json={"success": False, "found": 0})
            return httpx.Response(404)

        return _handler

    # 2. First scan with --profile, --manual-receipts, --all-formats
    monkeypatch.setattr(
        cli_module,
        "_build_scan_engine",
        lambda settings: ScanEngine(
            settings=settings,
            transport=httpx.MockTransport(
                _make_mock_handler("FirstBreach", "breach.example.com")
            ),
        ),
    )
    scan1_out = out_dir / "run1.md"
    scan1_res = runner.invoke(
        cli_module.app,
        [
            "scan",
            "--profile",
            str(profile_path),
            "--manual-receipts",
            str(receipts_path),
            "--no-include-passive",
            "--all-formats",
            "--out",
            str(scan1_out),
        ],
    )
    assert scan1_res.exit_code == 0, scan1_res.output
    run1_json = scan1_out.with_suffix(".json")
    run1_html = scan1_out.with_suffix(".html")
    assert scan1_out.is_file()
    assert run1_json.is_file()
    assert run1_html.is_file()

    run1_md_text = scan1_out.read_text(encoding="utf-8")
    run1_html_text = run1_html.read_text(encoding="utf-8")
    assert "breach.example.com" in run1_md_text
    assert "FirstBreach" in run1_md_text
    assert "breach.example.com" in run1_html_text
    assert "FirstBreach" in run1_html_text

    run1_payload = json.loads(run1_json.read_text(encoding="utf-8"))
    run_id_1 = run1_payload["run_id"]
    run1_report = ScanReport.model_validate(run1_payload["report"])
    first_breach_finding = next(
        f for f in run1_report.findings if f.source_name == "FirstBreach"
    )
    manual_finding = next(
        f for f in run1_report.findings if f.module == "manual_receipt"
    )
    assert manual_finding.title == "一证通查核验回执"
    target_key = first_breach_finding.stable_key()

    # 3. Second scan with different breach for diff verification
    monkeypatch.setattr(
        cli_module,
        "_build_scan_engine",
        lambda settings: ScanEngine(
            settings=settings,
            transport=httpx.MockTransport(
                _make_mock_handler("SecondBreach", "other.example.org")
            ),
        ),
    )
    scan2_out = out_dir / "run2.md"
    scan2_res = runner.invoke(
        cli_module.app,
        [
            "scan",
            "--profile",
            str(profile_path),
            "--manual-receipts",
            str(receipts_path),
            "--no-include-passive",
            "--all-formats",
            "--out",
            str(scan2_out),
        ],
    )
    assert scan2_res.exit_code == 0, scan2_res.output
    run2_payload = json.loads(scan2_out.with_suffix(".json").read_text(encoding="utf-8"))
    run_id_2 = run2_payload["run_id"]
    assert run_id_1 != run_id_2

    # 4. history
    hist_res = runner.invoke(cli_module.app, ["history"])
    assert hist_res.exit_code == 0, hist_res.output
    assert run_id_1 in hist_res.stdout
    assert run_id_2 in hist_res.stdout

    # 5. mark
    mark_res = runner.invoke(
        cli_module.app,
        [
            "mark",
            target_key,
            "--status",
            "mitigated",
            "--note",
            "已修改密码并撤销旧会话",
        ],
    )
    assert mark_res.exit_code == 0, mark_res.output

    # 6. diff
    diff_res = runner.invoke(cli_module.app, ["diff", run_id_1, run_id_2])
    assert diff_res.exit_code == 0, diff_res.output
    assert "SecondBreach" in diff_res.stdout
    assert "FirstBreach" in diff_res.stdout

    # 7. report --format html reflects updated mark status
    reexported_html = out_dir / "run1_marked.html"
    report_res = runner.invoke(
        cli_module.app,
        [
            "report",
            run_id_1,
            "--format",
            "html",
            "--out",
            str(reexported_html),
        ],
    )
    assert report_res.exit_code == 0, report_res.output
    assert reexported_html.is_file()
    html_text = reexported_html.read_text(encoding="utf-8")
    assert target_key in html_text
    assert "mitigated" in html_text.lower() or "已缓解" in html_text or "已处理" in html_text
    assert "已修改密码并撤销旧会话" in html_text
    assert "linear-gradient" not in html_text.lower()
    assert "https://cdn." not in html_text.lower()
    assert "fonts.googleapis" not in html_text.lower()
