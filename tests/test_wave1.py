"""Wave 1 unit and CLI smoke tests for Gain-SB.

All test inputs strictly use fictional placeholder values.
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from gain_sb import __version__
from gain_sb.cli import app
from gain_sb.models import AuditTarget, ExposureRegion
from gain_sb.modules.dork_builder import build_passive_dorks
from gain_sb.modules.phone_meta import analyze_phone

REPO_ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()


def test_version_constant() -> None:
    assert __version__ == "0.3.0"


def test_gitignore_enforces_privacy_isolation() -> None:
    gitignore_lines = {
        line.strip()
        for line in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    required_entries = {
        "data/",
        "reports/",
        ".env",
        ".env.*",
        "*.local.json",
        "*.local.*",
        "*.db",
        "*.sqlite*",
        ".venv/",
        "gsb/",
    }
    assert required_entries.issubset(gitignore_lines)


def test_audit_target_trims_and_normalizes_blank_fields() -> None:
    target = AuditTarget(
        name="  测试用户  ",
        phone="  +8613800138000  ",
        email="  alice@example.com  ",
        username="   ",
        domain="  EXAMPLE.COM  ",
    )
    assert target.name == "测试用户"
    assert target.phone == "+8613800138000"
    assert target.email == "alice@example.com"
    assert target.username is None
    assert target.domain == "example.com"
    assert target.has_any_target() is True


@pytest.mark.parametrize(
    ("kwargs", "field"),
    [
        ({"email": "not-an-email"}, "email"),
        ({"phone": "abc-invalid"}, "phone"),
        ({"domain": "https://example.com/path"}, "domain"),
        ({"domain": "bad_domain"}, "domain"),
        ({"username": "bad\nuser"}, "username"),
    ],
)
def test_audit_target_rejects_invalid_formats(kwargs: dict[str, str], field: str) -> None:
    with pytest.raises(ValidationError) as exc_info:
        AuditTarget(**kwargs)
    assert any(err["loc"] == (field,) for err in exc_info.value.errors())


def test_audit_target_masked_summary_never_leaks_raw_values() -> None:
    target = AuditTarget(
        name="Alice",
        phone="13800138000",
        email="alice@example.com",
        username="demo_user",
        domain="example.com",
    )
    summary = target.masked_summary()
    for raw_value in ("Alice", "13800138000", "alice@example.com", "demo_user", "example.com"):
        assert raw_value not in summary
    assert "name=" in summary
    assert "phone=" in summary
    assert "email=" in summary
    assert "username=" in summary
    assert "domain=" in summary


def test_audit_target_empty_masked_summary() -> None:
    target = AuditTarget()
    assert target.has_any_target() is False
    assert target.masked_summary() == "(none)"


def test_analyze_phone_valid_china_numbers() -> None:
    for raw in ("13800138000", "+8613800138000"):
        findings = analyze_phone(raw, default_region="CN")
        assert len(findings) == 1
        finding = findings[0]
        assert finding.module == "phone_meta"
        assert finding.region == ExposureRegion.DOMESTIC
        assert finding.category == "phone_metadata"
        assert "+8613800138000" in finding.detail
        assert "+86" in finding.detail
        assert "CN" in finding.detail
        assert "MOBILE" in finding.detail
        assert finding.reference_url is None


def test_analyze_phone_valid_overseas_number() -> None:
    findings = analyze_phone("+16502530000")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.module == "phone_meta"
    assert finding.region == ExposureRegion.OVERSEAS
    assert finding.category == "phone_metadata"
    assert "+16502530000" in finding.detail
    assert "+1" in finding.detail
    assert "US" in finding.detail


@pytest.mark.parametrize("raw", ["not-a-phone", "+8610000000000"])
def test_analyze_phone_invalid_or_unparseable(raw: str) -> None:
    findings = analyze_phone(raw, default_region="CN")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.module == "phone_meta"
    assert finding.category == "phone_validation"
    assert finding.reference_url is None


def test_build_passive_dorks_empty_target_returns_empty_list() -> None:
    assert build_passive_dorks(AuditTarget()) == []


def test_build_passive_dorks_domestic_and_overseas_urls_encoded() -> None:
    target = AuditTarget(
        name="测试用户",
        email="alice@example.com",
        username="demo_user",
        domain="example.com",
    )
    findings = build_passive_dorks(target)
    assert findings

    domestic_urls = [
        f.reference_url for f in findings if f.region == ExposureRegion.DOMESTIC and f.reference_url
    ]
    overseas_urls = [
        f.reference_url for f in findings if f.region == ExposureRegion.OVERSEAS and f.reference_url
    ]
    assert domestic_urls
    assert overseas_urls

    # Domestic Baidu checks including PDF & DOC public document dorks
    assert any(url.startswith("https://www.baidu.com/s?wd=") for url in domestic_urls)
    assert any("filetype%3Apdf" in url for url in domestic_urls)
    assert any("filetype%3Adoc" in url for url in domestic_urls)
    assert any("%E6%B5%8B%E8%AF%95%E7%94%A8%E6%88%B7" in url for url in domestic_urls)

    # Overseas Google, Bing, GitHub code & commits checks
    assert any(url.startswith("https://www.google.com/search?q=") for url in overseas_urls)
    assert any(url.startswith("https://www.bing.com/search?q=") for url in overseas_urls)
    assert any(
        url.startswith("https://github.com/search?")
        and parse_qs(urlparse(url).query).get("type") == ["code"]
        for url in overseas_urls
    )
    assert any(
        url.startswith("https://github.com/search?")
        and parse_qs(urlparse(url).query).get("type") == ["commits"]
        for url in overseas_urls
    )

    # URL hygiene and percent encoding assertions
    for finding in findings:
        url = finding.reference_url
        assert url is not None
        assert url.startswith("https://")
        assert " " not in url
    assert any("%40" in url and "%22" in url for url in domestic_urls + overseas_urls)


def test_cli_info_command() -> None:
    result = runner.invoke(app, ["info"])
    assert result.exit_code == 0
    assert "0.3.0" in result.stdout
    assert "合规" in result.stdout


def test_cli_quick_check_renders_tables_and_writes_report(tmp_path: Path) -> None:
    report_path = tmp_path / "reports" / "wave1.md"
    result = runner.invoke(
        app,
        [
            "quick-check",
            "--phone",
            "+8613800138000",
            "--email",
            "test@example.com",
            "--username",
            "demo_user",
            "--out",
            str(report_path),
        ],
    )
    assert result.exit_code == 0
    assert "境内" in result.stdout
    assert "境外" in result.stdout
    assert report_path.exists()

    report_text = report_path.read_text(encoding="utf-8")
    summary_lines = [line for line in report_text.splitlines() if "脱敏目标" in line]
    assert len(summary_lines) == 1
    assert "13800138000" not in summary_lines[0]
    assert "test@example.com" not in summary_lines[0]
    assert "demo_user" not in summary_lines[0]
    assert "## 境内公开面" in report_text
    assert "## 境外公开面" in report_text


def test_cli_quick_check_requires_at_least_one_target() -> None:
    result = runner.invoke(app, ["quick-check"])
    assert result.exit_code != 0
