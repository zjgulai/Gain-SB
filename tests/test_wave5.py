"""Wave 5 offline deterministic tests for Gain-SB v1.1.0.

Covers phone variant expansion, name+phone recall upgrades across passive dorks
and search/breach collectors, proxy config/masking, doctor offline + --live
checks, interactive setup, scan --open HTML launch, and pivot hints.
All HTTP calls are mocked via httpx.MockTransport and all data is fictional.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import webbrowser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from typer.testing import CliRunner

import gain_sb.cli as cli_module
from gain_sb.collectors import (
    BochaSearchCollector,
    DeHashedCollector,
    SerpApiBaiduCollector,
    SerperSearchCollector,
)
from gain_sb.config import Settings, mask_proxy_url
from gain_sb.engine import ScanEngine
from gain_sb.models import AuditTarget, CollectorStatus, RiskLevel
from gain_sb.modules.doctor import probe_live_endpoints, run_offline_checks
from gain_sb.modules.dork_builder import build_passive_dorks
from gain_sb.modules.phone_variants import expand_phone_variants

runner = CliRunner()


def _run_collector(
    collector: Any,
    target: AuditTarget,
    handler: Any,
    settings: Settings,
) -> Any:
    async def _go() -> Any:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            timeout=settings.timeout,
        ) as client:
            return await collector.run(target, client, settings)

    return asyncio.run(_go())


# ---------------------------------------------------------------------------
# Phone variant expansion tests
# ---------------------------------------------------------------------------


def test_expand_phone_variants_cn_mobile_with_and_without_prefix() -> None:
    for raw in ("+8613800138000", "13800138000"):
        variants = expand_phone_variants(raw, default_region="CN")
        assert variants.e164 == "+8613800138000"
        assert variants.e164_digits == "8613800138000"
        assert variants.national_digits == "13800138000"
        assert variants.hyphen_format == "138-0013-8000"
        assert variants.space_format == "138 0013 8000"
        assert variants.is_cn_mobile is True


def test_expand_phone_variants_overseas_and_invalid_fallback() -> None:
    uk = expand_phone_variants("+447700900123")
    assert uk.e164 == "+447700900123"
    assert uk.e164_digits == "447700900123"
    assert uk.is_cn_mobile is False
    assert "7700" in uk.national_digits
    assert uk.hyphen_format
    assert uk.space_format

    bad = expand_phone_variants("  not a phone  ")
    assert bad.e164 == "notaphone"
    assert bad.e164_digits == "notaphone"
    assert bad.national_digits == "notaphone"
    assert bad.hyphen_format == "notaphone"
    assert bad.space_format == "notaphone"
    assert bad.is_cn_mobile is False


# ---------------------------------------------------------------------------
# Name + Phone recall upgrades across 5 modules
# ---------------------------------------------------------------------------


def test_dork_builder_name_plus_phone_variants_and_official_links() -> None:
    target = AuditTarget(name="测试用户", phone="+8613800138000")
    findings = build_passive_dorks(target)
    assert findings

    decoded_queries: list[str] = []
    urls: list[str] = []
    for finding in findings:
        assert finding.reference_url is not None
        assert finding.reference_url.startswith("https://")
        assert " " not in finding.reference_url
        urls.append(finding.reference_url)
        params = parse_qs(urlparse(finding.reference_url).query)
        for key in ("wd", "q"):
            decoded_queries.extend(params.get(key, []))

    joined = "\n".join(decoded_queries)
    assert "13800138000" in joined
    assert "138-0013-8000" in joined
    assert "+8613800138000" in joined
    assert "filetype:xls" in joined and "filetype:xlsx" in joined

    assert "https://myactivity.google.com/results-about-you" in urls
    assert "https://www.gsxt.gov.cn/" in urls
    info_entries = {
        f.reference_url: f for f in findings if f.risk_level == RiskLevel.INFO
    }
    assert "https://myactivity.google.com/results-about-you" in info_entries
    assert "https://www.gsxt.gov.cn/" in info_entries
    assert "一证通查" in info_entries["https://www.gsxt.gov.cn/"].detail


def test_search_collectors_use_phone_variants_and_cap_at_four() -> None:
    target = AuditTarget(name="测试用户", phone="+8613800138000")

    # Serper (Google overseas)
    serper_queries: list[str] = []

    def serper_handler(request: httpx.Request) -> httpx.Response:
        serper_queries.append(json.loads(request.content.decode("utf-8"))["q"])
        return httpx.Response(200, json={"organic": []})

    res_serper = _run_collector(
        SerperSearchCollector(),
        target,
        serper_handler,
        Settings.load(env_file=None, environ={"SERPER_API_KEY": "serper_demo_1111"}),
    )
    assert res_serper.status == CollectorStatus.NO_FINDINGS
    assert 1 <= len(serper_queries) <= 4
    serper_joined = "\n".join(serper_queries)
    assert "13800138000" in serper_joined
    assert "138-0013-8000" in serper_joined
    assert "filetype:pdf" in serper_joined

    # SerpApi (Baidu domestic)
    serpapi_queries: list[str] = []

    def serpapi_handler(request: httpx.Request) -> httpx.Response:
        params = parse_qs(request.url.query.decode("utf-8"))
        serpapi_queries.append(params["q"][0])
        return httpx.Response(200, json={"organic_results": []})

    res_serpapi = _run_collector(
        SerpApiBaiduCollector(),
        target,
        serpapi_handler,
        Settings.load(env_file=None, environ={"SERPAPI_API_KEY": "serpapi_demo_2222"}),
    )
    assert res_serpapi.status == CollectorStatus.NO_FINDINGS
    assert 1 <= len(serpapi_queries) <= 4
    serpapi_joined = "\n".join(serpapi_queries)
    assert "13800138000" in serpapi_joined
    assert "138-0013-8000" in serpapi_joined
    assert "公示" in serpapi_joined

    # Bocha (Chinese web domestic)
    bocha_queries: list[str] = []

    def bocha_handler(request: httpx.Request) -> httpx.Response:
        bocha_queries.append(json.loads(request.content.decode("utf-8"))["query"])
        return httpx.Response(200, json={"data": {"webPages": {"value": []}}})

    res_bocha = _run_collector(
        BochaSearchCollector(),
        target,
        bocha_handler,
        Settings.load(env_file=None, environ={"BOCHA_API_KEY": "bocha_demo_3333"}),
    )
    assert res_bocha.status == CollectorStatus.NO_FINDINGS
    assert 1 <= len(bocha_queries) <= 4
    bocha_joined = "\n".join(bocha_queries)
    assert "13800138000" in bocha_joined
    assert "138-0013-8000" in bocha_joined
    assert "公示" in bocha_joined


def test_dehashed_expands_phone_variants_and_caps_at_three() -> None:
    target = AuditTarget(name="测试用户", phone="+8613800138000")
    seen_queries: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_queries.append(json.loads(request.content.decode("utf-8"))["query"])
        return httpx.Response(200, json={"entries": []})

    res = _run_collector(
        DeHashedCollector(),
        target,
        handler,
        Settings.load(env_file=None, environ={"DEHASHED_API_KEY": "dh_demo_4444"}),
    )
    assert res.status == CollectorStatus.NO_FINDINGS
    assert 1 <= len(seen_queries) <= 3
    joined = "\n".join(seen_queries)
    assert 'phone:"13800138000"' in joined
    assert 'phone:"8613800138000"' in joined


# ---------------------------------------------------------------------------
# Proxy configuration & masking tests
# ---------------------------------------------------------------------------


def test_proxy_settings_and_mask_proxy_url() -> None:
    settings = Settings.load(
        env_file=None,
        environ={"GAIN_SB_PROXY": "http://demo_u:SuperSecretPw!@127.0.0.1:7890"},
    )
    assert settings.gain_sb_proxy == "http://demo_u:SuperSecretPw!@127.0.0.1:7890"

    assert mask_proxy_url(None) == "Not Set"
    assert mask_proxy_url("   ") == "Not Set"
    assert mask_proxy_url("http://127.0.0.1:7890") == "http://127.0.0.1:7890"
    masked = mask_proxy_url("http://demo_u:SuperSecretPw!@127.0.0.1:7890")
    assert masked == "http://****@127.0.0.1:7890"
    assert "demo_u" not in masked
    assert "SuperSecretPw!" not in masked


# ---------------------------------------------------------------------------
# Doctor offline & --live tests
# ---------------------------------------------------------------------------


def test_doctor_offline_and_live_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "profile.local.json").write_text("{}", encoding="utf-8")
    (tmp_path / ".env").write_text("GITHUB_TOKEN=ghp_demo_1234\n", encoding="utf-8")

    settings = Settings.load(
        env_file=tmp_path / ".env",
        environ={"GAIN_SB_PROXY": "http://demo_u:pw123@127.0.0.1:7890"},
    )
    report = run_offline_checks(settings, data_dir=data_dir)
    assert report.version == "1.1.0"
    assert report.configured_key_count == 1
    assert report.proxy_masked == "http://****@127.0.0.1:7890"
    assert "pw123" not in json.dumps(report.model_dump(), ensure_ascii=False)

    probed_urls: list[str] = []

    def mock_probe(request: httpx.Request) -> httpx.Response:
        probed_urls.append(f"{request.url.scheme}://{request.url.host}")
        return httpx.Response(200)

    live_results = asyncio.run(
        probe_live_endpoints(settings, transport=httpx.MockTransport(mock_probe))
    )
    assert len(live_results) == 5
    assert set(probed_urls) == {
        "https://www.baidu.com",
        "https://api.bochaai.com",
        "https://api.xposedornot.com",
        "https://api.github.com",
        "https://rdap.org",
    }
    assert all(item.status_code == 200 and item.latency_ms >= 0 for item in live_results)

    # CLI offline doctor
    monkeypatch.setattr(cli_module, "_load_settings", lambda: settings)
    monkeypatch.setenv("GAIN_SB_DATA_DIR", str(data_dir))
    offline_cli = runner.invoke(cli_module.app, ["doctor"])
    assert offline_cli.exit_code == 0, offline_cli.output
    assert "1.1.0" in offline_cli.stdout
    assert "http://****@127.0.0.1:7890" in offline_cli.stdout
    assert "pw123" not in offline_cli.stdout
    assert "maigret" in offline_cli.stdout

    # CLI --live doctor
    monkeypatch.setattr(
        cli_module,
        "_get_doctor_transport",
        lambda: httpx.MockTransport(mock_probe),
    )
    live_cli = runner.invoke(cli_module.app, ["doctor", "--live"])
    assert live_cli.exit_code == 0, live_cli.output
    assert "www.baidu.com" in live_cli.stdout
    assert "api.xposedornot.com" in live_cli.stdout


# ---------------------------------------------------------------------------
# CLI setup, scan --all-formats --open, and Pivot Hints tests
# ---------------------------------------------------------------------------


def test_cli_setup_writes_env_and_local_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env.example").write_text("GAIN_SB_PROXY=\n", encoding="utf-8")
    data_dir = tmp_path / "data"

    result = runner.invoke(
        cli_module.app,
        ["setup", "--data-dir", str(data_dir)],
        input="y\n测试用户\n+8613800138000\n\n\n\n\n",
    )
    assert result.exit_code == 0, result.output
    assert (tmp_path / ".env").is_file()
    profile_file = data_dir / "profile.local.json"
    receipts_file = data_dir / "manual_receipts.local.json"
    assert profile_file.is_file()
    assert receipts_file.is_file()

    profile_data = json.loads(profile_file.read_text(encoding="utf-8"))
    assert profile_data["name"] == "测试用户"
    assert profile_data["phone"] == "+8613800138000"
    assert profile_data["email"] == ""
    assert "gain-sb scan --profile" in result.stdout
    assert "--all-formats --open" in result.stdout


def test_cli_scan_open_flag_and_pivot_hints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profile_path = tmp_path / "profile.local.json"
    profile_path.write_text(
        json.dumps({"name": "测试用户", "phone": "+8613800138000"}, ensure_ascii=False),
        encoding="utf-8",
    )

    opened_urls: list[str] = []
    monkeypatch.setattr(webbrowser, "open", lambda url: opened_urls.append(url) or True)
    monkeypatch.setattr(
        cli_module,
        "_load_settings",
        lambda: Settings.load(env_file=None, environ={}),
    )
    monkeypatch.setattr(
        cli_module,
        "_build_scan_engine",
        lambda settings: ScanEngine(
            settings=settings,
            transport=httpx.MockTransport(lambda req: httpx.Response(404)),
        ),
    )

    out_path = tmp_path / "out" / "run.md"
    result = runner.invoke(
        cli_module.app,
        [
            "scan",
            "--profile",
            str(profile_path),
            "--no-include-passive",
            "--all-formats",
            "--open",
            "--out",
            str(out_path),
        ],
    )
    assert result.exit_code == 0, result.output
    assert len(opened_urls) == 1
    assert opened_urls[0].startswith("file://")
    assert opened_urls[0].endswith(".html")
    assert "imap-audit" in result.stdout
    assert "跳过" in result.stdout or "skipped" in result.stdout.lower()
