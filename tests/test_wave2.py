"""Wave 2 offline deterministic unit and CLI tests for Gain-SB.

All HTTP requests are served via httpx.MockTransport; zero real outbound traffic.
All identifiers and tokens are strictly fictional placeholders.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from typer.testing import CliRunner

import gain_sb.cli as cli_module
from gain_sb.collectors import (
    BaseCollector,
    BochaSearchCollector,
    GitHubFootprintCollector,
    HIBPCollector,
    HudsonRockCollector,
    IdentityProfilesCollector,
    LeakCheckPublicCollector,
    SerpApiBaiduCollector,
    SerperSearchCollector,
    XposedOrNotCollector,
    build_default_collectors,
)
from gain_sb.collectors.hibp import check_password_pwned
from gain_sb.config import Settings, mask_secret
from gain_sb.engine import ScanEngine
from gain_sb.models import (
    AuditTarget,
    CollectorStatus,
    ExposureFinding,
    ExposureRegion,
    RiskLevel,
)

runner = CliRunner()


def _make_client(
    handler: Any, *, timeout: float = 5.0
) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        timeout=timeout,
    )


def _run_collector(
    collector: BaseCollector,
    target: AuditTarget,
    handler: Any,
    settings: Settings | None = None,
) -> Any:
    cfg = settings or Settings.load(env_file=None, environ={})

    async def _go() -> Any:
        async with _make_client(handler, timeout=cfg.timeout) as client:
            return await collector.run(target, client, cfg)

    return asyncio.run(_go())


# ---------------------------------------------------------------------------
# Config & masking tests
# ---------------------------------------------------------------------------


def test_mask_secret_behavior() -> None:
    assert mask_secret(None) == "Not Set"
    assert mask_secret("   ") == "Not Set"
    assert mask_secret("abcd") == "Configured (****)"
    masked = mask_secret("sk_live_1234567890abcd")
    assert masked == "Configured (****abcd)"
    assert "sk_live_1234567890abcd" not in masked


def test_settings_loads_dotenv_and_env_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "GITHUB_TOKEN=ghp_dotenv_1111",
                "HIBP_API_KEY=hibp_dotenv_2222",
                "SERPER_API_KEY=serper_dotenv_3333",
                "GAIN_SB_TIMEOUT=22.5",
                "GAIN_SB_CONCURRENCY=4",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HIBP_API_KEY", "hibp_env_9999")
    monkeypatch.setenv("GAIN_SB_CONCURRENCY", "9")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("SERPAPI_API_KEY", raising=False)
    monkeypatch.delenv("BOCHA_API_KEY", raising=False)

    settings = Settings()
    assert settings.github_token == "ghp_dotenv_1111"
    assert settings.hibp_api_key == "hibp_env_9999"
    assert settings.serper_api_key == "serper_dotenv_3333"
    assert settings.serpapi_api_key is None
    assert settings.bocha_api_key is None
    assert settings.timeout == pytest.approx(22.5)
    assert settings.concurrency == 9

    explicit = Settings.load(
        env_file=env_file,
        environ={"BOCHA_API_KEY": "bocha_explicit_4444", "GAIN_SB_TIMEOUT": "8.0"},
    )
    assert explicit.bocha_api_key == "bocha_explicit_4444"
    assert explicit.timeout == pytest.approx(8.0)
    assert explicit.github_token == "ghp_dotenv_1111"


# ---------------------------------------------------------------------------
# Positive collector tests (all 9 collectors)
# ---------------------------------------------------------------------------


def test_xposedornot_positive_and_not_found() -> None:
    target = AuditTarget(email="alice@example.com")
    collector = XposedOrNotCollector()

    def hit_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.xposedornot.com"
        assert request.url.path == "/v1/breach-analytics"
        assert request.url.params["email"] == "alice@example.com"
        return httpx.Response(
            200,
            json={
                "ExposedBreaches": {
                    "breaches_details": [
                        {
                            "breach": "ExampleBreach",
                            "domain": "breach.example.com",
                            "xposed_date": "2024-06",
                            "xposed_data": "Email addresses;Usernames;Passwords",
                            "password_risk": "easytocrack",
                        }
                    ]
                }
            },
        )

    result = _run_collector(collector, target, hit_handler)
    assert result.status == CollectorStatus.OK
    assert result.region == ExposureRegion.OVERSEAS
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.source_name == "ExampleBreach"
    assert finding.observed_at == "2024-06"
    assert "Email addresses" in finding.exposed_fields
    assert finding.reference_url is not None and "xposedornot.com" in finding.reference_url
    assert finding.risk_level == RiskLevel.HIGH

    not_found_body = _run_collector(
        collector,
        target,
        lambda req: httpx.Response(200, json={"Error": "Not found"}),
    )
    assert not_found_body.status == CollectorStatus.NO_FINDINGS
    assert not_found_body.findings == []

    not_found_404 = _run_collector(
        collector, target, lambda req: httpx.Response(404)
    )
    assert not_found_404.status == CollectorStatus.NO_FINDINGS
    assert not_found_404.findings == []


def test_hudsonrock_positive_email_and_username() -> None:
    target = AuditTarget(email="alice@example.com", username="demo_user")
    collector = HudsonRockCollector()

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "cavalier.hudsonrock.com"
        if request.url.path.endswith("search-by-email"):
            return httpx.Response(
                200,
                json={
                    "stealers": [
                        {
                            "date_compromised": "2025-01-12T10:00:00.000Z",
                            "operating_system": "Windows 11",
                            "computer_name": "DEMO-PC",
                            "stealer_family": "DemoStealer",
                            "antiviruses": ["DemoAV"],
                        }
                    ]
                },
            )
        if request.url.path.endswith("search-by-username"):
            return httpx.Response(200, json={"stealers": []})
        return httpx.Response(404)

    result = _run_collector(collector, target, handler)
    assert result.status == CollectorStatus.OK
    assert result.region == ExposureRegion.OVERSEAS
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.risk_level == RiskLevel.HIGH
    assert finding.source_name == "Hudson Rock Cavalier"
    assert finding.observed_at == "2025-01-12T10:00:00.000Z"
    assert "Windows 11" in finding.detail
    assert "email" in finding.exposed_fields
    assert finding.reference_url is not None and "hudsonrock.com" in finding.reference_url


def test_leakcheck_public_positive() -> None:
    target = AuditTarget(email="alice@example.com")
    collector = LeakCheckPublicCollector()

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "leakcheck.io"
        assert request.url.path == "/api/public"
        assert request.url.params["check"] == "alice@example.com"
        return httpx.Response(
            200,
            json={
                "success": True,
                "found": 2,
                "fields": ["email", "username", "phone"],
                "sources": [
                    {"name": "DemoForum", "date": "2023-08"},
                    {"name": "SampleShop", "date": "2024-02"},
                ],
            },
        )

    result = _run_collector(collector, target, handler)
    assert result.status == CollectorStatus.OK
    assert result.region == ExposureRegion.GLOBAL
    assert len(result.findings) == 2
    assert {f.source_name for f in result.findings} == {"DemoForum", "SampleShop"}
    assert {f.observed_at for f in result.findings} == {"2023-08", "2024-02"}
    assert result.findings[0].exposed_fields == ["email", "username", "phone"]
    assert all(f.reference_url and "leakcheck.io" in f.reference_url for f in result.findings)


def test_hibp_collector_headers_positive_and_404() -> None:
    target = AuditTarget(email="alice@example.com")
    collector = HIBPCollector()
    settings = Settings.load(env_file=None, environ={"HIBP_API_KEY": "hibp_test_key_9988"})

    def hit_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "haveibeenpwned.com"
        assert request.headers["hibp-api-key"] == "hibp_test_key_9988"
        assert request.headers["user-agent"] == "Gain-SB/1.1.0"
        assert request.url.params["truncateResponse"] == "false"
        return httpx.Response(
            200,
            json=[
                {
                    "Name": "ExampleService",
                    "Domain": "service.example.com",
                    "BreachDate": "2024-11-05",
                    "DataClasses": ["Email addresses", "Passwords", "Phone numbers"],
                }
            ],
        )

    result = _run_collector(collector, target, hit_handler, settings=settings)
    assert result.status == CollectorStatus.OK
    assert result.region == ExposureRegion.OVERSEAS
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.source_name == "ExampleService"
    assert finding.observed_at == "2024-11-05"
    assert "Phone numbers" in finding.exposed_fields
    assert finding.reference_url is not None and "haveibeenpwned.com" in finding.reference_url
    assert finding.risk_level == RiskLevel.HIGH

    miss_result = _run_collector(
        collector, target, lambda req: httpx.Response(404), settings=settings
    )
    assert miss_result.status == CollectorStatus.NO_FINDINGS
    assert miss_result.findings == []


def test_github_footprint_filters_noreply_and_flags_real_commit_email() -> None:
    target = AuditTarget(username="demo_user")
    collector = GitHubFootprintCollector()
    settings = Settings.load(env_file=None, environ={"GITHUB_TOKEN": "ghp_demo_1234"})

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.github.com"
        assert request.headers.get("authorization") == "Bearer ghp_demo_1234"
        if request.url.path == "/users/demo_user":
            return httpx.Response(
                200,
                json={
                    "login": "demo_user",
                    "name": "Demo User",
                    "email": None,
                    "blog": "https://example.com",
                    "company": "Example Corp",
                    "location": "Shanghai",
                    "html_url": "https://github.com/demo_user",
                },
            )
        if request.url.path == "/users/demo_user/events/public":
            assert request.url.params["per_page"] == "30"
            return httpx.Response(
                200,
                json=[
                    {
                        "type": "PushEvent",
                        "created_at": "2026-10-01T12:00:00Z",
                        "repo": {"name": "demo_user/demo-repo"},
                        "payload": {
                            "commits": [
                                {
                                    "sha": "1111111",
                                    "author": {
                                        "email": "12345+demo_user@users.noreply.github.com"
                                    },
                                },
                                {
                                    "sha": "2222222",
                                    "author": {"email": "noreply@github.com"},
                                },
                                {
                                    "sha": "3333333",
                                    "author": {"email": "alice@example.com"},
                                },
                            ]
                        },
                    }
                ],
            )
        return httpx.Response(404)

    result = _run_collector(collector, target, handler, settings=settings)
    assert result.status == CollectorStatus.OK
    assert result.region == ExposureRegion.OVERSEAS

    commit_findings = [
        f for f in result.findings if "commit_email" in f.exposed_fields
    ]
    assert len(commit_findings) == 1
    cf = commit_findings[0]
    assert cf.risk_level == RiskLevel.HIGH
    assert "alice@example.com" in cf.detail
    assert "noreply" not in cf.detail.lower()
    assert cf.reference_url == "https://github.com/demo_user/demo-repo"
    assert cf.observed_at == "2026-10-01T12:00:00Z"

    profile_findings = [
        f for f in result.findings if f.category == "public_profile"
    ]
    assert len(profile_findings) == 1
    assert "name" in profile_findings[0].exposed_fields
    assert "blog" in profile_findings[0].exposed_fields


def test_identity_profiles_aggregates_gravatar_keybase_openpgp() -> None:
    target = AuditTarget(email="  Alice@Example.com ", username="demo_user")
    collector = IdentityProfilesCollector()
    expected_sha256 = hashlib.sha256(b"alice@example.com").hexdigest()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "gravatar.com":
            assert request.url.path == f"/{expected_sha256}.json"
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "displayName": "Demo Alice",
                            "aboutMe": "Security enthusiast",
                            "profileUrl": "https://gravatar.com/demoalice",
                        }
                    ]
                },
            )
        if request.url.host == "keybase.io":
            assert request.url.params["usernames"] == "demo_user"
            return httpx.Response(
                200,
                json={
                    "them": [
                        {
                            "basics": {"username": "demo_user"},
                            "proofs_summary": {
                                "all": [
                                    {
                                        "proof_type": "github",
                                        "nametag": "demo_user",
                                        "service_url": "https://gist.github.com/demo_user/123",
                                    }
                                ]
                            },
                        }
                    ]
                },
            )
        if request.url.host == "keys.openpgp.org":
            return httpx.Response(
                200,
                text="-----BEGIN PGP PUBLIC KEY BLOCK-----\nDEMO\n-----END PGP PUBLIC KEY BLOCK-----\n",
            )
        return httpx.Response(404)

    result = _run_collector(collector, target, handler)
    assert result.status == CollectorStatus.OK
    sources = {f.source_name for f in result.findings}
    assert sources == {"Gravatar", "Keybase", "OpenPGP Keyserver"}
    for finding in result.findings:
        assert finding.reference_url and finding.reference_url.startswith("https://")
        assert finding.exposed_fields


def test_identity_profiles_all_404_returns_no_findings() -> None:
    target = AuditTarget(email="alice@example.com", username="demo_user")
    result = _run_collector(
        IdentityProfilesCollector(),
        target,
        lambda req: httpx.Response(404),
    )
    assert result.status == CollectorStatus.NO_FINDINGS
    assert result.findings == []


def test_search_serper_caps_queries_and_parses_results() -> None:
    target = AuditTarget(
        name="测试用户",
        phone="+8613800138000",
        email="alice@example.com",
        username="demo_user",
        domain="example.com",
    )
    collector = SerperSearchCollector()
    settings = Settings.load(env_file=None, environ={"SERPER_API_KEY": "serper_key_5678"})
    seen_queries: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "google.serper.dev"
        assert request.method == "POST"
        assert request.headers["x-api-key"] == "serper_key_5678"
        body = json.loads(request.content.decode("utf-8"))
        seen_queries.append(body["q"])
        return httpx.Response(
            200,
            json={
                "organic": [
                    {
                        "title": "Public Demo Listing",
                        "link": "https://example.org/demo-profile",
                        "snippet": "Sample profile mention for demo_user",
                        "date": "2026-03-01",
                    }
                ]
            },
        )

    result = _run_collector(collector, target, handler, settings=settings)
    assert result.status == CollectorStatus.OK
    assert result.region == ExposureRegion.OVERSEAS
    assert 1 <= len(seen_queries) <= 4
    assert len(result.findings) == len(seen_queries)
    finding = result.findings[0]
    assert finding.source_name == "Google (Serper)"
    assert finding.reference_url == "https://example.org/demo-profile"
    assert finding.observed_at == "2026-03-01"
    assert finding.exposed_fields


def test_search_serpapi_baidu_caps_queries_and_parses_results() -> None:
    target = AuditTarget(
        name="测试用户",
        phone="+8613800138000",
        email="alice@example.com",
        username="demo_user",
    )
    collector = SerpApiBaiduCollector()
    settings = Settings.load(env_file=None, environ={"SERPAPI_API_KEY": "serpapi_key_4321"})
    seen_queries: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "serpapi.com"
        assert request.url.path == "/search.json"
        params = parse_qs(request.url.query.decode("utf-8"))
        assert params["engine"] == ["baidu"]
        assert params["api_key"] == ["serpapi_key_4321"]
        seen_queries.append(params["q"][0])
        return httpx.Response(
            200,
            json={
                "organic_results": [
                    {
                        "title": "百度示例结果",
                        "link": "https://example.cn/doc/demo.pdf",
                        "snippet": "公开文档包含测试标识",
                    }
                ]
            },
        )

    result = _run_collector(collector, target, handler, settings=settings)
    assert result.status == CollectorStatus.OK
    assert result.region == ExposureRegion.DOMESTIC
    assert 1 <= len(seen_queries) <= 4
    assert result.findings[0].source_name == "Baidu (SerpApi)"
    assert result.findings[0].reference_url == "https://example.cn/doc/demo.pdf"


def test_search_bocha_posts_bearer_and_parses_results() -> None:
    target = AuditTarget(
        name="测试用户",
        phone="+8613800138000",
        email="alice@example.com",
        username="demo_user",
    )
    collector = BochaSearchCollector()
    settings = Settings.load(env_file=None, environ={"BOCHA_API_KEY": "bocha_key_8765"})
    seen_queries: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.bochaai.com"
        assert request.url.path == "/v1/web-search"
        assert request.method == "POST"
        assert request.headers["authorization"] == "Bearer bocha_key_8765"
        body = json.loads(request.content.decode("utf-8"))
        assert body["count"] == 10
        seen_queries.append(body["query"])
        return httpx.Response(
            200,
            json={
                "data": {
                    "webPages": {
                        "value": [
                            {
                                "name": "博查示例网页",
                                "siteName": "示例站点",
                                "snippet": "中文网页公开提及",
                                "url": "https://example.cn/page/1",
                                "dateLastCrawled": "2026-08-15",
                            }
                        ]
                    }
                }
            },
        )

    result = _run_collector(collector, target, handler, settings=settings)
    assert result.status == CollectorStatus.OK
    assert result.region == ExposureRegion.DOMESTIC
    assert 1 <= len(seen_queries) <= 4
    finding = result.findings[0]
    assert finding.source_name == "示例站点"
    assert finding.reference_url == "https://example.cn/page/1"
    assert finding.observed_at == "2026-08-15"


# ---------------------------------------------------------------------------
# Skip, rate-limit, timeout, and error resilience tests
# ---------------------------------------------------------------------------


def test_skip_missing_key_and_missing_input_make_zero_requests() -> None:
    calls = 0

    def fail_if_called(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(500)

    # Missing input
    res_input = _run_collector(
        XposedOrNotCollector(),
        AuditTarget(username="demo_user"),
        fail_if_called,
    )
    assert res_input.status == CollectorStatus.SKIPPED_MISSING_INPUT

    # Missing API key
    res_key = _run_collector(
        HIBPCollector(),
        AuditTarget(email="alice@example.com"),
        fail_if_called,
    )
    assert res_key.status == CollectorStatus.SKIPPED_MISSING_KEY
    assert calls == 0


def test_rate_limit_500_and_timeout_statuses() -> None:
    target = AuditTarget(email="alice@example.com")
    collector = XposedOrNotCollector()

    res_429 = _run_collector(
        collector, target, lambda req: httpx.Response(429)
    )
    assert res_429.status == CollectorStatus.RATE_LIMITED

    res_500 = _run_collector(
        collector, target, lambda req: httpx.Response(500, text="server error")
    )
    assert res_500.status == CollectorStatus.ERROR

    def raise_timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    res_timeout = _run_collector(collector, target, raise_timeout)
    assert res_timeout.status == CollectorStatus.ERROR


# ---------------------------------------------------------------------------
# HIBP k-Anonymity password check tests
# ---------------------------------------------------------------------------


def test_check_password_pwned_k_anonymity_privacy_and_counts() -> None:
    sample_password = "DemoPassword!2027"
    full_sha1 = hashlib.sha1(sample_password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = full_sha1[:5], full_sha1[5:]

    def hit_handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == f"https://api.pwnedpasswords.com/range/{prefix}"
        assert sample_password not in str(request.url)
        assert full_sha1 not in str(request.url)
        assert all(sample_password not in v and full_sha1 not in v for v in request.headers.values())
        body = f"00000000000000000000000000000000000:12\r\n{suffix}:42\r\n"
        return httpx.Response(200, text=body)

    async def _run(handler: Any) -> int:
        async with _make_client(handler) as client:
            return await check_password_pwned(sample_password, client)

    assert asyncio.run(_run(hit_handler)) == 42
    assert asyncio.run(
        _run(lambda req: httpx.Response(200, text="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:9\n"))
    ) == 0
    assert asyncio.run(
        _run(lambda req: httpx.Response(200, text=f"{suffix}:0\n"))
    ) == 0


# ---------------------------------------------------------------------------
# ScanEngine concurrency, filtering, deduplication, and risk sorting
# ---------------------------------------------------------------------------


class _FakeCollector(BaseCollector):
    def __init__(
        self,
        name: str,
        region: ExposureRegion,
        findings: list[ExposureFinding] | None = None,
        error: Exception | None = None,
    ) -> None:
        self.name = name
        self.display_name = name
        self.region = region
        self.required_any_inputs = ("email",)
        self.required_env_vars = ()
        self._findings = findings or []
        self._error = error

    async def _collect(
        self, target: AuditTarget, client: httpx.AsyncClient, settings: Settings
    ) -> list[ExposureFinding]:
        await asyncio.sleep(0.01)
        if self._error is not None:
            raise self._error
        return list(self._findings)


def test_scan_engine_filters_isolates_errors_dedups_and_sorts() -> None:
    dup_low = ExposureFinding(
        module="a",
        region=ExposureRegion.OVERSEAS,
        category="breach",
        title="Same Title",
        detail="d1",
        source_name="SourceX",
        reference_url="https://example.com/1",
        exposed_fields=["email"],
        risk_level=RiskLevel.LOW,
    )
    dup_high = ExposureFinding(
        module="b",
        region=ExposureRegion.OVERSEAS,
        category="breach",
        title="Same Title",
        detail="d2",
        source_name="SourceX",
        reference_url="https://example.com/1",
        exposed_fields=["password"],
        risk_level=RiskLevel.HIGH,
    )
    mid_finding = ExposureFinding(
        module="b",
        region=ExposureRegion.DOMESTIC,
        category="search",
        title="Mid",
        detail="m",
        source_name="SourceM",
        reference_url="https://example.cn/m",
        risk_level=RiskLevel.MEDIUM,
    )
    info_finding = ExposureFinding(
        module="a",
        region=ExposureRegion.GLOBAL,
        category="meta",
        title="Info",
        detail="i",
        source_name="SourceI",
        reference_url=None,
        risk_level=RiskLevel.INFO,
    )

    collectors = [
        _FakeCollector("c_a", ExposureRegion.OVERSEAS, [info_finding, dup_low]),
        _FakeCollector("c_b", ExposureRegion.DOMESTIC, [mid_finding, dup_high]),
        _FakeCollector("c_fail", ExposureRegion.OVERSEAS, error=RuntimeError("boom")),
        _FakeCollector("c_skip", ExposureRegion.OVERSEAS, [mid_finding]),
    ]
    engine = ScanEngine(
        settings=Settings.load(env_file=None, environ={"GAIN_SB_CONCURRENCY": "4"}),
        collectors=collectors,
    )
    report = asyncio.run(
        engine.scan(
            AuditTarget(email="alice@example.com"),
            exclude=["c_skip"],
        )
    )

    statuses = {r.collector_name: r.status for r in report.results}
    assert statuses == {
        "c_a": CollectorStatus.OK,
        "c_b": CollectorStatus.OK,
        "c_fail": CollectorStatus.ERROR,
    }
    assert [f.risk_level for f in report.findings] == [
        RiskLevel.HIGH,
        RiskLevel.MEDIUM,
        RiskLevel.INFO,
    ]
    assert set(report.findings[0].exposed_fields) == {"email", "password"}

    only_report = asyncio.run(
        engine.scan(AuditTarget(email="alice@example.com"), only=["c_a"])
    )
    assert [r.collector_name for r in only_report.results] == ["c_a"]


# ---------------------------------------------------------------------------
# CLI Wave 2 tests: config-check, scan, check-password
# ---------------------------------------------------------------------------


def test_cli_config_check_masks_keys_and_lists_all_collectors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_value = "hibp_super_secret_9988"
    monkeypatch.setattr(
        cli_module,
        "_load_settings",
        lambda: Settings.load(env_file=None, environ={"HIBP_API_KEY": secret_value}),
    )
    result = runner.invoke(cli_module.app, ["config-check"])
    assert result.exit_code == 0
    for collector in build_default_collectors():
        assert collector.name in result.stdout
    assert "Configured (****9988)" in result.stdout
    assert "Not Set" in result.stdout
    assert secret_value not in result.stdout


def test_cli_scan_outputs_tables_and_exports_markdown_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def mock_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.xposedornot.com":
            return httpx.Response(
                200,
                json={
                    "ExposedBreaches": {
                        "breaches_details": [
                            {
                                "breach": "CliBreach",
                                "domain": "clibrech.example.com",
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
        if request.url.host == "api.github.com":
            return httpx.Response(404)
        return httpx.Response(404)

    monkeypatch.setattr(
        cli_module,
        "_load_settings",
        lambda: Settings.load(env_file=None, environ={}),
    )
    monkeypatch.setattr(
        cli_module,
        "_build_scan_engine",
        lambda settings: ScanEngine(
            settings=settings, transport=httpx.MockTransport(mock_handler)
        ),
    )

    out_path = tmp_path / "scan.md"
    result = runner.invoke(
        cli_module.app,
        [
            "scan",
            "--email",
            "alice@example.com",
            "--username",
            "demo_user",
            "--out",
            str(out_path),
        ],
    )
    assert result.exit_code == 0
    assert "xposedornot" in result.stdout
    assert "CliBreach" in result.stdout
    assert out_path.exists()

    md_text = out_path.read_text(encoding="utf-8")
    summary_lines = [line for line in md_text.splitlines() if "脱敏目标" in line]
    assert len(summary_lines) == 1
    assert "alice@example.com" not in summary_lines[0]
    assert "demo_user" not in summary_lines[0]
    assert "CliBreach" in md_text
    assert "2025-05" in md_text
    assert "Email addresses" in md_text
    assert "## 采集器覆盖与状态" in md_text
    assert "## 境外公开面" in md_text


def test_cli_check_password_uses_k_anonymity_and_hides_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample_password = "MyHiddenPassword!42"
    sha1_upper = hashlib.sha1(sample_password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_upper[:5], sha1_upper[5:]

    def mock_handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == f"https://api.pwnedpasswords.com/range/{prefix}"
        return httpx.Response(200, text=f"{suffix}:7\r\n")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli_module,
        "_build_http_client",
        lambda settings: httpx.AsyncClient(
            transport=httpx.MockTransport(mock_handler),
            timeout=settings.timeout,
        ),
    )

    result = runner.invoke(
        cli_module.app,
        ["check-password"],
        input=f"{sample_password}\n",
    )
    assert result.exit_code == 0
    assert "7" in result.stdout
    assert sample_password not in result.stdout
    assert sha1_upper not in result.stdout
    assert list(tmp_path.iterdir()) == []
