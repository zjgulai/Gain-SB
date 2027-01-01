"""Wave 3 offline deterministic tests for Gain-SB v0.3.0.

Zero real network requests, zero real IMAP logins, zero real personal data.
"""

from __future__ import annotations

import asyncio
import base64
import json
import shutil
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

import gain_sb.cli as cli_module
from gain_sb.collectors import (
    BaseCollector,
    CNEnterpriseCollector,
    DeHashedCollector,
    DomainFootprintCollector,
    IPQSCollector,
    MaigretCollector,
    OSINTIndustriesCollector,
    ShodanLeakIXCollector,
    build_default_collectors,
)
from gain_sb.config import DEFAULT_CN_ENT_API_URL, Settings
from gain_sb.engine import ScanEngine
from gain_sb.models import (
    AuditTarget,
    CollectorStatus,
    ExposureRegion,
    RiskLevel,
)
from gain_sb.modules.imap_audit import (
    audit_mailbox_registrations,
    cross_check_breached_domains,
    normalize_registrable_domain,
)

runner = CliRunner()


def _run_collector(
    collector: BaseCollector,
    target: AuditTarget,
    handler: Any,
    settings: Settings | None = None,
) -> Any:
    cfg = settings or Settings.load(env_file=None, environ={})

    async def _go() -> Any:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            timeout=cfg.timeout,
        ) as client:
            return await collector.run(target, client, cfg)

    return asyncio.run(_go())


def _encode_rfc2047(text: str) -> str:
    encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
    return f"=?UTF-8?B?{encoded}?="


# ---------------------------------------------------------------------------
# Wave 3 config & AuditTarget(ip=...) tests
# ---------------------------------------------------------------------------


def test_wave3_settings_defaults_and_overrides() -> None:
    defaults = Settings.load(env_file=None, environ={})
    assert defaults.cn_ent_api_url == DEFAULT_CN_ENT_API_URL
    assert defaults.imap_port == 993
    assert defaults.maigret_top_sites == 100
    assert defaults.maigret_timeout == 10
    assert defaults.ipqs_api_key is None
    assert defaults.dehashed_api_key is None

    loaded = Settings.load(
        env_file=None,
        environ={
            "IPQS_API_KEY": "ipqs_1111",
            "DEHASHED_API_KEY": "dh_2222",
            "OSINT_INDUSTRIES_API_KEY": "oi_3333",
            "SHODAN_API_KEY": "sh_4444",
            "LEAKIX_API_KEY": "lx_5555",
            "URLSCAN_API_KEY": "us_6666",
            "CN_ENT_API_TOKEN": "cn_7777",
            "CN_ENT_API_URL": "   ",
            "IMAP_HOST": "imap.example.com",
            "IMAP_PORT": "993",
            "IMAP_USER": "alice@example.com",
            "IMAP_PASSWORD": "",
            "MAIGRET_TOP_SITES": "50",
            "MAIGRET_TIMEOUT": "12",
        },
    )
    assert loaded.ipqs_api_key == "ipqs_1111"
    assert loaded.dehashed_api_key == "dh_2222"
    assert loaded.osint_industries_api_key == "oi_3333"
    assert loaded.shodan_api_key == "sh_4444"
    assert loaded.leakix_api_key == "lx_5555"
    assert loaded.urlscan_api_key == "us_6666"
    assert loaded.cn_ent_api_token == "cn_7777"
    assert loaded.cn_ent_api_url == DEFAULT_CN_ENT_API_URL
    assert loaded.imap_password is None
    assert loaded.maigret_top_sites == 50
    assert loaded.maigret_timeout == 12


def test_audit_target_ip_validation_and_masking() -> None:
    ipv4 = AuditTarget(ip=" 203.0.113.42 ")
    assert ipv4.ip == "203.0.113.42"
    assert ipv4.has_any_target() is True
    assert ipv4.masked_summary() == "ip=203.0.***.***"
    assert "203.0.113.42" not in ipv4.masked_summary()

    ipv6 = AuditTarget(ip="2001:db8::1")
    assert ipv6.ip == "2001:db8::1"
    assert "2001:db8::1" not in ipv6.masked_summary()
    assert ipv6.masked_summary().startswith("ip=2001:0db8:")

    for bad_ip in ("999.1.1.1", "not-an-ip", "203.0.113.0/24"):
        with pytest.raises(ValidationError):
            AuditTarget(ip=bad_ip)


# ---------------------------------------------------------------------------
# domain_footprint (4 subsources + fault isolation)
# ---------------------------------------------------------------------------


def test_domain_footprint_aggregates_all_four_subsources() -> None:
    target = AuditTarget(domain="example.com")
    collector = DomainFootprintCollector()
    settings = Settings.load(env_file=None, environ={"URLSCAN_API_KEY": "urlscan_key_1234"})

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "crt.sh":
            return httpx.Response(
                200,
                json=[
                    {"name_value": "www.example.com\napi.example.com"},
                    {"name_value": "api.example.com"},
                ],
            )
        if request.url.host == "rdap.org":
            return httpx.Response(
                200,
                json={
                    "entities": [
                        {
                            "roles": ["registrant"],
                            "vcardArray": [
                                "vcard",
                                [
                                    ["fn", {}, "text", "Demo Owner"],
                                    ["email", {}, "text", "owner@example.com"],
                                    ["tel", {}, "uri", "tel:+86-13800138000"],
                                ],
                            ],
                        }
                    ]
                },
            )
        if request.url.host == "web.archive.org":
            return httpx.Response(
                200,
                json=[
                    ["timestamp", "original", "statuscode"],
                    ["20240102030405", "https://example.com/old-resume.pdf", "200"],
                ],
            )
        if request.url.host == "urlscan.io":
            assert request.headers.get("api-key") == "urlscan_key_1234"
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "task": {"url": "https://example.com/login", "time": "2026-06-01T00:00:00Z"},
                            "result": "https://urlscan.io/result/demo-scan-id/",
                            "screenshot": "https://urlscan.io/screenshots/demo-scan-id.png",
                        }
                    ]
                },
            )
        return httpx.Response(404)

    result = _run_collector(collector, target, handler, settings=settings)
    assert result.status == CollectorStatus.OK
    assert result.region == ExposureRegion.GLOBAL
    sources = {f.source_name for f in result.findings}
    assert {"crt.sh", "RDAP", "Wayback Machine", "URLScan.io"} == sources

    rdap_finding = next(f for f in result.findings if f.source_name == "RDAP")
    assert rdap_finding.risk_level == RiskLevel.HIGH

    wayback_finding = next(f for f in result.findings if f.source_name == "Wayback Machine")
    assert wayback_finding.reference_url == (
        "https://web.archive.org/web/20240102030405/https://example.com/old-resume.pdf"
    )

    crt_finding = next(f for f in result.findings if f.source_name == "crt.sh")
    assert "api.example.com" in crt_finding.detail
    assert "www.example.com" in crt_finding.detail


def test_domain_footprint_rdap_redacted_and_partial_fault_isolation() -> None:
    target = AuditTarget(domain="example.com")
    collector = DomainFootprintCollector()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "crt.sh":
            raise httpx.ReadTimeout("crt timeout", request=request)
        if request.url.host == "rdap.org":
            return httpx.Response(
                200,
                json={
                    "entities": [
                        {
                            "roles": ["registrant"],
                            "vcardArray": [
                                "vcard",
                                [["fn", {}, "text", "REDACTED FOR PRIVACY"]],
                            ],
                        }
                    ]
                },
            )
        if request.url.host == "web.archive.org":
            return httpx.Response(500)
        if request.url.host == "urlscan.io":
            return httpx.Response(200, json={"results": []})
        return httpx.Response(404)

    result = _run_collector(collector, target, handler)
    assert result.status == CollectorStatus.OK
    assert len(result.findings) == 1
    assert result.findings[0].source_name == "RDAP"
    assert result.findings[0].risk_level == RiskLevel.INFO


# ---------------------------------------------------------------------------
# 5 Tiered / Paid Official API Collectors
# ---------------------------------------------------------------------------


def test_ipqs_phone_and_email_never_leaks_api_key() -> None:
    api_key = "ipqs_secret_value_8899"
    settings = Settings.load(env_file=None, environ={"IPQS_API_KEY": api_key})
    target = AuditTarget(phone="+8613800138000", email="alice@example.com")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "www.ipqualityscore.com"
        assert api_key in request.url.path
        if "/phone/" in request.url.path:
            return httpx.Response(
                200,
                json={
                    "valid": True,
                    "VOIP": True,
                    "leaked": True,
                    "fraud_score": 82,
                    "carrier": "Demo Telecom",
                    "region": "Beijing",
                    "recent_abuse": True,
                },
            )
        return httpx.Response(
            200,
            json={
                "leaked": True,
                "fraud_score": 45,
                "recent_abuse": False,
                "disposable": False,
                "first_seen": {"human": "2 years ago", "iso": "2024-01-01"},
            },
        )

    result = _run_collector(IPQSCollector(), target, handler, settings=settings)
    assert result.status == CollectorStatus.OK
    assert len(result.findings) == 2
    assert all(f.risk_level == RiskLevel.HIGH for f in result.findings)
    serialized = json.dumps([f.model_dump() for f in result.findings], ensure_ascii=False)
    assert api_key not in serialized


def test_dehashed_aggregates_by_db_and_never_outputs_raw_secrets() -> None:
    api_key = "dehashed_key_4455"
    plaintext_pw = "SuperSecretPlaintext123!"
    raw_hash = "e99a18c428cb38d5f260853678922e03"
    settings = Settings.load(env_file=None, environ={"DEHASHED_API_KEY": api_key})
    target = AuditTarget(email="alice@example.com")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.dehashed.com"
        assert request.url.path == "/v2/search"
        assert request.method == "POST"
        assert request.headers["dehashed-api-key"] == api_key
        body = json.loads(request.content.decode("utf-8"))
        assert body["page"] == 1
        assert body["size"] == 50
        return httpx.Response(
            200,
            json={
                "entries": [
                    {
                        "database_name": "ExampleCorp2024",
                        "email": "alice@example.com",
                        "password": plaintext_pw,
                        "hashed_password": raw_hash,
                        "phone": "13800138000",
                    },
                    {
                        "database_name": "ExampleCorp2024",
                        "email": "alice@example.com",
                        "address": "123 Demo Street",
                    },
                ]
            },
        )

    result = _run_collector(DeHashedCollector(), target, handler, settings=settings)
    assert result.status == CollectorStatus.OK
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.source_name == "ExampleCorp2024"
    assert finding.risk_level == RiskLevel.HIGH
    assert {"email", "password", "password_hash", "phone", "address"}.issubset(
        set(finding.exposed_fields)
    )
    serialized = json.dumps(finding.model_dump(), ensure_ascii=False)
    assert plaintext_pw not in serialized
    assert raw_hash not in serialized
    assert "123 Demo Street" not in serialized


def test_osint_industries_parses_found_modules() -> None:
    api_key = "oi_secret_7766"
    settings = Settings.load(env_file=None, environ={"OSINT_INDUSTRIES_API_KEY": api_key})
    target = AuditTarget(email="alice@example.com")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.osint.industries"
        assert request.url.path == "/v2/request"
        assert request.headers["api-key"] == api_key
        assert request.url.params["type"] == "email"
        return httpx.Response(
            200,
            json=[
                {
                    "module": "GitHub",
                    "status": "found",
                    "spec_format": [
                        {
                            "platform_variables": [],
                            "username": {"value": "demo_user"},
                            "profile_url": {"value": "https://github.com/demo_user"},
                        }
                    ],
                },
                {"module": "UnusedService", "status": "not_found"},
            ],
        )

    result = _run_collector(
        OSINTIndustriesCollector(), target, handler, settings=settings
    )
    assert result.status == CollectorStatus.OK
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.source_name == "GitHub"
    assert finding.reference_url == "https://github.com/demo_user"
    assert "demo_user" in finding.detail


def test_shodan_leakix_any_key_activation_and_no_key_leak() -> None:
    target = AuditTarget(ip="203.0.113.42", domain="example.com")

    # Both keys missing -> SKIPPED_MISSING_KEY
    calls = 0

    def counting_handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(500)

    skipped = _run_collector(
        ShodanLeakIXCollector(),
        target,
        counting_handler,
        settings=Settings.load(env_file=None, environ={}),
    )
    assert skipped.status == CollectorStatus.SKIPPED_MISSING_KEY
    assert calls == 0

    # Shodan-only activation
    shodan_key = "shodan_secret_3344"

    def shodan_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.shodan.io"
        assert request.url.params["key"] == shodan_key
        if request.url.path == "/shodan/host/203.0.113.42":
            return httpx.Response(
                200,
                json={
                    "ports": [22, 443],
                    "org": "Demo Cloud",
                    "vulns": ["CVE-2026-0001"],
                    "data": [{"port": 443, "product": "nginx"}],
                },
            )
        return httpx.Response(
            200,
            json={
                "matches": [
                    {"ip_str": "203.0.113.42", "port": 443, "product": "nginx"}
                ]
            },
        )

    shodan_res = _run_collector(
        ShodanLeakIXCollector(),
        target,
        shodan_handler,
        settings=Settings.load(env_file=None, environ={"SHODAN_API_KEY": shodan_key}),
    )
    assert shodan_res.status == CollectorStatus.OK
    assert any(f.risk_level == RiskLevel.HIGH for f in shodan_res.findings)
    serialized = json.dumps([f.model_dump() for f in shodan_res.findings], ensure_ascii=False)
    assert shodan_key not in serialized

    # LeakIX-only activation
    leakix_key = "leakix_secret_5566"

    def leakix_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "leakix.net"
        assert request.headers["api-key"] == leakix_key
        assert request.url.params["scope"] == "leak"
        return httpx.Response(
            200,
            json=[
                {
                    "ip": "203.0.113.42",
                    "port": "9200",
                    "event_source": "ElasticSearchOpen",
                    "summary": "Unauthenticated index exposed",
                    "time": "2026-07-01T12:00:00Z",
                }
            ],
        )

    leakix_res = _run_collector(
        ShodanLeakIXCollector(),
        AuditTarget(ip="203.0.113.42"),
        leakix_handler,
        settings=Settings.load(env_file=None, environ={"LEAKIX_API_KEY": leakix_key}),
    )
    assert leakix_res.status == CollectorStatus.OK
    assert leakix_res.findings[0].risk_level == RiskLevel.HIGH
    assert leakix_res.findings[0].reference_url == "https://leakix.net/host/203.0.113.42"


def test_cn_enterprise_flags_public_phone_and_email() -> None:
    token = "tyc_token_9900"
    settings = Settings.load(env_file=None, environ={"CN_ENT_API_TOKEN": token})
    target = AuditTarget(name="测试用户")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "open.api.tianyancha.com"
        assert request.headers["authorization"] == token
        assert request.url.params["word"] == "测试用户"
        return httpx.Response(
            200,
            json={
                "result": {
                    "items": [
                        {
                            "name": "<em>测试用户</em>科技有限公司",
                            "legalPersonName": "测试用户",
                            "regStatus": "存续",
                            "estiblishTime": "2022-03-01",
                            "phoneNumber": "13800138000",
                            "email": "corp@example.com",
                            "id": "12345678",
                        }
                    ]
                }
            },
        )

    result = _run_collector(CNEnterpriseCollector(), target, handler, settings=settings)
    assert result.status == CollectorStatus.OK
    assert result.region == ExposureRegion.DOMESTIC
    finding = result.findings[0]
    assert finding.risk_level == RiskLevel.HIGH
    assert "<em>" not in finding.title
    assert "phone" in finding.exposed_fields
    assert "email" in finding.exposed_fields
    assert finding.observed_at == "2022-03-01"


def test_paid_collectors_skip_and_error_handling() -> None:
    calls = 0

    def fail_if_called(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(500)

    assert (
        _run_collector(IPQSCollector(), AuditTarget(email="alice@example.com"), fail_if_called).status
        == CollectorStatus.SKIPPED_MISSING_KEY
    )
    assert (
        _run_collector(DeHashedCollector(), AuditTarget(email="alice@example.com"), fail_if_called).status
        == CollectorStatus.SKIPPED_MISSING_KEY
    )
    assert (
        _run_collector(OSINTIndustriesCollector(), AuditTarget(email="alice@example.com"), fail_if_called).status
        == CollectorStatus.SKIPPED_MISSING_KEY
    )
    assert (
        _run_collector(CNEnterpriseCollector(), AuditTarget(name="测试用户"), fail_if_called).status
        == CollectorStatus.SKIPPED_MISSING_KEY
    )
    assert calls == 0

    settings = Settings.load(env_file=None, environ={"DEHASHED_API_KEY": "dh_test_1111"})
    assert (
        _run_collector(
            DeHashedCollector(),
            AuditTarget(email="alice@example.com"),
            lambda req: httpx.Response(429),
            settings=settings,
        ).status
        == CollectorStatus.RATE_LIMITED
    )
    assert (
        _run_collector(
            DeHashedCollector(),
            AuditTarget(email="alice@example.com"),
            lambda req: httpx.Response(500),
            settings=settings,
        ).status
        == CollectorStatus.ERROR
    )


# ---------------------------------------------------------------------------
# Maigret local CLI adapter
# ---------------------------------------------------------------------------


def test_maigret_missing_dependency_and_mocked_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = AuditTarget(username="demo_user")
    settings = Settings.load(env_file=None, environ={})

    monkeypatch.setattr(shutil, "which", lambda name: None)
    missing_res = _run_collector(MaigretCollector(), target, lambda req: httpx.Response(404), settings=settings)
    assert missing_res.status == CollectorStatus.SKIPPED_MISSING_DEPENDENCY
    assert "pip install maigret" in missing_res.message

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/local/bin/maigret")

    class _FakeProc:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            return b"", b""

        def kill(self) -> None:
            pass

    async def fake_exec(*args: Any, **kwargs: Any) -> _FakeProc:
        folder_idx = args.index("--folderoutput") + 1
        out_dir = Path(str(args[folder_idx]))
        report_file = out_dir / "report_demo_user_simple.json"
        report_file.write_text(
            json.dumps(
                {
                    "GitHub": {
                        "url_user": "https://github.com/demo_user",
                        "status": {"status": "Claimed"},
                    },
                    "UnclaimedSite": {
                        "url_user": "https://example.org/demo_user",
                        "status": {"status": "Available"},
                    },
                }
            ),
            encoding="utf-8",
        )
        return _FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    ok_res = _run_collector(MaigretCollector(), target, lambda req: httpx.Response(404), settings=settings)
    assert ok_res.status == CollectorStatus.OK
    assert len(ok_res.findings) == 1
    assert ok_res.findings[0].source_name == "GitHub"
    assert ok_res.findings[0].reference_url == "https://github.com/demo_user"


# ---------------------------------------------------------------------------
# Local read-only IMAP invisible-account auditor
# ---------------------------------------------------------------------------


class _FakeIMAPClient:
    def __init__(self, headers_by_id: dict[bytes, bytes]) -> None:
        self.headers_by_id = headers_by_id
        self.logged_in = False
        self.logged_out = False
        self.select_calls: list[tuple[str, bool]] = []
        self.fetch_specs: list[str] = []

    def login(self, user: str, password: str) -> tuple[str, list[bytes]]:
        self.logged_in = True
        return "OK", [b"Logged in"]

    def select(self, mailbox: str = "INBOX", readonly: bool = False) -> tuple[str, list[bytes]]:
        self.select_calls.append((mailbox, readonly))
        return "OK", [str(len(self.headers_by_id)).encode("ascii")]

    def search(self, charset: Any, *criteria: str) -> tuple[str, list[bytes]]:
        ids = b" ".join(sorted(self.headers_by_id.keys()))
        return "OK", [ids]

    def fetch(self, message_set: str, message_parts: str) -> tuple[str, list[Any]]:
        self.fetch_specs.append(message_parts)
        raw = self.headers_by_id[message_set.encode("ascii")]
        return "OK", [(b"1 (BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {100}", raw), b")"]

    def logout(self) -> tuple[str, list[bytes]]:
        self.logged_out = True
        return "BYE", [b"Logged out"]


def test_normalize_registrable_domain() -> None:
    assert normalize_registrable_domain("mail.github.com") == "github.com"
    assert normalize_registrable_domain("notify.service.example.com.cn") == "example.com.cn"
    assert normalize_registrable_domain("EXAMPLE.ORG") == "example.org"


def test_imap_audit_enforces_readonly_header_peek_and_cross_check() -> None:
    headers = {
        b"1": (
            f"From: GitHub <no-reply@mail.github.com>\r\n"
            f"Subject: Verify your account\r\n"
            f"Date: Mon, 01 Jan 2024 10:00:00 +0000\r\n\r\n"
        ).encode("utf-8"),
        b"2": (
            f"From: GitHub Billing <billing@github.com>\r\n"
            f"Subject: Your monthly invoice\r\n"
            f"Date: Tue, 15 Oct 2024 12:30:00 +0000\r\n\r\n"
        ).encode("utf-8"),
        b"3": (
            f"From: {_encode_rfc2047('示例云服务')} <service@notify.example.com.cn>\r\n"
            f"Subject: {_encode_rfc2047('欢迎注册示例云服务')}\r\n"
            f"Date: Wed, 05 Mar 2025 08:00:00 +0000\r\n\r\n"
        ).encode("utf-8"),
        b"4": (
            f"From: Friend <friend@qq.com>\r\n"
            f"Subject: {_encode_rfc2047('周末聚餐')}\r\n"
            f"Date: Thu, 06 Mar 2025 09:00:00 +0000\r\n\r\n"
        ).encode("utf-8"),
    }
    fake_client = _FakeIMAPClient(headers)

    services = audit_mailbox_registrations(
        host="imap.example.com",
        port=993,
        user="alice@example.com",
        password="AppSecretPassword!123",
        folder="INBOX",
        limit=100,
        imap_factory=lambda host, port: fake_client,
    )

    assert fake_client.logged_in is True
    assert fake_client.logged_out is True
    assert fake_client.select_calls == [("INBOX", True)]
    assert fake_client.fetch_specs
    for spec in fake_client.fetch_specs:
        assert "BODY.PEEK[HEADER.FIELDS" in spec
        assert "RFC822" not in spec
        assert "BODY[]" not in spec

    by_domain = {svc.domain: svc for svc in services}
    assert set(by_domain.keys()) == {"github.com", "example.com.cn"}
    assert "qq.com" not in by_domain

    gh = by_domain["github.com"]
    assert gh.email_count == 2
    assert gh.first_seen == "2024-01-01"
    assert gh.last_seen == "2024-10-15"
    assert "registration" in gh.matched_categories or "verification" in gh.matched_categories
    assert "billing" in gh.matched_categories

    cn = by_domain["example.com.cn"]
    assert cn.email_count == 1
    assert "registration" in cn.matched_categories

    checked = cross_check_breached_domains(services, {"github.com", "other.example"})
    checked_map = {svc.domain: svc for svc in checked}
    assert checked_map["github.com"].breach_hits == ["github.com"]
    assert checked_map["example.com.cn"].breach_hits == []


# ---------------------------------------------------------------------------
# CLI Wave 3 smoke tests
# ---------------------------------------------------------------------------


def test_cli_config_check_lists_all_16_collectors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_val = "shodan_super_secret_1234"
    monkeypatch.setattr(shutil, "which", lambda name: None)
    monkeypatch.setattr(
        cli_module,
        "_load_settings",
        lambda: Settings.load(env_file=None, environ={"SHODAN_API_KEY": secret_val}),
    )
    collectors = build_default_collectors()
    assert len(collectors) == 16

    result = runner.invoke(cli_module.app, ["config-check"])
    assert result.exit_code == 0
    for collector in collectors:
        assert collector.name in result.stdout
    assert "缺本地依赖" in result.stdout
    assert "任一必需" in result.stdout
    assert "Configured (****1234)" in result.stdout
    assert secret_val not in result.stdout

    monkeypatch.setattr(
        cli_module,
        "_load_settings",
        lambda: Settings.load(env_file=None, environ={}),
    )
    unset_result = runner.invoke(cli_module.app, ["config-check"])
    assert unset_result.exit_code == 0
    assert "需任一 Key" in unset_result.stdout


def test_cli_scan_supports_ip_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.shodan.io":
            return httpx.Response(
                200,
                json={"ports": [443], "org": "Demo Org", "vulns": [], "data": []},
            )
        return httpx.Response(404)

    monkeypatch.setattr(
        cli_module,
        "_load_settings",
        lambda: Settings.load(env_file=None, environ={"SHODAN_API_KEY": "sh_demo_0001"}),
    )
    monkeypatch.setattr(
        cli_module,
        "_build_scan_engine",
        lambda settings: ScanEngine(
            settings=settings, transport=httpx.MockTransport(handler)
        ),
    )

    out_path = tmp_path / "ip_scan.md"
    result = runner.invoke(
        cli_module.app,
        [
            "scan",
            "--ip",
            "203.0.113.42",
            "--only",
            "shodan_leakix",
            "--no-include-passive",
            "--out",
            str(out_path),
        ],
    )
    assert result.exit_code == 0
    assert "203.0.***.***" in result.stdout
    md_text = out_path.read_text(encoding="utf-8")
    assert "203.0.***.***" in md_text
    assert "203.0.113.42" not in [line for line in md_text.splitlines() if "脱敏目标" in line][0]


def test_cli_imap_audit_masks_password_and_exports_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_pw = "AppSecretPass!99"
    headers = {
        b"1": (
            b"From: Service <no-reply@mail.example.org>\r\n"
            b"Subject: Welcome to Example\r\n"
            b"Date: Fri, 02 May 2025 11:00:00 +0000\r\n\r\n"
        )
    }
    monkeypatch.setattr(
        cli_module,
        "_load_settings",
        lambda: Settings.load(env_file=None, environ={}),
    )
    monkeypatch.setattr(
        cli_module,
        "_get_imap_factory",
        lambda: (lambda host, port: _FakeIMAPClient(headers)),
    )

    out_path = tmp_path / "imap.md"
    result = runner.invoke(
        cli_module.app,
        [
            "imap-audit",
            "--host",
            "imap.example.com",
            "--user",
            "alice@example.com",
            "--breach-domains",
            "example.org",
            "--out",
            str(out_path),
        ],
        input=f"{secret_pw}\n",
    )
    assert result.exit_code == 0
    assert "example.org" in result.stdout
    assert secret_pw not in result.stdout
    assert "alice@example.com" not in result.stdout
    assert out_path.exists()

    md_text = out_path.read_text(encoding="utf-8")
    assert "example.org" in md_text
    assert secret_pw not in md_text
    assert "alice@example.com" not in md_text
