"""Environment, proxy, and optional live connectivity diagnostics for Gain-SB."""

from __future__ import annotations

import asyncio
import platform
import shutil
import time
from pathlib import Path

import httpx
from pydantic import BaseModel, ConfigDict

from gain_sb import __version__
from gain_sb.config import Settings, mask_proxy_url

_KEY_FIELDS: tuple[str, ...] = (
    "GITHUB_TOKEN",
    "HIBP_API_KEY",
    "SERPER_API_KEY",
    "SERPAPI_API_KEY",
    "BOCHA_API_KEY",
    "IPQS_API_KEY",
    "DEHASHED_API_KEY",
    "OSINT_INDUSTRIES_API_KEY",
    "SHODAN_API_KEY",
    "LEAKIX_API_KEY",
    "URLSCAN_API_KEY",
    "CN_ENT_API_TOKEN",
)

_LIVE_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("domestic", "https://www.baidu.com"),
    ("domestic", "https://api.bochaai.com"),
    ("overseas", "https://api.xposedornot.com"),
    ("overseas", "https://api.github.com"),
    ("overseas", "https://rdap.org"),
)


class EnvCheckItem(BaseModel):
    """Single offline environment check result."""

    model_config = ConfigDict(extra="forbid")

    name: str
    status: str
    detail: str


class EndpointProbeResult(BaseModel):
    """Connectivity check result for a public root endpoint."""

    model_config = ConfigDict(extra="forbid")

    region: str
    url: str
    ok: bool
    status_code: int | None = None
    latency_ms: float = 0.0
    error: str = ""


class DoctorReport(BaseModel):
    """Summary of offline diagnostics and optional live probes."""

    model_config = ConfigDict(extra="forbid")

    version: str
    python_version: str
    proxy_masked: str
    configured_key_count: int
    total_key_count: int
    maigret_installed: bool
    env_file_exists: bool
    profile_exists: bool
    items: list[EnvCheckItem]


def run_offline_checks(
    settings: Settings,
    *,
    data_dir: Path | None = None,
    env_file: Path | None = None,
) -> DoctorReport:
    """Run local zero-network environment, config, and proxy diagnostics."""
    resolved_data_dir = data_dir if data_dir is not None else Path("data")
    resolved_env_file = env_file if env_file is not None else Path(".env")
    profile_path = resolved_data_dir / "profile.local.json"
    env_exists = resolved_env_file.is_file()
    profile_exists = profile_path.is_file()
    configured_keys = sum(1 for key in _KEY_FIELDS if settings.get_env_value(key))
    maigret_path = shutil.which("maigret")
    proxy_masked = mask_proxy_url(settings.gain_sb_proxy)
    py_ver = platform.python_version()

    items = [
        EnvCheckItem(name="Python 运行时", status="ok", detail=py_ver),
        EnvCheckItem(name="Gain-SB 版本", status="ok", detail=__version__),
        EnvCheckItem(
            name=".env 配置文件",
            status="ok" if env_exists else "missing",
            detail=str(resolved_env_file) if env_exists else f"未找到 {resolved_env_file}（可运行 gain-sb setup）",
        ),
        EnvCheckItem(
            name="本地档案 (profile.local.json)",
            status="ok" if profile_exists else "missing",
            detail=str(profile_path) if profile_exists else f"未找到 {profile_path}（可运行 gain-sb setup）",
        ),
        EnvCheckItem(
            name="已配置 API Key",
            status="ok" if configured_keys > 0 else "info",
            detail=f"{configured_keys}/{len(_KEY_FIELDS)}",
        ),
        EnvCheckItem(
            name="maigret CLI",
            status="ok" if maigret_path else "missing",
            detail=maigret_path or "未安装（可选：pip install -e \".[osint]\"）",
        ),
        EnvCheckItem(
            name="代理配置 (GAIN_SB_PROXY)",
            status="ok" if settings.gain_sb_proxy else "info",
            detail=proxy_masked if settings.gain_sb_proxy else "Not Set（沿用系统环境变量 trust_env=True）",
        ),
    ]

    return DoctorReport(
        version=__version__,
        python_version=py_ver,
        proxy_masked=proxy_masked,
        configured_key_count=configured_keys,
        total_key_count=len(_KEY_FIELDS),
        maigret_installed=maigret_path is not None,
        env_file_exists=env_exists,
        profile_exists=profile_exists,
        items=items,
    )


async def probe_live_endpoints(
    settings: Settings,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> list[EndpointProbeResult]:
    """Send lightweight HEAD/GET probes to public root endpoints with zero PII."""
    timeout = min(settings.timeout, 10.0)
    headers = {"User-Agent": f"Gain-SB/{__version__}"}

    async def _probe_one(
        client: httpx.AsyncClient, region: str, url: str
    ) -> EndpointProbeResult:
        started = time.perf_counter()
        try:
            response = await client.head(url)
            if response.status_code == 405:
                response = await client.get(url)
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            return EndpointProbeResult(
                region=region,
                url=url,
                ok=response.status_code < 500,
                status_code=response.status_code,
                latency_ms=elapsed_ms,
            )
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            return EndpointProbeResult(
                region=region,
                url=url,
                ok=False,
                status_code=None,
                latency_ms=elapsed_ms,
                error=type(exc).__name__,
            )

    client_kwargs: dict[str, object] = {
        "timeout": timeout,
        "headers": headers,
        "transport": transport,
        "trust_env": transport is None,
        "follow_redirects": True,
    }
    if transport is None and settings.gain_sb_proxy:
        client_kwargs["proxy"] = settings.gain_sb_proxy

    async with httpx.AsyncClient(**client_kwargs) as client:  # type: ignore[arg-type]
        return list(
            await asyncio.gather(
                *(_probe_one(client, region, url) for region, url in _LIVE_ENDPOINTS)
            )
        )
