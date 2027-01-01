"""Have I Been Pwned API v3 collector and k-Anonymity password checker."""

from __future__ import annotations

import hashlib
from urllib.parse import quote

import httpx

from gain_sb import __version__
from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel

_BREACHED_URL = "https://haveibeenpwned.com/api/v3/breachedaccount"
_PWNED_RANGE_URL = "https://api.pwnedpasswords.com/range"


async def check_password_pwned(password: str, client: httpx.AsyncClient) -> int:
    """Check password exposure via HIBP k-Anonymity (5-char SHA-1 prefix only)."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    response = await client.get(f"{_PWNED_RANGE_URL}/{prefix}")
    response.raise_for_status()

    for line in response.text.splitlines():
        if ":" not in line:
            continue
        candidate_suffix, count_str = line.split(":", 1)
        if candidate_suffix.strip().upper() == suffix:
            try:
                return max(0, int(count_str.strip()))
            except ValueError:
                return 0
    return 0


class HIBPCollector(BaseCollector):
    """Query Have I Been Pwned official v3 API (requires HIBP_API_KEY)."""

    name = "hibp"
    display_name = "Have I Been Pwned 泄露库"
    region = ExposureRegion.OVERSEAS
    required_any_inputs = ("email",)
    required_env_vars = ("HIBP_API_KEY",)

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        assert target.email is not None
        assert settings.hibp_api_key is not None
        url = f"{_BREACHED_URL}/{quote(target.email, safe='')}"
        headers = {
            "hibp-api-key": settings.hibp_api_key,
            "User-Agent": f"Gain-SB/{__version__}",
        }
        response = await client.get(
            url,
            params={"truncateResponse": "false"},
            headers=headers,
        )
        if response.status_code == 404:
            return []
        response.raise_for_status()

        breaches = response.json()
        if not isinstance(breaches, list):
            return []

        findings: list[ExposureFinding] = []
        for item in breaches:
            if not isinstance(item, dict):
                continue
            name = str(item.get("Name") or "Unknown Breach").strip()
            domain = str(item.get("Domain") or "").strip()
            breach_date = str(item.get("BreachDate") or "").strip() or None
            data_classes = [
                str(entry).strip()
                for entry in (item.get("DataClasses") or [])
                if str(entry).strip()
            ]
            has_password = any("password" in entry.lower() for entry in data_classes)
            risk = RiskLevel.HIGH if has_password else RiskLevel.MEDIUM
            detail_parts = []
            if domain:
                detail_parts.append(f"涉及域名：{domain}")
            if data_classes:
                detail_parts.append(f"暴露字段类别：{', '.join(data_classes)}")

            findings.append(
                ExposureFinding(
                    module=self.name,
                    region=self.region,
                    category="data_breach",
                    title=f"HIBP 命中泄露事件：{name}",
                    detail=" | ".join(detail_parts) or "命中 HIBP 历史公开泄露记录。",
                    reference_url=f"https://haveibeenpwned.com/api/v3/breach/{quote(name, safe='')}",
                    risk_level=risk,
                    source_name=name,
                    exposed_fields=data_classes,
                    observed_at=breach_date,
                )
            )
        return findings
