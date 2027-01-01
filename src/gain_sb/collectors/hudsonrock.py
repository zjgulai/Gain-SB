"""Hudson Rock Cavalier infostealer OSINT collector (keyless)."""

from __future__ import annotations

from urllib.parse import quote

import httpx

from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel

_BASE_URL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"


class HudsonRockCollector(BaseCollector):
    """Query Hudson Rock Cavalier API for infostealer exposure metadata."""

    name = "hudsonrock"
    display_name = "Hudson Rock 窃密情报"
    region = ExposureRegion.OVERSEAS
    required_any_inputs = ("email", "username")
    required_env_vars = ()

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        queries: list[tuple[str, str, str]] = []
        if target.email:
            queries.append(("email", "search-by-email", target.email))
        if target.username:
            queries.append(("username", "search-by-username", target.username))

        findings: list[ExposureFinding] = []
        for field_name, endpoint, value in queries:
            url = f"{_BASE_URL}/{endpoint}"
            response = await client.get(url, params={field_name: value})
            if response.status_code == 404:
                continue
            response.raise_for_status()
            payload = response.json()
            stealers = payload.get("stealers") if isinstance(payload, dict) else None
            if not isinstance(stealers, list) or not stealers:
                continue

            for idx, item in enumerate(stealers, start=1):
                if not isinstance(item, dict):
                    continue
                date_compromised = (
                    str(item.get("date_compromised") or "").strip() or None
                )
                os_name = str(item.get("operating_system") or "未知系统").strip()
                computer = str(item.get("computer_name") or "未知设备").strip()
                family = str(item.get("stealer_family") or "未知家族").strip()
                detail = (
                    f"命中窃密木马情报记录（查询维度：{field_name}） | "
                    f"家族：{family} | 系统：{os_name} | 设备名：{computer}"
                )
                ref_url = f"{url}?{field_name}={quote(value, safe='')}"
                findings.append(
                    ExposureFinding(
                        module=self.name,
                        region=self.region,
                        category="infostealer",
                        title=f"Hudson Rock 窃密情报命中（{field_name} #{idx}）",
                        detail=detail,
                        reference_url=ref_url,
                        risk_level=RiskLevel.HIGH,
                        source_name="Hudson Rock Cavalier",
                        exposed_fields=[field_name, "device_metadata"],
                        observed_at=date_compromised,
                    )
                )
        return findings
