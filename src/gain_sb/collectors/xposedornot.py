"""XposedOrNot public breach analytics collector (keyless, email)."""

from __future__ import annotations

from urllib.parse import quote

import httpx

from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel

_API_URL = "https://api.xposedornot.com/v1/breach-analytics"


class XposedOrNotCollector(BaseCollector):
    """Query XposedOrNot official breach analytics API by email."""

    name = "xposedornot"
    display_name = "XposedOrNot 公开泄露分析"
    region = ExposureRegion.OVERSEAS
    required_any_inputs = ("email",)
    required_env_vars = ()

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        assert target.email is not None
        response = await client.get(_API_URL, params={"email": target.email})
        if response.status_code == 404:
            return []
        response.raise_for_status()

        payload = response.json()
        if not isinstance(payload, dict):
            return []
        error_msg = payload.get("Error")
        if isinstance(error_msg, str) and error_msg.strip().lower() == "not found":
            return []

        exposed = payload.get("ExposedBreaches") or {}
        details = exposed.get("breaches_details") if isinstance(exposed, dict) else None
        if not isinstance(details, list):
            return []

        findings: list[ExposureFinding] = []
        for item in details:
            if not isinstance(item, dict):
                continue
            breach_name = str(item.get("breach") or "Unknown Breach").strip()
            domain = str(item.get("domain") or "").strip()
            observed_at = str(item.get("xposed_date") or "").strip() or None
            raw_fields = str(item.get("xposed_data") or "")
            exposed_fields = [
                part.strip() for part in raw_fields.split(";") if part.strip()
            ]
            password_risk = str(item.get("password_risk") or "").strip()
            has_password = any("password" in f.lower() for f in exposed_fields)
            risk = (
                RiskLevel.HIGH
                if (has_password or password_risk.lower() in {"easytocrack", "plaintext"})
                else RiskLevel.MEDIUM
            )
            detail_parts = []
            if domain:
                detail_parts.append(f"涉及站点：{domain}")
            if exposed_fields:
                detail_parts.append(f"暴露字段类别：{', '.join(exposed_fields)}")
            if password_risk:
                detail_parts.append(f"口令风险：{password_risk}")

            findings.append(
                ExposureFinding(
                    module=self.name,
                    region=self.region,
                    category="data_breach",
                    title=f"XposedOrNot 命中泄露事件：{breach_name}",
                    detail=" | ".join(detail_parts) or "发现历史公开泄露元数据记录。",
                    reference_url=f"https://xposedornot.com/breach#{quote(breach_name)}",
                    risk_level=risk,
                    source_name=breach_name,
                    exposed_fields=exposed_fields,
                    observed_at=observed_at,
                )
            )
        return findings
