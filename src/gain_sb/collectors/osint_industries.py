"""OSINT Industries API v2 collector (requires OSINT_INDUSTRIES_API_KEY)."""

from __future__ import annotations

import httpx

from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel

_API_URL = "https://api.osint.industries/v2/request"


def _extract_spec_value(spec_entry: dict[str, object], key: str) -> str:
    raw = spec_entry.get(key)
    if isinstance(raw, dict):
        return str(raw.get("value") or "").strip()
    if isinstance(raw, str):
        return raw.strip()
    return ""


class OSINTIndustriesCollector(BaseCollector):
    """Query OSINT Industries official v2 API across email, phone, and username."""

    name = "osint_industries"
    display_name = "OSINT Industries 多平台关联"
    region = ExposureRegion.OVERSEAS
    required_any_inputs = ("email", "phone", "username")
    required_env_vars = ("OSINT_INDUSTRIES_API_KEY",)

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        assert settings.osint_industries_api_key is not None
        headers = {"api-key": settings.osint_industries_api_key}
        queries: list[tuple[str, str]] = []
        if target.email:
            queries.append(("email", target.email))
        if target.phone:
            queries.append(("phone", target.phone))
        if target.username:
            queries.append(("username", target.username))

        findings: list[ExposureFinding] = []
        for query_type, query_val in queries:
            response = await client.get(
                _API_URL,
                headers=headers,
                params={"type": query_type, "query": query_val},
            )
            if response.status_code == 404:
                continue
            response.raise_for_status()
            payload = response.json()
            if not isinstance(payload, list):
                continue

            for item in payload:
                if not isinstance(item, dict):
                    continue
                status = str(item.get("status") or "").strip().lower()
                spec_list = item.get("spec_format")
                has_spec = isinstance(spec_list, list) and len(spec_list) > 0
                if status != "found" and not has_spec:
                    continue

                module_name = str(item.get("module") or "Unknown Platform").strip()
                handle = ""
                profile_url: str | None = None
                if has_spec and isinstance(spec_list[0], dict):
                    first = spec_list[0]
                    handle = (
                        _extract_spec_value(first, "username")
                        or _extract_spec_value(first, "name")
                    )
                    candidate_url = _extract_spec_value(first, "profile_url")
                    if candidate_url.startswith(("http://", "https://")):
                        profile_url = candidate_url

                exposed_fields = [query_type, "platform_account"]
                if handle:
                    exposed_fields.append("username")

                detail = f"查询维度：{query_type} | 平台：{module_name}"
                if handle:
                    detail += f" | 关联账号/昵称：{handle}"

                findings.append(
                    ExposureFinding(
                        module=self.name,
                        region=self.region,
                        category="account_footprint",
                        title=f"OSINT Industries 命中平台：{module_name}",
                        detail=detail,
                        reference_url=profile_url,
                        risk_level=RiskLevel.MEDIUM,
                        source_name=module_name,
                        exposed_fields=exposed_fields,
                        observed_at=None,
                    )
                )
        return findings
