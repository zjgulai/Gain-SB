"""SerpApi Baidu search collector for domestic exposure (requires SERPAPI_API_KEY)."""

from __future__ import annotations

import httpx

from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel
from gain_sb.modules.phone_variants import expand_phone_variants

_API_URL = "https://serpapi.com/search.json"
_MAX_QUERIES = 4


def _build_queries(target: AuditTarget) -> list[tuple[str, list[str]]]:
    queries: list[tuple[str, list[str]]] = []
    if target.name and target.phone:
        pv = expand_phone_variants(target.phone)
        queries.append((f'"{target.name}" "{pv.national_digits}"', ["name", "phone"]))
        queries.append(
            (f'"{pv.national_digits}" OR "{pv.hyphen_format}"', ["phone"])
        )
        queries.append(
            (
                f'"{target.name}" 公示 OR 简历 OR 联系方式 OR 表格',
                ["name", "public_document"],
            )
        )
        if target.email:
            queries.append((f'"{target.email}"', ["email"]))
        elif target.username:
            queries.append((f'"{target.username}"', ["username"]))
        else:
            queries.append(
                (f'"{target.name}" filetype:pdf', ["name", "public_document"])
            )
        return queries[:_MAX_QUERIES]

    if target.phone:
        pv = expand_phone_variants(target.phone)
        queries.append(
            (f'"{pv.national_digits}" OR "{pv.hyphen_format}"', ["phone"])
        )
    if target.name:
        queries.append((f'"{target.name}" filetype:pdf', ["name", "public_document"]))
    if target.email:
        queries.append((f'"{target.email}"', ["email"]))
    if target.username:
        queries.append((f'"{target.username}"', ["username"]))
    return queries[:_MAX_QUERIES]


class SerpApiBaiduCollector(BaseCollector):
    """Query Baidu Chinese web results via official SerpApi JSON endpoint."""

    name = "search_serpapi"
    display_name = "SerpApi (Baidu 境内检索)"
    region = ExposureRegion.DOMESTIC
    required_any_inputs = ("name", "phone", "email", "username")
    required_env_vars = ("SERPAPI_API_KEY",)

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        assert settings.serpapi_api_key is not None
        findings: list[ExposureFinding] = []
        for query, fields in _build_queries(target):
            response = await client.get(
                _API_URL,
                params={
                    "engine": "baidu",
                    "q": query,
                    "api_key": settings.serpapi_api_key,
                },
            )
            if response.status_code == 404:
                continue
            response.raise_for_status()
            payload = response.json()
            results = (
                payload.get("organic_results") if isinstance(payload, dict) else None
            )
            if not isinstance(results, list):
                continue

            for item in results:
                if not isinstance(item, dict):
                    continue
                link = str(item.get("link") or "").strip()
                if not link:
                    continue
                title = str(item.get("title") or link).strip()
                snippet = str(item.get("snippet") or "").strip()
                observed_at = str(item.get("date") or "").strip() or None
                risk = RiskLevel.MEDIUM if "filetype:pdf" in query else RiskLevel.LOW
                findings.append(
                    ExposureFinding(
                        module=self.name,
                        region=self.region,
                        category="search_engine",
                        title=title,
                        detail=snippet or f"命中百度检索：{query}",
                        reference_url=link,
                        risk_level=risk,
                        source_name="Baidu (SerpApi)",
                        exposed_fields=list(fields),
                        observed_at=observed_at,
                    )
                )
        return findings
