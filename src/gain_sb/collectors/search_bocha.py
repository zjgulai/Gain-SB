"""Bocha Chinese web search API collector (requires BOCHA_API_KEY)."""

from __future__ import annotations

import httpx

from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel
from gain_sb.modules.phone_variants import expand_phone_variants

_API_URL = "https://api.bochaai.com/v1/web-search"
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
        queries.append((f'"{target.name}" 简历', ["name", "public_document"]))
    if target.email:
        queries.append((f'"{target.email}"', ["email"]))
    if target.username:
        queries.append((f'"{target.username}"', ["username"]))
    return queries[:_MAX_QUERIES]


class BochaSearchCollector(BaseCollector):
    """Query Chinese web public exposure via official Bocha web-search API."""

    name = "search_bocha"
    display_name = "Bocha 博查 (中文公开检索)"
    region = ExposureRegion.DOMESTIC
    required_any_inputs = ("name", "phone", "email", "username")
    required_env_vars = ("BOCHA_API_KEY",)

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        assert settings.bocha_api_key is not None
        headers = {
            "Authorization": f"Bearer {settings.bocha_api_key}",
            "Content-Type": "application/json",
        }
        findings: list[ExposureFinding] = []
        for query, fields in _build_queries(target):
            response = await client.post(
                _API_URL,
                headers=headers,
                json={"query": query, "count": 10},
            )
            if response.status_code == 404:
                continue
            response.raise_for_status()
            payload = response.json()
            data = payload.get("data") if isinstance(payload, dict) else None
            web_pages = data.get("webPages") if isinstance(data, dict) else None
            values = web_pages.get("value") if isinstance(web_pages, dict) else None
            if not isinstance(values, list):
                continue

            for item in values:
                if not isinstance(item, dict):
                    continue
                url = str(item.get("url") or "").strip()
                if not url:
                    continue
                title = str(item.get("name") or url).strip()
                site_name = str(item.get("siteName") or "Bocha").strip()
                snippet = str(item.get("snippet") or "").strip()
                observed_at = (
                    str(item.get("dateLastCrawled") or "").strip() or None
                )
                findings.append(
                    ExposureFinding(
                        module=self.name,
                        region=self.region,
                        category="search_engine",
                        title=title,
                        detail=snippet or f"命中博查中文检索：{query}",
                        reference_url=url,
                        risk_level=RiskLevel.LOW,
                        source_name=site_name,
                        exposed_fields=list(fields),
                        observed_at=observed_at,
                    )
                )
        return findings
