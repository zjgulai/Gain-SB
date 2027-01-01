"""Google Serper API search collector (requires SERPER_API_KEY)."""

from __future__ import annotations

import httpx

from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel
from gain_sb.modules.phone_variants import expand_phone_variants

_API_URL = "https://google.serper.dev/search"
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
                f'"{target.name}" "{pv.national_digits}" filetype:pdf',
                ["name", "phone", "public_document"],
            )
        )
        if target.email:
            queries.append((f'"{target.email}"', ["email"]))
        elif target.username:
            queries.append((f'"{target.username}"', ["username"]))
        elif target.domain:
            queries.append((f"site:{target.domain}", ["domain"]))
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
    if target.email:
        queries.append((f'"{target.email}"', ["email"]))
    if target.name:
        queries.append((f'"{target.name}" filetype:pdf', ["name", "public_document"]))
    if target.username:
        queries.append((f'"{target.username}"', ["username"]))
    if target.domain:
        queries.append((f"site:{target.domain}", ["domain"]))
    return queries[:_MAX_QUERIES]


class SerperSearchCollector(BaseCollector):
    """Query Google search results via official Serper JSON API."""

    name = "search_serper"
    display_name = "Serper (Google 境外检索)"
    region = ExposureRegion.OVERSEAS
    required_any_inputs = ("name", "phone", "email", "username", "domain")
    required_env_vars = ("SERPER_API_KEY",)

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        assert settings.serper_api_key is not None
        headers = {
            "X-API-KEY": settings.serper_api_key,
            "Content-Type": "application/json",
        }
        findings: list[ExposureFinding] = []
        for query, fields in _build_queries(target):
            response = await client.post(
                _API_URL,
                headers=headers,
                json={"q": query, "num": 10},
            )
            if response.status_code == 404:
                continue
            response.raise_for_status()
            payload = response.json()
            organic = payload.get("organic") if isinstance(payload, dict) else None
            if not isinstance(organic, list):
                continue

            for item in organic:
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
                        detail=snippet or f"命中检索表达式：{query}",
                        reference_url=link,
                        risk_level=risk,
                        source_name="Google (Serper)",
                        exposed_fields=list(fields),
                        observed_at=observed_at,
                    )
                )
        return findings
