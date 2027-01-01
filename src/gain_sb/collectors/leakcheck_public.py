"""LeakCheck official public API collector (keyless metadata only)."""

from __future__ import annotations

import httpx

from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel

_API_URL = "https://leakcheck.io/api/public"


class LeakCheckPublicCollector(BaseCollector):
    """Query LeakCheck official public metadata API (no plaintext secrets)."""

    name = "leakcheck_public"
    display_name = "LeakCheck 公开泄露元数据"
    region = ExposureRegion.GLOBAL
    required_any_inputs = ("email", "username")
    required_env_vars = ()

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        queries: list[tuple[str, str]] = []
        if target.email:
            queries.append(("email", target.email))
        if target.username:
            queries.append(("username", target.username))

        findings: list[ExposureFinding] = []
        for query_kind, query_value in queries:
            response = await client.get(_API_URL, params={"check": query_value})
            if response.status_code == 404:
                continue
            response.raise_for_status()
            payload = response.json()
            if not isinstance(payload, dict):
                continue
            if not payload.get("success") or (payload.get("found") or 0) <= 0:
                continue

            raw_fields = payload.get("fields") or []
            exposed_fields = [
                str(field).strip() for field in raw_fields if str(field).strip()
            ]
            has_sensitive = any(
                token in field.lower()
                for field in exposed_fields
                for token in ("password", "hash", "phone")
            )
            risk = RiskLevel.HIGH if has_sensitive else RiskLevel.MEDIUM

            sources = payload.get("sources") or []
            if not sources:
                findings.append(
                    ExposureFinding(
                        module=self.name,
                        region=self.region,
                        category="data_breach",
                        title=f"LeakCheck 命中公开泄露（{query_kind}）",
                        detail=f"命中数量：{payload.get('found')} | 字段类别：{', '.join(exposed_fields) or '未注明'}",
                        reference_url="https://leakcheck.io/",
                        risk_level=risk,
                        source_name="LeakCheck Public",
                        exposed_fields=exposed_fields,
                        observed_at=None,
                    )
                )
                continue

            for src in sources:
                if not isinstance(src, dict):
                    continue
                source_name = str(src.get("name") or "Unknown Source").strip()
                observed_at = str(src.get("date") or "").strip() or None
                findings.append(
                    ExposureFinding(
                        module=self.name,
                        region=self.region,
                        category="data_breach",
                        title=f"LeakCheck 命中泄露来源：{source_name}",
                        detail=(
                            f"查询维度：{query_kind} | "
                            f"暴露字段类别：{', '.join(exposed_fields) or '未注明'}"
                        ),
                        reference_url="https://leakcheck.io/",
                        risk_level=risk,
                        source_name=source_name,
                        exposed_fields=list(exposed_fields),
                        observed_at=observed_at,
                    )
                )
        return findings
