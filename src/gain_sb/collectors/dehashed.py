"""DeHashed API v2 collector (metadata & field categories only, zero raw secrets)."""

from __future__ import annotations

import httpx

from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel
from gain_sb.modules.phone_variants import expand_phone_variants

_API_URL = "https://api.dehashed.com/v2/search"
_MAX_QUERIES = 3
_FIELD_CATEGORY_MAP: tuple[tuple[str, str], ...] = (
    ("email", "email"),
    ("phone", "phone"),
    ("password", "password"),
    ("hashed_password", "password_hash"),
    ("username", "username"),
    ("name", "name"),
    ("address", "address"),
    ("ip_address", "ip_address"),
)


def _build_queries(target: AuditTarget) -> list[str]:
    queries: list[str] = []
    if target.email:
        queries.append(f'email:"{target.email}"')
    if target.phone:
        pv = expand_phone_variants(target.phone)
        if pv.e164_digits and pv.e164_digits != pv.national_digits:
            queries.append(
                f'phone:"{pv.national_digits}" OR phone:"{pv.e164_digits}"'
            )
        else:
            queries.append(f'phone:"{pv.national_digits}"')
    if target.username:
        queries.append(f'username:"{target.username}"')
    if target.name:
        queries.append(f'name:"{target.name}"')
    return queries[:_MAX_QUERIES]


class DeHashedCollector(BaseCollector):
    """Query DeHashed v2 API and aggregate strictly database names and field categories."""

    name = "dehashed"
    display_name = "DeHashed API v2 泄露源聚合"
    region = ExposureRegion.OVERSEAS
    required_any_inputs = ("email", "phone", "username", "name")
    required_env_vars = ("DEHASHED_API_KEY",)

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        assert settings.dehashed_api_key is not None
        headers = {
            "Dehashed-Api-Key": settings.dehashed_api_key,
            "Content-Type": "application/json",
        }

        grouped_fields: dict[str, set[str]] = {}
        grouped_counts: dict[str, int] = {}

        for query in _build_queries(target):
            response = await client.post(
                _API_URL,
                headers=headers,
                json={"query": query, "page": 1, "size": 50},
            )
            if response.status_code == 404:
                continue
            response.raise_for_status()
            payload = response.json()
            entries = payload.get("entries") if isinstance(payload, dict) else None
            if not isinstance(entries, list):
                continue

            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                db_name = str(entry.get("database_name") or "Unknown Database").strip()
                fields_set = grouped_fields.setdefault(db_name, set())
                grouped_counts[db_name] = grouped_counts.get(db_name, 0) + 1
                # Record ONLY category names of non-empty fields; never read/emit values.
                for raw_key, category in _FIELD_CATEGORY_MAP:
                    val = entry.get(raw_key)
                    if val is not None and str(val).strip():
                        fields_set.add(category)

        findings: list[ExposureFinding] = []
        for db_name in sorted(grouped_fields):
            exposed = sorted(grouped_fields[db_name])
            count = grouped_counts[db_name]
            has_high_risk = any(
                cat in exposed for cat in ("password", "password_hash", "phone", "address")
            )
            risk = RiskLevel.HIGH if has_high_risk else RiskLevel.MEDIUM
            findings.append(
                ExposureFinding(
                    module=self.name,
                    region=self.region,
                    category="data_breach",
                    title=f"DeHashed 命中泄露库：{db_name}",
                    detail=(
                        f"匹配记录数：{count} | 仅展示暴露字段类别："
                        f"{', '.join(exposed) if exposed else '未注明'}（已屏蔽原始值）"
                    ),
                    reference_url="https://dehashed.com/",
                    risk_level=risk,
                    source_name=db_name,
                    exposed_fields=exposed,
                    observed_at=None,
                )
            )
        return findings
