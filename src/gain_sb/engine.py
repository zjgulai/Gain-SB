"""Async concurrent scan orchestrator for Gain-SB collectors."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from datetime import datetime, timezone

import httpx

from gain_sb import __version__
from gain_sb.collectors import BaseCollector, build_default_collectors
from gain_sb.config import Settings
from gain_sb.models import (
    RISK_PRIORITY,
    AuditTarget,
    CollectorRunResult,
    ExposureFinding,
    ExposureRegion,
    ScanReport,
)

_REGION_ORDER: dict[ExposureRegion, int] = {
    ExposureRegion.DOMESTIC: 0,
    ExposureRegion.OVERSEAS: 1,
    ExposureRegion.GLOBAL: 2,
}


def _merge_fields(existing: list[str], incoming: list[str]) -> list[str]:
    merged: list[str] = []
    for item in (*existing, *incoming):
        if item and item not in merged:
            merged.append(item)
    return merged


def deduplicate_and_sort_findings(
    findings: Sequence[ExposureFinding],
) -> list[ExposureFinding]:
    """Deduplicate findings by (source_name, reference_url, title) and sort by risk."""
    deduped: dict[tuple[str, str, str], ExposureFinding] = {}
    for finding in findings:
        key = (finding.source_name, finding.reference_url or "", finding.title)
        current = deduped.get(key)
        if current is None:
            deduped[key] = finding.model_copy(deep=True)
            continue

        merged_fields = _merge_fields(current.exposed_fields, finding.exposed_fields)
        preferred = (
            finding
            if RISK_PRIORITY[finding.risk_level] < RISK_PRIORITY[current.risk_level]
            else current
        )
        observed_at = preferred.observed_at or current.observed_at or finding.observed_at
        deduped[key] = preferred.model_copy(
            update={
                "exposed_fields": merged_fields,
                "observed_at": observed_at,
            }
        )

    return sorted(
        deduped.values(),
        key=lambda item: (
            RISK_PRIORITY[item.risk_level],
            _REGION_ORDER[item.region],
            item.source_name,
            item.title,
        ),
    )


class ScanEngine:
    """Runs registered collectors concurrently with bounded semaphore isolation."""

    def __init__(
        self,
        settings: Settings | None = None,
        collectors: Sequence[BaseCollector] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.settings = settings or Settings()
        self.collectors: list[BaseCollector] = (
            list(collectors) if collectors is not None else build_default_collectors()
        )
        self.transport = transport

    def select_collectors(
        self,
        *,
        only: Sequence[str] | None = None,
        exclude: Sequence[str] | None = None,
    ) -> list[BaseCollector]:
        """Filter registered collectors by include/exclude names."""
        available = {collector.name for collector in self.collectors}
        only_set = {name.strip() for name in (only or ()) if name.strip()}
        exclude_set = {name.strip() for name in (exclude or ()) if name.strip()}

        unknown = sorted(only_set - available)
        if unknown:
            raise ValueError(f"Unknown collector(s): {', '.join(unknown)}")

        selected: list[BaseCollector] = []
        for collector in self.collectors:
            if only_set and collector.name not in only_set:
                continue
            if collector.name in exclude_set:
                continue
            selected.append(collector)
        return selected

    async def scan(
        self,
        target: AuditTarget,
        *,
        only: Sequence[str] | None = None,
        exclude: Sequence[str] | None = None,
        extra_findings: Sequence[ExposureFinding] | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> ScanReport:
        """Execute selected collectors concurrently and assemble a ScanReport."""
        selected = self.select_collectors(only=only, exclude=exclude)
        semaphore = asyncio.Semaphore(self.settings.concurrency)

        async def _execute_one(
            collector: BaseCollector, shared_client: httpx.AsyncClient
        ) -> CollectorRunResult:
            async with semaphore:
                return await collector.run(target, shared_client, self.settings)

        if client is not None:
            results = list(
                await asyncio.gather(*(_execute_one(c, client) for c in selected))
            )
        else:
            headers = {"User-Agent": f"Gain-SB/{__version__}"}
            client_kwargs: dict[str, object] = {
                "timeout": self.settings.timeout,
                "headers": headers,
                "transport": self.transport,
                "trust_env": self.transport is None,
                "follow_redirects": True,
            }
            if self.transport is None and self.settings.gain_sb_proxy:
                client_kwargs["proxy"] = self.settings.gain_sb_proxy
            async with httpx.AsyncClient(**client_kwargs) as managed_client:  # type: ignore[arg-type]
                results = list(
                    await asyncio.gather(
                        *(_execute_one(c, managed_client) for c in selected)
                    )
                )

        all_findings: list[ExposureFinding] = list(extra_findings or ())
        for result in results:
            all_findings.extend(result.findings)

        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return ScanReport(
            target_masked=target.masked_summary(),
            generated_at=generated_at,
            results=results,
            findings=deduplicate_and_sort_findings(all_findings),
        )
