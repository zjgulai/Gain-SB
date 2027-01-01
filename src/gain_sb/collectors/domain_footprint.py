"""Passive domain history and asset footprint collector (crt.sh/RDAP/Wayback/URLScan)."""

from __future__ import annotations

from urllib.parse import quote

import httpx

from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel

_MAX_SUBDOMAINS = 20
_REDACTED_MARKERS = ("redacted for privacy", "data redacted", "redacted", "privacy")


def _format_wayback_date(timestamp: str) -> str | None:
    if len(timestamp) >= 8 and timestamp[:8].isdigit():
        return f"{timestamp[0:4]}-{timestamp[4:6]}-{timestamp[6:8]}"
    return None


def _is_redacted(value: str) -> bool:
    lowered = value.strip().lower()
    if not lowered:
        return True
    return any(marker in lowered for marker in _REDACTED_MARKERS)


class DomainFootprintCollector(BaseCollector):
    """Aggregate passive domain exposure across 4 public history sources."""

    name = "domain_footprint"
    display_name = "域名历史资产与归档暴露面"
    region = ExposureRegion.GLOBAL
    required_any_inputs = ("domain",)
    required_env_vars = ()
    optional_env_vars = ("URLSCAN_API_KEY",)

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        assert target.domain is not None
        domain = target.domain
        findings: list[ExposureFinding] = []
        subsource_errors: list[Exception] = []
        succeeded = 0

        for coro in (
            self._check_crtsh(domain, client),
            self._check_rdap(domain, client),
            self._check_wayback(domain, client),
            self._check_urlscan(domain, client, settings),
        ):
            try:
                findings.extend(await coro)
                succeeded += 1
            except Exception as exc:  # isolate each subsource failure
                subsource_errors.append(exc)

        if succeeded == 0 and subsource_errors:
            raise subsource_errors[-1]
        return findings

    async def _check_crtsh(
        self, domain: str, client: httpx.AsyncClient
    ) -> list[ExposureFinding]:
        response = await client.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
        )
        if response.status_code == 404:
            return []
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, list):
            return []

        subdomains: set[str] = set()
        for entry in payload:
            if not isinstance(entry, dict):
                continue
            name_value = str(entry.get("name_value") or "")
            for line in name_value.splitlines():
                host = line.strip().lower()
                if host:
                    subdomains.add(host)

        if not subdomains:
            return []

        sorted_hosts = sorted(subdomains)[:_MAX_SUBDOMAINS]
        suffix = f"（共 {len(subdomains)} 个，展示前 {len(sorted_hosts)} 个）"
        return [
            ExposureFinding(
                module=self.name,
                region=self.region,
                category="domain_certificate",
                title=f"crt.sh 证书透明日志发现子域名（{domain}）",
                detail=f"历史 SSL 证书暴露子域名{suffix}：{', '.join(sorted_hosts)}",
                reference_url=f"https://crt.sh/?q={quote(f'%.{domain}', safe='')}",
                risk_level=RiskLevel.LOW,
                source_name="crt.sh",
                exposed_fields=["subdomain", "ssl_certificate"],
                observed_at=None,
            )
        ]

    async def _check_rdap(
        self, domain: str, client: httpx.AsyncClient
    ) -> list[ExposureFinding]:
        response = await client.get(f"https://rdap.org/domain/{quote(domain, safe='')}")
        if response.status_code == 404:
            return []
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            return []

        entities = payload.get("entities") or []
        if not isinstance(entities, list) or not entities:
            return []

        exposed_kinds: list[str] = []
        field_map = {"fn": "name", "email": "email", "tel": "phone"}
        for entity in entities:
            if not isinstance(entity, dict):
                continue
            vcard = entity.get("vcardArray")
            if not (isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list)):
                continue
            for item in vcard[1]:
                if not (isinstance(item, list) and len(item) >= 4):
                    continue
                prop_name = str(item[0]).strip().lower()
                mapped = field_map.get(prop_name)
                if not mapped:
                    continue
                raw_val = str(item[3] or "").strip()
                if raw_val and not _is_redacted(raw_val) and mapped not in exposed_kinds:
                    exposed_kinds.append(mapped)

        ref_url = f"https://rdap.org/domain/{quote(domain, safe='')}"
        if exposed_kinds:
            return [
                ExposureFinding(
                    module=self.name,
                    region=self.region,
                    category="domain_whois",
                    title=f"RDAP 未隐藏域名注册人联系信息（{domain}）",
                    detail=f"检测到未脱敏注册人字段：{', '.join(exposed_kinds)}，建议开启 WHOIS/RDAP 隐私保护。",
                    reference_url=ref_url,
                    risk_level=RiskLevel.HIGH,
                    source_name="RDAP",
                    exposed_fields=exposed_kinds,
                    observed_at=None,
                )
            ]

        return [
            ExposureFinding(
                module=self.name,
                region=self.region,
                category="domain_whois",
                title=f"RDAP 隐私保护已开启（{domain}）",
                detail="未检测到明文注册人姓名、邮箱或电话字段暴露。",
                reference_url=ref_url,
                risk_level=RiskLevel.INFO,
                source_name="RDAP",
                exposed_fields=[],
                observed_at=None,
            )
        ]

    async def _check_wayback(
        self, domain: str, client: httpx.AsyncClient
    ) -> list[ExposureFinding]:
        response = await client.get(
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"{domain}/*",
                "output": "json",
                "limit": 15,
                "collapse": "urlkey",
                "fl": "timestamp,original,statuscode",
            },
        )
        if response.status_code == 404:
            return []
        response.raise_for_status()
        rows = response.json()
        if not isinstance(rows, list) or len(rows) <= 1:
            return []

        findings: list[ExposureFinding] = []
        for row in rows[1:]:
            if not (isinstance(row, list) and len(row) >= 3):
                continue
            timestamp = str(row[0]).strip()
            original = str(row[1]).strip()
            status_code = str(row[2]).strip()
            if not timestamp or not original:
                continue
            snapshot_url = f"https://web.archive.org/web/{timestamp}/{original}"
            findings.append(
                ExposureFinding(
                    module=self.name,
                    region=self.region,
                    category="web_archive",
                    title=f"Wayback 历史网页快照（HTTP {status_code}）",
                    detail=f"历史归档 URL：{original}",
                    reference_url=snapshot_url,
                    risk_level=RiskLevel.LOW,
                    source_name="Wayback Machine",
                    exposed_fields=["archived_url"],
                    observed_at=_format_wayback_date(timestamp),
                )
            )
        return findings

    async def _check_urlscan(
        self,
        domain: str,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        headers: dict[str, str] = {}
        if settings.urlscan_api_key:
            headers["API-Key"] = settings.urlscan_api_key
        response = await client.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": f"domain:{domain}", "size": 10},
            headers=headers,
        )
        if response.status_code == 404:
            return []
        response.raise_for_status()
        payload = response.json()
        results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(results, list):
            return []

        findings: list[ExposureFinding] = []
        for item in results:
            if not isinstance(item, dict):
                continue
            task = item.get("task") or {}
            scanned_url = str(task.get("url") or domain).strip() if isinstance(task, dict) else domain
            observed_at = (
                str(task.get("time") or "").strip() or None
                if isinstance(task, dict)
                else None
            )
            result_url = str(item.get("result") or "").strip() or None
            screenshot_url = str(item.get("screenshot") or "").strip()
            detail = f"公开扫描留存页面：{scanned_url}"
            if screenshot_url:
                detail += f" | 截图：{screenshot_url}"
            findings.append(
                ExposureFinding(
                    module=self.name,
                    region=self.region,
                    category="public_scan",
                    title=f"URLScan.io 历史公开扫描记录（{domain}）",
                    detail=detail,
                    reference_url=result_url,
                    risk_level=RiskLevel.LOW,
                    source_name="URLScan.io",
                    exposed_fields=["scan_record", "screenshot"],
                    observed_at=observed_at,
                )
            )
        return findings
