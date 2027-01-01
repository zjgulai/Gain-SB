"""Shodan & LeakIX attack surface collector (activates with either key)."""

from __future__ import annotations

import httpx

from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel


class ShodanLeakIXCollector(BaseCollector):
    """Aggregate Shodan and LeakIX public exposure for domains or IPs."""

    name = "shodan_leakix"
    display_name = "Shodan / LeakIX 资产暴露"
    region = ExposureRegion.GLOBAL
    required_any_inputs = ("domain", "ip")
    required_env_vars = ()
    required_any_env_vars = ("SHODAN_API_KEY", "LEAKIX_API_KEY")

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        findings: list[ExposureFinding] = []
        errors: list[Exception] = []
        attempted = 0
        succeeded = 0

        if settings.shodan_api_key:
            attempted += 1
            try:
                findings.extend(
                    await self._collect_shodan(target, client, settings.shodan_api_key)
                )
                succeeded += 1
            except Exception as exc:
                errors.append(exc)

        if settings.leakix_api_key:
            attempted += 1
            try:
                findings.extend(
                    await self._collect_leakix(target, client, settings.leakix_api_key)
                )
                succeeded += 1
            except Exception as exc:
                errors.append(exc)

        if attempted > 0 and succeeded == 0 and errors:
            raise errors[-1]
        return findings

    async def _collect_shodan(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        api_key: str,
    ) -> list[ExposureFinding]:
        findings: list[ExposureFinding] = []

        if target.ip:
            response = await client.get(
                f"https://api.shodan.io/shodan/host/{target.ip}",
                params={"key": api_key},
            )
            if response.status_code != 404:
                response.raise_for_status()
                payload = response.json()
                if isinstance(payload, dict):
                    ports = payload.get("ports") or []
                    vulns = payload.get("vulns") or []
                    org = str(payload.get("org") or "未知组织").strip()
                    services = []
                    for svc in payload.get("data") or []:
                        if isinstance(svc, dict) and svc.get("product"):
                            services.append(f"{svc.get('port')}/{svc.get('product')}")
                    risk = RiskLevel.HIGH if vulns else RiskLevel.MEDIUM
                    exposed_fields = ["ip", "open_ports"]
                    if vulns:
                        exposed_fields.append("vulns")
                    detail = (
                        f"组织：{org} | 开放端口：{ports} | "
                        f"识别服务：{', '.join(services) if services else '无'} | "
                        f"漏洞数量：{len(vulns)}"
                    )
                    findings.append(
                        ExposureFinding(
                            module=self.name,
                            region=self.region,
                            category="asset_exposure",
                            title=f"Shodan 主机端口与漏洞暴露（{target.ip}）",
                            detail=detail,
                            reference_url=f"https://www.shodan.io/host/{target.ip}",
                            risk_level=risk,
                            source_name="Shodan",
                            exposed_fields=exposed_fields,
                            observed_at=None,
                        )
                    )

        if target.domain:
            response = await client.get(
                "https://api.shodan.io/shodan/host/search",
                params={"key": api_key, "query": f"hostname:{target.domain}"},
            )
            if response.status_code != 404:
                response.raise_for_status()
                payload = response.json()
                matches = payload.get("matches") if isinstance(payload, dict) else None
                if isinstance(matches, list):
                    for match in matches[:10]:
                        if not isinstance(match, dict):
                            continue
                        ip_str = str(match.get("ip_str") or "").strip()
                        port = match.get("port")
                        product = str(match.get("product") or "unknown").strip()
                        if not ip_str:
                            continue
                        findings.append(
                            ExposureFinding(
                                module=self.name,
                                region=self.region,
                                category="asset_exposure",
                                title=f"Shodan 域名关联主机暴露（{target.domain}）",
                                detail=f"主机 IP：{ip_str} | 端口：{port} | 服务指纹：{product}",
                                reference_url=f"https://www.shodan.io/host/{ip_str}",
                                risk_level=RiskLevel.MEDIUM,
                                source_name="Shodan",
                                exposed_fields=["domain", "ip", "open_ports"],
                                observed_at=None,
                            )
                        )
        return findings

    async def _collect_leakix(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        api_key: str,
    ) -> list[ExposureFinding]:
        headers = {"api-key": api_key, "Accept": "application/json"}
        queries = [item for item in (target.ip, target.domain) if item]
        findings: list[ExposureFinding] = []

        for q_val in queries:
            response = await client.get(
                "https://leakix.net/search",
                headers=headers,
                params={"scope": "leak", "q": q_val},
            )
            if response.status_code == 404:
                continue
            response.raise_for_status()
            payload = response.json()
            if not isinstance(payload, list):
                continue

            for item in payload[:15]:
                if not isinstance(item, dict):
                    continue
                ip_str = str(item.get("ip") or q_val).strip()
                port = str(item.get("port") or "").strip()
                event_source = str(item.get("event_source") or "LeakIX Event").strip()
                summary = str(item.get("summary") or "检测到公开服务泄漏事件。").strip()
                observed_at = str(item.get("time") or "").strip() or None
                ref_url = (
                    f"https://leakix.net/host/{ip_str}"
                    if ip_str
                    else "https://leakix.net/"
                )
                findings.append(
                    ExposureFinding(
                        module=self.name,
                        region=self.region,
                        category="service_leak",
                        title=f"LeakIX 泄漏告警：{event_source}",
                        detail=f"主机：{ip_str} | 端口：{port or '-'} | 摘要：{summary}",
                        reference_url=ref_url,
                        risk_level=RiskLevel.HIGH,
                        source_name="LeakIX",
                        exposed_fields=["service_leak", "ip", "open_ports"],
                        observed_at=observed_at,
                    )
                )
        return findings
