"""IPQualityScore phone & email fraud/leak collector (requires IPQS_API_KEY)."""

from __future__ import annotations

from urllib.parse import quote

import httpx

from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel

_BASE_URL = "https://www.ipqualityscore.com/api/json"


class IPQSCollector(BaseCollector):
    """Query IPQualityScore official API without ever embedding the key in output."""

    name = "ipqs"
    display_name = "IPQualityScore 风险与泄露画像"
    region = ExposureRegion.OVERSEAS
    required_any_inputs = ("phone", "email")
    required_env_vars = ("IPQS_API_KEY",)

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        assert settings.ipqs_api_key is not None
        api_key = settings.ipqs_api_key
        findings: list[ExposureFinding] = []

        if target.phone:
            url = f"{_BASE_URL}/phone/{quote(api_key, safe='')}/{quote(target.phone, safe='')}"
            response = await client.get(url)
            if response.status_code != 404:
                response.raise_for_status()
                payload = response.json()
                if isinstance(payload, dict):
                    leaked = bool(payload.get("leaked"))
                    fraud_score = int(payload.get("fraud_score") or 0)
                    is_voip = bool(payload.get("VOIP"))
                    recent_abuse = bool(payload.get("recent_abuse"))
                    carrier_name = str(payload.get("carrier") or "未知").strip()
                    region_name = str(payload.get("region") or "未知").strip()
                    valid = bool(payload.get("valid"))

                    risk = (
                        RiskLevel.HIGH
                        if (leaked or fraud_score >= 75)
                        else (
                            RiskLevel.MEDIUM
                            if (recent_abuse or is_voip)
                            else RiskLevel.INFO
                        )
                    )
                    exposed_fields = ["phone"]
                    if leaked:
                        exposed_fields.append("leaked_record")
                    if is_voip:
                        exposed_fields.append("voip_flag")

                    findings.append(
                        ExposureFinding(
                            module=self.name,
                            region=self.region,
                            category="risk_intelligence",
                            title="IPQS 手机号风险与泄露画像",
                            detail=(
                                f"有效: {valid} | 泄露命中: {leaked} | 欺诈分: {fraud_score} | "
                                f"VoIP: {is_voip} | 近期滥用: {recent_abuse} | "
                                f"运营商: {carrier_name} | 区域: {region_name}"
                            ),
                            reference_url="https://www.ipqualityscore.com/",
                            risk_level=risk,
                            source_name="IPQualityScore",
                            exposed_fields=exposed_fields,
                            observed_at=None,
                        )
                    )

        if target.email:
            url = f"{_BASE_URL}/email/{quote(api_key, safe='')}/{quote(target.email, safe='')}"
            response = await client.get(url)
            if response.status_code != 404:
                response.raise_for_status()
                payload = response.json()
                if isinstance(payload, dict):
                    leaked = bool(payload.get("leaked"))
                    fraud_score = int(payload.get("fraud_score") or 0)
                    recent_abuse = bool(payload.get("recent_abuse"))
                    disposable = bool(payload.get("disposable"))
                    first_seen_raw = payload.get("first_seen")
                    observed_at: str | None = None
                    if isinstance(first_seen_raw, dict):
                        observed_at = (
                            str(first_seen_raw.get("iso") or "").strip()
                            or str(first_seen_raw.get("human") or "").strip()
                            or None
                        )
                    elif isinstance(first_seen_raw, str):
                        observed_at = first_seen_raw.strip() or None

                    risk = (
                        RiskLevel.HIGH
                        if (leaked or fraud_score >= 75)
                        else (
                            RiskLevel.MEDIUM
                            if (recent_abuse or disposable)
                            else RiskLevel.INFO
                        )
                    )
                    exposed_fields = ["email"]
                    if leaked:
                        exposed_fields.append("leaked_record")

                    findings.append(
                        ExposureFinding(
                            module=self.name,
                            region=self.region,
                            category="risk_intelligence",
                            title="IPQS 邮箱风险与泄露画像",
                            detail=(
                                f"泄露命中: {leaked} | 欺诈分: {fraud_score} | "
                                f"近期滥用: {recent_abuse} | 一次性邮箱: {disposable}"
                            ),
                            reference_url="https://www.ipqualityscore.com/",
                            risk_level=risk,
                            source_name="IPQualityScore",
                            exposed_fields=exposed_fields,
                            observed_at=observed_at,
                        )
                    )

        return findings
