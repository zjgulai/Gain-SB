"""Domestic enterprise registry API collector (default: Tianyancha Open API)."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel

_TAG_RE = re.compile(r"<[^>]+>")


def _strip_html_tags(text: str) -> str:
    return _TAG_RE.sub("", text).strip()


def _format_establish_time(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, (int, float)) and value > 0:
        seconds = value / 1000.0 if value > 1e11 else float(value)
        return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%d")
    text = str(value).strip()
    return text or None


class CNEnterpriseCollector(BaseCollector):
    """Query configured domestic enterprise public registry API by person name."""

    name = "cn_enterprise"
    display_name = "国内企业工商公开信息"
    region = ExposureRegion.DOMESTIC
    required_any_inputs = ("name",)
    required_env_vars = ("CN_ENT_API_TOKEN",)

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        assert target.name is not None
        assert settings.cn_ent_api_token is not None

        response = await client.get(
            settings.cn_ent_api_url,
            headers={"Authorization": settings.cn_ent_api_token},
            params={"word": target.name},
        )
        if response.status_code == 404:
            return []
        response.raise_for_status()
        payload = response.json()

        items: list[object] = []
        if isinstance(payload, list):
            items = payload
        elif isinstance(payload, dict):
            result_obj = payload.get("result")
            if isinstance(result_obj, dict) and isinstance(result_obj.get("items"), list):
                items = result_obj["items"]
            elif isinstance(result_obj, list):
                items = result_obj

        findings: list[ExposureFinding] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            company_name = _strip_html_tags(str(item.get("name") or "未知企业"))
            legal_person = _strip_html_tags(str(item.get("legalPersonName") or ""))
            reg_status = str(item.get("regStatus") or "未知状态").strip()
            established_at = _format_establish_time(item.get("estiblishTime"))
            phone = str(item.get("phoneNumber") or "").strip()
            email = str(item.get("email") or "").strip()
            company_id = str(item.get("id") or "").strip()

            exposed_fields = ["company_association"]
            if legal_person:
                exposed_fields.append("legal_person")
            if phone:
                exposed_fields.append("phone")
            if email:
                exposed_fields.append("email")

            has_contact_exposure = bool(phone or email)
            risk = RiskLevel.HIGH if has_contact_exposure else RiskLevel.MEDIUM

            detail_parts = [
                f"企业：{company_name}",
                f"状态：{reg_status}",
            ]
            if legal_person:
                detail_parts.append(f"法定代表人：{legal_person}")
            if phone:
                detail_parts.append(f"公开联系电话：{phone}")
            if email:
                detail_parts.append(f"公开邮箱：{email}")
            if has_contact_exposure:
                detail_parts.append("提示：公开工商/年报记录可能外泄个人联系方式")

            ref_url = (
                f"https://www.tianyancha.com/company/{quote(company_id, safe='')}"
                if company_id
                else f"https://www.tianyancha.com/search?key={quote(company_name, safe='')}"
            )
            findings.append(
                ExposureFinding(
                    module=self.name,
                    region=self.region,
                    category="enterprise_registry",
                    title=f"工商关联企业：{company_name}",
                    detail=" | ".join(detail_parts),
                    reference_url=ref_url,
                    risk_level=risk,
                    source_name="国内企业工商开放平台",
                    exposed_fields=exposed_fields,
                    observed_at=established_at,
                )
            )
        return findings
