"""Local JSON profile and manual receipt importers for Gain-SB."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from gain_sb.models import (
    AuditTarget,
    ExposureFinding,
    ExposureRegion,
    RiskLevel,
)

_PROFILE_FIELDS: tuple[str, ...] = (
    "name",
    "phone",
    "email",
    "username",
    "domain",
    "ip",
)

_RECEIPT_SLOTS: dict[str, tuple[ExposureRegion, str]] = {
    "miit_yizhengtongcha": (
        ExposureRegion.DOMESTIC,
        "工信部「一证通查 2.0」实名绑定 App 明细",
    ),
    "google_results_about_you": (
        ExposureRegion.OVERSEAS,
        "Google「关于你的搜索结果」监测命中 URL",
    ),
    "cn_public_records": (
        ExposureRegion.DOMESTIC,
        "国家企业信用信息公示/裁判文书/单位公示人工核验",
    ),
    "data_brokers": (
        ExposureRegion.OVERSEAS,
        "海外 Data Brokers 如 Whitepages/Spokeo 等核验与下架记录",
    ),
}


def _build_profile_template() -> dict[str, str]:
    return {
        "name": "",
        "phone": "",
        "email": "",
        "username": "",
        "domain": "",
        "ip": "",
        "known_passwords_note": (
            "严禁在此处或任何本地配置文件中填写明文密码！"
            "本字段仅作备注提醒；如核验发现历史泄露，请直接通过密码管理器修改密码并开启双因素认证。"
        ),
    }


def _build_manual_receipts_template() -> dict[str, list[dict[str, Any]]]:
    return {
        "miit_yizhengtongcha": [
            {
                "_example": True,
                "region": ExposureRegion.DOMESTIC.value,
                "category": "miit_yizhengtongcha",
                "title": "示例：一证通查 2.0 绑定核验（将 _example 改为 false 后生效）",
                "detail": "工信部「一证通查 2.0」实名绑定 App 明细示例，请替换为本人实际核验结果。",
                "source_name": _RECEIPT_SLOTS["miit_yizhengtongcha"][1],
                "reference_url": "",
                "risk_level": RiskLevel.INFO.value,
                "exposed_fields": ["phone"],
                "observed_at": "2027-01-01",
            }
        ],
        "google_results_about_you": [
            {
                "_example": True,
                "region": ExposureRegion.OVERSEAS.value,
                "category": "google_results_about_you",
                "title": "示例：Google 搜索结果监测命中（将 _example 改为 false 后生效）",
                "detail": "Google「关于你的搜索结果」监测命中 URL 示例，请替换为实际命中与移除申请状态。",
                "source_name": _RECEIPT_SLOTS["google_results_about_you"][1],
                "reference_url": "https://example.com/results-about-you",
                "risk_level": RiskLevel.INFO.value,
                "exposed_fields": ["email"],
                "observed_at": "2027-01-01",
            }
        ],
        "cn_public_records": [
            {
                "_example": True,
                "region": ExposureRegion.DOMESTIC.value,
                "category": "cn_public_records",
                "title": "示例：境内公开记录人工核验（将 _example 改为 false 后生效）",
                "detail": "国家企业信用信息公示/裁判文书/单位公示人工核验示例，请替换为实际核验记录。",
                "source_name": _RECEIPT_SLOTS["cn_public_records"][1],
                "reference_url": "",
                "risk_level": RiskLevel.INFO.value,
                "exposed_fields": ["name"],
                "observed_at": "2027-01-01",
            }
        ],
        "data_brokers": [
            {
                "_example": True,
                "region": ExposureRegion.OVERSEAS.value,
                "category": "data_brokers",
                "title": "示例：海外 Data Broker 核验与下架（将 _example 改为 false 后生效）",
                "detail": "海外 Data Brokers 如 Whitepages/Spokeo 等核验与下架记录示例。",
                "source_name": _RECEIPT_SLOTS["data_brokers"][1],
                "reference_url": "https://example.com/broker-opt-out",
                "risk_level": RiskLevel.INFO.value,
                "exposed_fields": ["name", "phone"],
                "observed_at": "2027-01-01",
            }
        ],
    }


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _read_json_dict(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return data


def _normalize_optional_str(value: Any) -> str | None:
    if isinstance(value, str):
        return value.strip() or None
    return value


def create_local_templates(data_dir: Path, force: bool = False) -> dict[str, Path]:
    """Create local profile and manual receipt JSON templates in data_dir."""
    data_dir.mkdir(parents=True, exist_ok=True)
    profile_path = data_dir / "profile.local.json"
    receipts_path = data_dir / "manual_receipts.local.json"

    if force or not profile_path.exists():
        _write_json(profile_path, _build_profile_template())
    if force or not receipts_path.exists():
        _write_json(receipts_path, _build_manual_receipts_template())

    return {
        "profile": profile_path,
        "manual_receipts": receipts_path,
    }


def write_profile_json(data_dir: Path, target: AuditTarget) -> dict[str, Path]:
    """Write validated profile.local.json and keep existing manual receipts intact."""
    paths = create_local_templates(data_dir, force=False)
    payload = _build_profile_template()
    for field in _PROFILE_FIELDS:
        value = getattr(target, field)
        payload[field] = value if value is not None else ""
    _write_json(paths["profile"], payload)
    return paths


def load_profile(path: Path) -> AuditTarget:
    """Load and validate an AuditTarget from a local profile JSON file."""
    raw = _read_json_dict(path)
    target_data = {field: raw[field] for field in _PROFILE_FIELDS if field in raw}
    return AuditTarget.model_validate(target_data)


def load_manual_receipts(path: Path) -> list[ExposureFinding]:
    """Load active manual verification receipts as ExposureFinding records."""
    raw = _read_json_dict(path)
    findings: list[ExposureFinding] = []

    for slot_name, entries in raw.items():
        if slot_name.startswith("_") and not isinstance(entries, list):
            continue
        if not isinstance(entries, list):
            raise ValueError(f"Expected a list for slot '{slot_name}' in {path}")

        default_region, slot_label = _RECEIPT_SLOTS.get(
            slot_name,
            (ExposureRegion.GLOBAL, slot_name),
        )

        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError(
                    f"Expected a JSON object entry in slot '{slot_name}' in {path}"
                )
            if entry.get("_example") is True:
                continue

            raw_region = entry.get("region")
            region = ExposureRegion(raw_region) if raw_region else default_region

            raw_risk = entry.get("risk_level")
            risk_level = RiskLevel(
                "info" if raw_risk is None or raw_risk == "" else raw_risk
            )

            raw_fields = entry.get("exposed_fields")
            if raw_fields is None:
                exposed_fields: list[str] = []
            elif isinstance(raw_fields, list):
                exposed_fields = [str(item) for item in raw_fields]
            else:
                raise ValueError(
                    f"Expected a list for 'exposed_fields' in slot '{slot_name}' in {path}"
                )

            findings.append(
                ExposureFinding(
                    module="manual_receipt",
                    region=region,
                    category=entry.get("category") or slot_name,
                    title=entry.get("title") or slot_label,
                    detail=entry.get("detail") or "",
                    reference_url=_normalize_optional_str(entry.get("reference_url")),
                    risk_level=risk_level,
                    source_name=entry.get("source_name") or slot_label,
                    exposed_fields=exposed_fields,
                    observed_at=_normalize_optional_str(entry.get("observed_at")) or None,
                )
            )

    return findings
