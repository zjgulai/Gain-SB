"""Pure offline phone number metadata analysis using phonenumbers."""

from __future__ import annotations

import phonenumbers
from phonenumbers import PhoneNumberFormat, PhoneNumberType, carrier, geocoder
from phonenumbers.phonenumberutil import NumberParseException

from gain_sb.models import ExposureFinding, ExposureRegion, RiskLevel

_TYPE_LABELS: dict[int, tuple[str, str]] = {
    PhoneNumberType.MOBILE: ("MOBILE", "移动号码"),
    PhoneNumberType.FIXED_LINE: ("FIXED_LINE", "固定电话"),
    PhoneNumberType.FIXED_LINE_OR_MOBILE: ("FIXED_LINE_OR_MOBILE", "固话或移动"),
    PhoneNumberType.VOIP: ("VOIP", "VoIP 虚拟号"),
    PhoneNumberType.TOLL_FREE: ("TOLL_FREE", "免费电话"),
    PhoneNumberType.PREMIUM_RATE: ("PREMIUM_RATE", "付费号码"),
    PhoneNumberType.SHARED_COST: ("SHARED_COST", "共担费用号码"),
    PhoneNumberType.PERSONAL_NUMBER: ("PERSONAL_NUMBER", "个人号码"),
    PhoneNumberType.PAGER: ("PAGER", "寻呼号码"),
    PhoneNumberType.UAN: ("UAN", "统一接入号"),
    PhoneNumberType.VOICEMAIL: ("VOICEMAIL", "语音信箱"),
    PhoneNumberType.UNKNOWN: ("UNKNOWN", "未知类型"),
}


def _classify_region(country_code: int, region_code: str) -> ExposureRegion:
    if region_code == "CN" or country_code == 86:
        return ExposureRegion.DOMESTIC
    if region_code:
        return ExposureRegion.OVERSEAS
    return ExposureRegion.GLOBAL


def analyze_phone(phone: str, default_region: str = "CN") -> list[ExposureFinding]:
    """Parse phone metadata completely offline with zero network calls."""
    try:
        parsed = phonenumbers.parse(phone, default_region)
    except NumberParseException as exc:
        return [
            ExposureFinding(
                module="phone_meta",
                region=ExposureRegion.GLOBAL,
                category="phone_validation",
                title="号码格式无法解析",
                detail=f"离线解析失败（error_type={exc.error_type}），请检查国家码或数字格式。",
                reference_url=None,
                risk_level=RiskLevel.INFO,
            )
        ]

    is_possible = phonenumbers.is_possible_number(parsed)
    is_valid = phonenumbers.is_valid_number(parsed)
    region_code = phonenumbers.region_code_for_number(parsed) or ""
    region = _classify_region(parsed.country_code, region_code)

    if not is_valid:
        return [
            ExposureFinding(
                module="phone_meta",
                region=region,
                category="phone_validation",
                title="无效电话号码",
                detail=(
                    f"离线号段校验未通过（possible={is_possible}, valid=False, "
                    f"country_code=+{parsed.country_code}）。"
                ),
                reference_url=None,
                risk_level=RiskLevel.INFO,
            )
        ]

    e164 = phonenumbers.format_number(parsed, PhoneNumberFormat.E164)
    country_code = f"+{parsed.country_code}"
    location = (
        geocoder.description_for_number(parsed, "zh-CN")
        or geocoder.description_for_number(parsed, "en")
        or "未知"
    )
    carrier_name = (
        carrier.name_for_number(parsed, "zh-CN")
        or carrier.name_for_number(parsed, "en")
        or "未知/固话"
    )
    num_type = phonenumbers.number_type(parsed)
    type_code, type_label = _TYPE_LABELS.get(num_type, ("UNKNOWN", "未知类型"))
    risk = (
        RiskLevel.LOW
        if num_type in (PhoneNumberType.MOBILE, PhoneNumberType.VOIP)
        else RiskLevel.INFO
    )

    detail = (
        f"E.164: {e164} | 国家/地区码: {country_code} ({region_code or '未知'}) | "
        f"归属地: {location} | 运营商: {carrier_name} | "
        f"类型: {type_label} ({type_code}) | 校验: valid=True, possible={is_possible}"
    )

    return [
        ExposureFinding(
            module="phone_meta",
            region=region,
            category="phone_metadata",
            title="离线手机号段与归属元数据",
            detail=detail,
            reference_url=None,
            risk_level=risk,
        )
    ]
