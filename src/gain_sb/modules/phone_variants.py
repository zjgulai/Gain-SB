"""Pure offline phone number format variant expander."""

from __future__ import annotations

import re

import phonenumbers
from phonenumbers import PhoneNumberFormat
from phonenumbers.phonenumberutil import NumberParseException
from pydantic import BaseModel, ConfigDict


class PhoneVariants(BaseModel):
    """Normalized phone number representations for high-recall searches."""

    model_config = ConfigDict(extra="forbid")

    raw: str
    e164: str
    e164_digits: str
    national_digits: str
    hyphen_format: str
    space_format: str
    is_cn_mobile: bool = False


def expand_phone_variants(phone: str, default_region: str = "CN") -> PhoneVariants:
    """Expand a phone number into common search variants completely offline."""
    cleaned = phone.strip()
    compact = "".join(cleaned.split())
    fallback = PhoneVariants(
        raw=cleaned,
        e164=compact,
        e164_digits=compact,
        national_digits=compact,
        hyphen_format=compact,
        space_format=compact,
        is_cn_mobile=False,
    )
    if not cleaned:
        return fallback

    try:
        parsed = phonenumbers.parse(cleaned, default_region)
    except NumberParseException:
        return fallback

    if not phonenumbers.is_possible_number(parsed):
        return fallback

    e164 = phonenumbers.format_number(parsed, PhoneNumberFormat.E164)
    e164_digits = e164.lstrip("+")
    nsn = phonenumbers.national_significant_number(parsed)

    if parsed.country_code == 86 and len(nsn) == 11 and nsn.startswith("1"):
        return PhoneVariants(
            raw=cleaned,
            e164=f"+86{nsn}",
            e164_digits=f"86{nsn}",
            national_digits=nsn,
            hyphen_format=f"{nsn[:3]}-{nsn[3:7]}-{nsn[7:]}",
            space_format=f"{nsn[:3]} {nsn[3:7]} {nsn[7:]}",
            is_cn_mobile=True,
        )

    nat_formatted = phonenumbers.format_number(
        parsed, PhoneNumberFormat.NATIONAL
    ).strip()
    national_digits = "".join(ch for ch in nat_formatted if ch.isdigit()) or nsn
    hyphen_format = re.sub(r"[\s()]+", "-", nat_formatted).strip("-")
    space_format = re.sub(r"[-()\s]+", " ", nat_formatted).strip()

    return PhoneVariants(
        raw=cleaned,
        e164=e164,
        e164_digits=e164_digits,
        national_digits=national_digits,
        hyphen_format=hyphen_format or national_digits,
        space_format=space_format or national_digits,
        is_cn_mobile=False,
    )
