"""Local read-only IMAP invisible-account auditor.

Strictly selects folders with readonly=True, peeks only FROM/SUBJECT/DATE headers,
never fetches message bodies, and never logs or persists mailbox credentials.
"""

from __future__ import annotations

import imaplib
from collections.abc import Callable
from email import message_from_bytes
from email.header import decode_header, make_header
from email.utils import parseaddr, parsedate_to_datetime
from typing import Any

from gain_sb.models import RegisteredService

_HEADER_FETCH_SPEC = "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])"

_TWO_LEVEL_SUFFIXES = frozenset(
    {
        "com.cn",
        "net.cn",
        "org.cn",
        "gov.cn",
        "edu.cn",
        "ac.cn",
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "com.hk",
        "org.hk",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.tw",
        "com.sg",
        "com.au",
        "co.kr",
    }
)

_PERSONAL_EMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "qq.com",
        "163.com",
        "126.com",
        "yeah.net",
        "sina.com",
        "sohu.com",
        "foxmail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "icloud.com",
        "yahoo.com",
        "proton.me",
        "protonmail.com",
    }
)

_SERVICE_LOCAL_PREFIXES = (
    "noreply",
    "no-reply",
    "no_reply",
    "service",
    "notification",
    "notifications",
    "security",
    "billing",
    "support",
    "account",
    "accounts",
)

_CATEGORY_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "registration",
        ("欢迎", "注册", "激活", "账号", "welcome", "registration", "account created", "sign up"),
    ),
    (
        "verification",
        ("验证", "verify", "confirm your", "verification"),
    ),
    (
        "billing",
        ("账单", "发票", "invoice", "receipt", "billing"),
    ),
)


def normalize_registrable_domain(domain: str) -> str:
    """Normalize mail subdomains to a registrable root domain."""
    cleaned = domain.strip().lower().strip(".")
    parts = [part for part in cleaned.split(".") if part]
    if len(parts) <= 2:
        return ".".join(parts)
    last_two = ".".join(parts[-2:])
    if last_two in _TWO_LEVEL_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _decode_mime_header(raw_value: str | None) -> str:
    if not raw_value:
        return ""
    try:
        return str(make_header(decode_header(raw_value))).strip()
    except Exception:
        return raw_value.strip()


def _parse_header_date(raw_date: str | None) -> str | None:
    if not raw_date:
        return None
    try:
        dt = parsedate_to_datetime(raw_date)
        return dt.strftime("%Y-%m-%d")
    except Exception:
        return None


def _match_categories(subject: str) -> list[str]:
    lowered = subject.lower()
    matched: list[str] = []
    for category, keywords in _CATEGORY_KEYWORDS:
        if any(keyword in lowered for keyword in keywords):
            matched.append(category)
    return matched


def _extract_header_bytes(fetch_data: list[Any]) -> bytes:
    for item in fetch_data:
        if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], (bytes, bytearray)):
            return bytes(item[1])
    return b""


def audit_mailbox_registrations(
    *,
    host: str,
    port: int = 993,
    user: str,
    password: str,
    folder: str = "INBOX",
    limit: int = 500,
    imap_factory: Callable[[str, int], Any] | None = None,
) -> list[RegisteredService]:
    """Read IMAP headers read-only to reconstruct registered service domains."""
    factory = imap_factory or imaplib.IMAP4_SSL
    conn = factory(host, port)
    try:
        conn.login(user, password)
        status, _ = conn.select(folder, readonly=True)
        if status != "OK":
            raise RuntimeError(f"无法以只读模式打开邮箱目录：{folder}")

        search_status, search_data = conn.search(None, "ALL")
        if search_status != "OK" or not search_data or not search_data[0]:
            return []

        all_ids = search_data[0].split()
        target_ids = all_ids[-limit:] if limit > 0 else all_ids

        aggregated: dict[str, dict[str, Any]] = {}
        for msg_id in target_ids:
            msg_num = msg_id.decode("ascii", errors="ignore")
            if not msg_num:
                continue
            fetch_status, fetch_data = conn.fetch(msg_num, _HEADER_FETCH_SPEC)
            if fetch_status != "OK" or not fetch_data:
                continue
            raw_headers = _extract_header_bytes(fetch_data)
            if not raw_headers:
                continue

            msg = message_from_bytes(raw_headers)
            from_header = _decode_mime_header(msg.get("From"))
            subject = _decode_mime_header(msg.get("Subject"))
            date_str = _parse_header_date(_decode_mime_header(msg.get("Date")))

            _, addr = parseaddr(from_header)
            if "@" not in addr:
                continue
            local_part, raw_domain = addr.rsplit("@", 1)
            domain = normalize_registrable_domain(raw_domain)
            if not domain:
                continue

            matched = _match_categories(subject)
            if not matched:
                continue

            if domain in _PERSONAL_EMAIL_DOMAINS and not local_part.lower().startswith(
                _SERVICE_LOCAL_PREFIXES
            ):
                continue

            bucket = aggregated.get(domain)
            if bucket is None:
                aggregated[domain] = {
                    "sample_sender": addr.lower(),
                    "first_seen": date_str,
                    "last_seen": date_str,
                    "email_count": 1,
                    "categories": set(matched),
                }
            else:
                bucket["email_count"] += 1
                bucket["categories"].update(matched)
                if date_str:
                    if not bucket["first_seen"] or date_str < bucket["first_seen"]:
                        bucket["first_seen"] = date_str
                    if not bucket["last_seen"] or date_str > bucket["last_seen"]:
                        bucket["last_seen"] = date_str

        services = [
            RegisteredService(
                domain=domain,
                sample_sender=data["sample_sender"],
                first_seen=data["first_seen"],
                last_seen=data["last_seen"],
                email_count=data["email_count"],
                matched_categories=sorted(data["categories"]),
                breach_hits=[],
            )
            for domain, data in aggregated.items()
        ]
        return sorted(
            services,
            key=lambda svc: (svc.first_seen or "9999-99-99", svc.domain),
        )
    finally:
        try:
            conn.logout()
        except Exception:
            pass


def cross_check_breached_domains(
    services: list[RegisteredService],
    known_breach_domains: set[str],
) -> list[RegisteredService]:
    """Cross-check discovered service domains against known breach domains."""
    normalized_breaches = {
        normalize_registrable_domain(item)
        for item in known_breach_domains
        if item and item.strip()
    }
    checked: list[RegisteredService] = []
    for svc in services:
        hits = sorted(d for d in normalized_breaches if d == svc.domain)
        checked.append(svc.model_copy(update={"breach_hits": hits}))
    return checked
