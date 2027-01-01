"""Passive and offline self-audit modules for Gain-SB."""

from gain_sb.modules.dork_builder import build_passive_dorks
from gain_sb.modules.imap_audit import (
    audit_mailbox_registrations,
    cross_check_breached_domains,
    normalize_registrable_domain,
)
from gain_sb.modules.phone_meta import analyze_phone

__all__ = [
    "analyze_phone",
    "audit_mailbox_registrations",
    "build_passive_dorks",
    "cross_check_breached_domains",
    "normalize_registrable_domain",
]
