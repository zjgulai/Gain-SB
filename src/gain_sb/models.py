"""Pydantic v2 data models and masking helpers for Gain-SB."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator

_PHONE_PATTERN = re.compile(r"^[+\d][\d\s\-()]{4,24}$")
_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DOMAIN_PATTERN = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_CONTROL_CHARS = ("\r", "\n", "\t")


class ExposureRegion(str, Enum):
    """Geographic classification of an exposure finding."""

    DOMESTIC = "domestic"
    OVERSEAS = "overseas"
    GLOBAL = "global"


class RiskLevel(str, Enum):
    """Relative manual-review priority for an exposure finding."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class RemediationStatus(str, Enum):
    """Manual remediation tracking status for an exposure finding."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    MITIGATED = "mitigated"
    FALSE_POSITIVE = "false_positive"


RISK_PRIORITY: dict[RiskLevel, int] = {
    RiskLevel.HIGH: 0,
    RiskLevel.MEDIUM: 1,
    RiskLevel.LOW: 2,
    RiskLevel.INFO: 3,
}


class CollectorStatus(str, Enum):
    """Execution outcome status for an individual collector run."""

    OK = "ok"
    NO_FINDINGS = "no_findings"
    SKIPPED_MISSING_KEY = "skipped_missing_key"
    SKIPPED_MISSING_INPUT = "skipped_missing_input"
    SKIPPED_MISSING_DEPENDENCY = "skipped_missing_dependency"
    RATE_LIMITED = "rate_limited"
    ERROR = "error"


def _mask_token(value: str) -> str:
    """Mask an arbitrary token without exposing its full raw content."""
    if len(value) <= 1:
        return "*"
    if len(value) == 2:
        return f"{value[0]}*"
    return f"{value[0]}***{value[-1]}"


def _mask_phone(phone: str) -> str:
    """Mask a phone number while keeping limited routing context."""
    prefix = "+" if phone.startswith("+") else ""
    digits = "".join(ch for ch in phone if ch.isdigit())
    if len(digits) > 9:
        keep_head = 5 if prefix else 3
        return f"{prefix}{digits[:keep_head]}****{digits[-4:]}"
    if len(digits) >= 7:
        return f"{prefix}{digits[:2]}****{digits[-2:]}"
    return f"{prefix}{'*' * len(digits)}"


def _mask_domain(domain: str) -> str:
    """Mask domain labels while retaining the top-level domain."""
    parts = domain.split(".")
    if len(parts) < 2:
        return _mask_token(domain)
    masked_labels = [_mask_token(part) for part in parts[:-1]]
    return ".".join([*masked_labels, parts[-1]])


def _mask_email(email: str) -> str:
    """Mask both the local part and domain label of an email address."""
    local, domain = email.rsplit("@", 1)
    return f"{_mask_token(local)}@{_mask_domain(domain)}"


def _mask_ip(ip_str: str) -> str:
    """Mask an IPv4 or IPv6 address while preserving rough network prefix."""
    if "." in ip_str:
        octets = ip_str.split(".")
        return f"{octets[0]}.{octets[1]}.***.***"
    parts = ipaddress.IPv6Address(ip_str).exploded.split(":")
    return f"{parts[0]}:{parts[1]}:****:****"


class AuditTarget(BaseModel):
    """User-supplied target identifiers for local compliance self-audit."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    phone: str | None = None
    email: str | None = None
    username: str | None = None
    domain: str | None = None
    ip: str | None = None

    @field_validator("name", "phone", "email", "username", "domain", "ip", mode="before")
    @classmethod
    def _strip_and_empty_to_none(cls, value: object) -> object:
        if isinstance(value, str):
            cleaned = value.strip()
            return cleaned or None
        return value

    @field_validator("name", "username")
    @classmethod
    def _validate_short_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if len(value) > 64:
            raise ValueError("Value must not exceed 64 characters")
        if any(ch in value for ch in _CONTROL_CHARS):
            raise ValueError("Value must not contain control characters")
        return value

    @field_validator("phone")
    @classmethod
    def _validate_phone(cls, value: str | None) -> str | None:
        if value is None:
            return None
        digits_count = sum(ch.isdigit() for ch in value)
        if not _PHONE_PATTERN.match(value) or not (5 <= digits_count <= 20):
            raise ValueError("Invalid phone number format")
        return value

    @field_validator("email")
    @classmethod
    def _validate_email(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _EMAIL_PATTERN.match(value):
            raise ValueError("Invalid email format")
        return value

    @field_validator("domain")
    @classmethod
    def _validate_domain(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.lower()
        if not _DOMAIN_PATTERN.match(normalized):
            raise ValueError("Invalid domain format")
        return normalized

    @field_validator("ip")
    @classmethod
    def _validate_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError("Invalid IPv4 or IPv6 address") from exc

    def has_any_target(self) -> bool:
        """Return True when at least one audit identifier is set."""
        return any((self.name, self.phone, self.email, self.username, self.domain, self.ip))

    def masked_fields(self) -> dict[str, str]:
        """Return a mapping of populated field names to masked display values."""
        masked: dict[str, str] = {}
        if self.name is not None:
            masked["name"] = _mask_token(self.name)
        if self.phone is not None:
            masked["phone"] = _mask_phone(self.phone)
        if self.email is not None:
            masked["email"] = _mask_email(self.email)
        if self.username is not None:
            masked["username"] = _mask_token(self.username)
        if self.domain is not None:
            masked["domain"] = _mask_domain(self.domain)
        if self.ip is not None:
            masked["ip"] = _mask_ip(self.ip)
        return masked

    def masked_summary(self) -> str:
        """Return a single-line masked summary suitable for logs and reports."""
        fields = self.masked_fields()
        if not fields:
            return "(none)"
        return ", ".join(f"{key}={val}" for key, val in fields.items())


class ExposureFinding(BaseModel):
    """Structured output record from an offline, passive, or API audit check."""

    model_config = ConfigDict(extra="forbid")

    module: str
    region: ExposureRegion
    category: str
    title: str
    detail: str
    reference_url: str | None = None
    risk_level: RiskLevel = RiskLevel.INFO
    source_name: str = ""
    exposed_fields: list[str] = Field(default_factory=list)
    observed_at: str | None = None

    def stable_key(self) -> str:
        """Return a deterministic 16-char SHA-256 key identifying this finding."""
        raw = "|".join(
            [
                self.module.strip(),
                self.region.value,
                self.source_name.strip(),
                (self.reference_url or "").strip(),
                self.title.strip(),
            ]
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


class CollectorRunResult(BaseModel):
    """Execution receipt and findings produced by one collector."""

    model_config = ConfigDict(extra="forbid")

    collector_name: str
    region: ExposureRegion
    status: CollectorStatus
    duration_ms: float
    findings: list[ExposureFinding] = Field(default_factory=list)
    message: str = ""


class ScanReport(BaseModel):
    """Aggregated, deduplicated, and risk-sorted report from ScanEngine."""

    model_config = ConfigDict(extra="forbid")

    target_masked: str
    generated_at: str
    results: list[CollectorRunResult] = Field(default_factory=list)
    findings: list[ExposureFinding] = Field(default_factory=list)


class RegisteredService(BaseModel):
    """Service account inferred locally from read-only IMAP message headers."""

    model_config = ConfigDict(extra="forbid")

    domain: str
    sample_sender: str
    first_seen: str | None = None
    last_seen: str | None = None
    email_count: int = Field(ge=1)
    matched_categories: list[str] = Field(default_factory=list)
    breach_hits: list[str] = Field(default_factory=list)


class RunSummary(BaseModel):
    """Compact summary record for a persisted scan run."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    generated_at: str
    target_masked: str
    total_findings: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0


class RunDiff(BaseModel):
    """Comparison result between two persisted scan runs."""

    model_config = ConfigDict(extra="forbid")

    base_run_id: str
    target_run_id: str
    added: list[ExposureFinding] = Field(default_factory=list)
    resolved: list[ExposureFinding] = Field(default_factory=list)
    unchanged_count: int = 0
