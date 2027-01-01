"""Configuration loading and secret masking helpers for Gain-SB."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from dotenv import dotenv_values
from pydantic import BaseModel, ConfigDict, Field, field_validator

DEFAULT_CN_ENT_API_URL = "https://open.api.tianyancha.com/services/open/search/2.0"

ENV_TO_FIELD: dict[str, str] = {
    "GITHUB_TOKEN": "github_token",
    "HIBP_API_KEY": "hibp_api_key",
    "SERPER_API_KEY": "serper_api_key",
    "SERPAPI_API_KEY": "serpapi_api_key",
    "BOCHA_API_KEY": "bocha_api_key",
    "IPQS_API_KEY": "ipqs_api_key",
    "DEHASHED_API_KEY": "dehashed_api_key",
    "OSINT_INDUSTRIES_API_KEY": "osint_industries_api_key",
    "SHODAN_API_KEY": "shodan_api_key",
    "LEAKIX_API_KEY": "leakix_api_key",
    "URLSCAN_API_KEY": "urlscan_api_key",
    "CN_ENT_API_TOKEN": "cn_ent_api_token",
    "CN_ENT_API_URL": "cn_ent_api_url",
    "IMAP_HOST": "imap_host",
    "IMAP_PORT": "imap_port",
    "IMAP_USER": "imap_user",
    "IMAP_PASSWORD": "imap_password",
    "MAIGRET_TOP_SITES": "maigret_top_sites",
    "MAIGRET_TIMEOUT": "maigret_timeout",
    "GAIN_SB_TIMEOUT": "timeout",
    "GAIN_SB_CONCURRENCY": "concurrency",
    "GAIN_SB_PROXY": "gain_sb_proxy",
}

_OPTIONAL_STR_FIELDS = (
    "github_token",
    "hibp_api_key",
    "serper_api_key",
    "serpapi_api_key",
    "bocha_api_key",
    "ipqs_api_key",
    "dehashed_api_key",
    "osint_industries_api_key",
    "shodan_api_key",
    "leakix_api_key",
    "urlscan_api_key",
    "cn_ent_api_token",
    "imap_host",
    "imap_user",
    "imap_password",
    "gain_sb_proxy",
)

_DEFAULTED_ENV_FIELDS = {
    "cn_ent_api_url",
    "imap_port",
    "maigret_top_sites",
    "maigret_timeout",
    "timeout",
    "concurrency",
}


def mask_secret(value: str | None) -> str:
    """Return a masked display string for an optional API key or token."""
    if value is None:
        return "Not Set"
    cleaned = value.strip()
    if not cleaned:
        return "Not Set"
    if len(cleaned) <= 4:
        return "Configured (****)"
    return f"Configured (****{cleaned[-4:]})"


def mask_proxy_url(proxy_url: str | None) -> str:
    """Return a safe proxy display string with credentials redacted."""
    if proxy_url is None:
        return "Not Set"
    cleaned = proxy_url.strip()
    if not cleaned:
        return "Not Set"
    parts = urlsplit(cleaned)
    if not parts.scheme or not parts.hostname:
        return "Configured (****)"
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    try:
        port_str = f":{parts.port}" if parts.port is not None else ""
    except ValueError:
        return "Configured (****)"
    if parts.username is not None or parts.password is not None:
        return f"{parts.scheme}://****@{host}{port_str}"
    return f"{parts.scheme}://{host}{port_str}"


class Settings(BaseModel):
    """Runtime settings loaded from local .env and environment variables."""

    model_config = ConfigDict(extra="forbid")

    github_token: str | None = None
    hibp_api_key: str | None = None
    serper_api_key: str | None = None
    serpapi_api_key: str | None = None
    bocha_api_key: str | None = None
    ipqs_api_key: str | None = None
    dehashed_api_key: str | None = None
    osint_industries_api_key: str | None = None
    shodan_api_key: str | None = None
    leakix_api_key: str | None = None
    urlscan_api_key: str | None = None
    cn_ent_api_token: str | None = None
    cn_ent_api_url: str = DEFAULT_CN_ENT_API_URL
    imap_host: str | None = None
    imap_port: int = Field(default=993, ge=1, le=65535)
    imap_user: str | None = None
    imap_password: str | None = None
    maigret_top_sites: int = Field(default=100, ge=1, le=3000)
    maigret_timeout: int = Field(default=10, ge=1, le=120)
    timeout: float = Field(default=15.0, gt=0.0, le=120.0)
    concurrency: int = Field(default=6, ge=1, le=32)
    gain_sb_proxy: str | None = None

    def __init__(
        self,
        _env_file: Path | str | None = ".env",
        _environ: Mapping[str, str] | None = None,
        **data: Any,
    ) -> None:
        merged: dict[str, Any] = {}
        if _env_file is not None:
            env_path = Path(_env_file)
            if env_path.is_file():
                for env_key, raw_val in dotenv_values(env_path).items():
                    field = ENV_TO_FIELD.get(env_key)
                    if field is None or raw_val is None:
                        continue
                    if field in _DEFAULTED_ENV_FIELDS and not str(raw_val).strip():
                        continue
                    merged[field] = raw_val

        source_env = os.environ if _environ is None else _environ
        for env_key, field in ENV_TO_FIELD.items():
            if env_key not in source_env:
                continue
            raw_val = source_env[env_key]
            if field in _DEFAULTED_ENV_FIELDS and not str(raw_val).strip():
                continue
            merged[field] = raw_val

        merged.update(data)
        super().__init__(**merged)

    @field_validator(*_OPTIONAL_STR_FIELDS, mode="before")
    @classmethod
    def _clean_optional_str(cls, value: object) -> object:
        if isinstance(value, str):
            cleaned = value.strip()
            return cleaned or None
        return value

    @field_validator("cn_ent_api_url", mode="before")
    @classmethod
    def _clean_url(cls, value: object) -> object:
        if isinstance(value, str):
            cleaned = value.strip()
            return cleaned or DEFAULT_CN_ENT_API_URL
        return value

    @classmethod
    def load(
        cls,
        env_file: Path | str | None = ".env",
        environ: Mapping[str, str] | None = None,
    ) -> Settings:
        """Explicitly construct settings from an env file and environment map."""
        return cls(_env_file=env_file, _environ=environ)

    def get_env_value(self, env_var: str) -> str | None:
        """Look up a configured secret or setting value by env variable name."""
        field = ENV_TO_FIELD.get(env_var)
        if field is None:
            return None
        value = getattr(self, field)
        if value is None:
            return None
        return str(value)
