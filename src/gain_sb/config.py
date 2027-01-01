"""Configuration loading and secret masking helpers for Gain-SB."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from dotenv import dotenv_values
from pydantic import BaseModel, ConfigDict, Field, field_validator

ENV_TO_FIELD: dict[str, str] = {
    "GITHUB_TOKEN": "github_token",
    "HIBP_API_KEY": "hibp_api_key",
    "SERPER_API_KEY": "serper_api_key",
    "SERPAPI_API_KEY": "serpapi_api_key",
    "BOCHA_API_KEY": "bocha_api_key",
    "GAIN_SB_TIMEOUT": "timeout",
    "GAIN_SB_CONCURRENCY": "concurrency",
}

_SECRET_FIELDS = (
    "github_token",
    "hibp_api_key",
    "serper_api_key",
    "serpapi_api_key",
    "bocha_api_key",
)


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


class Settings(BaseModel):
    """Runtime settings loaded from local .env and environment variables."""

    model_config = ConfigDict(extra="forbid")

    github_token: str | None = None
    hibp_api_key: str | None = None
    serper_api_key: str | None = None
    serpapi_api_key: str | None = None
    bocha_api_key: str | None = None
    timeout: float = Field(default=15.0, gt=0.0, le=120.0)
    concurrency: int = Field(default=6, ge=1, le=32)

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
                    if field is not None and raw_val is not None:
                        merged[field] = raw_val

        source_env = os.environ if _environ is None else _environ
        for env_key, field in ENV_TO_FIELD.items():
            if env_key in source_env:
                merged[field] = source_env[env_key]

        merged.update(data)
        super().__init__(**merged)

    @field_validator(*_SECRET_FIELDS, mode="before")
    @classmethod
    def _clean_secret(cls, value: object) -> object:
        if isinstance(value, str):
            cleaned = value.strip()
            return cleaned or None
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
