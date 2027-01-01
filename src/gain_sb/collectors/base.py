"""Abstract base class and execution guardrails for async collectors."""

from __future__ import annotations

import shutil
import time
from abc import ABC, abstractmethod

import httpx

from gain_sb.config import Settings
from gain_sb.models import (
    AuditTarget,
    CollectorRunResult,
    CollectorStatus,
    ExposureFinding,
    ExposureRegion,
)


def _is_rate_limited(exc: httpx.HTTPStatusError) -> bool:
    status = exc.response.status_code
    if status == 429:
        return True
    if status == 403 and exc.response.headers.get("x-ratelimit-remaining") == "0":
        return True
    return False


class BaseCollector(ABC):
    """Base contract for official public API exposure collectors."""

    name: str
    display_name: str
    region: ExposureRegion
    required_any_inputs: tuple[str, ...]
    required_env_vars: tuple[str, ...] = ()
    required_any_env_vars: tuple[str, ...] = ()
    optional_env_vars: tuple[str, ...] = ()
    required_binary: str | None = None

    def has_required_inputs(self, target: AuditTarget) -> bool:
        """Return True if at least one required identifier is present."""
        if not self.required_any_inputs:
            return True
        return any(bool(getattr(target, field, None)) for field in self.required_any_inputs)

    def missing_env_vars(self, settings: Settings) -> list[str]:
        """Return names of required env vars that are currently unset."""
        return [
            env_var
            for env_var in self.required_env_vars
            if not settings.get_env_value(env_var)
        ]

    def has_any_required_env_vars(self, settings: Settings) -> bool:
        """Return True when required_any_env_vars is empty or any listed var is set."""
        if not self.required_any_env_vars:
            return True
        return any(bool(settings.get_env_value(var)) for var in self.required_any_env_vars)

    def is_binary_installed(self) -> bool:
        """Return True when no external binary is needed or shutil.which locates it."""
        if not self.required_binary:
            return True
        return shutil.which(self.required_binary) is not None

    async def run(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> CollectorRunResult:
        """Run pre-checks, execute collection, and normalize error outcomes."""
        if not self.has_required_inputs(target):
            needed = "/".join(self.required_any_inputs)
            return CollectorRunResult(
                collector_name=self.name,
                region=self.region,
                status=CollectorStatus.SKIPPED_MISSING_INPUT,
                duration_ms=0.0,
                message=f"缺少输入字段（需至少提供：{needed}）",
            )

        if self.required_binary and not self.is_binary_installed():
            return CollectorRunResult(
                collector_name=self.name,
                region=self.region,
                status=CollectorStatus.SKIPPED_MISSING_DEPENDENCY,
                duration_ms=0.0,
                message=(
                    f"未检测到本地依赖：{self.required_binary}"
                    f"（请执行 pip install {self.required_binary}）"
                ),
            )

        missing_keys = self.missing_env_vars(settings)
        if missing_keys:
            return CollectorRunResult(
                collector_name=self.name,
                region=self.region,
                status=CollectorStatus.SKIPPED_MISSING_KEY,
                duration_ms=0.0,
                message=f"未配置必需密钥：{', '.join(missing_keys)}",
            )

        if self.required_any_env_vars and not self.has_any_required_env_vars(settings):
            return CollectorRunResult(
                collector_name=self.name,
                region=self.region,
                status=CollectorStatus.SKIPPED_MISSING_KEY,
                duration_ms=0.0,
                message=f"未配置任一可用密钥：{' / '.join(self.required_any_env_vars)}",
            )

        started = time.perf_counter()
        try:
            findings = await self._collect(target, client, settings)
        except httpx.HTTPStatusError as exc:
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            status_code = exc.response.status_code
            if _is_rate_limited(exc):
                return CollectorRunResult(
                    collector_name=self.name,
                    region=self.region,
                    status=CollectorStatus.RATE_LIMITED,
                    duration_ms=elapsed_ms,
                    message=f"上游接口限流（HTTP {status_code}）",
                )
            return CollectorRunResult(
                collector_name=self.name,
                region=self.region,
                status=CollectorStatus.ERROR,
                duration_ms=elapsed_ms,
                message=f"上游接口异常（HTTP {status_code}）",
            )
        except httpx.TimeoutException:
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            return CollectorRunResult(
                collector_name=self.name,
                region=self.region,
                status=CollectorStatus.ERROR,
                duration_ms=elapsed_ms,
                message="请求超时",
            )
        except httpx.RequestError as exc:
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            return CollectorRunResult(
                collector_name=self.name,
                region=self.region,
                status=CollectorStatus.ERROR,
                duration_ms=elapsed_ms,
                message=f"网络请求失败（{type(exc).__name__}）",
            )
        except Exception as exc:  # pragma: no cover - defensive isolation
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            return CollectorRunResult(
                collector_name=self.name,
                region=self.region,
                status=CollectorStatus.ERROR,
                duration_ms=elapsed_ms,
                message=f"采集异常（{type(exc).__name__}）",
            )

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        if not findings:
            return CollectorRunResult(
                collector_name=self.name,
                region=self.region,
                status=CollectorStatus.NO_FINDINGS,
                duration_ms=elapsed_ms,
                findings=[],
                message="未发现公开暴露记录",
            )

        return CollectorRunResult(
            collector_name=self.name,
            region=self.region,
            status=CollectorStatus.OK,
            duration_ms=elapsed_ms,
            findings=findings,
            message=f"命中 {len(findings)} 条记录",
        )

    @abstractmethod
    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        """Collect normalized exposure findings from the upstream API."""
