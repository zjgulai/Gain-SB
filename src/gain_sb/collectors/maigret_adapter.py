"""Optional local Maigret CLI adapter (skips cleanly if not installed)."""

from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path

import httpx

from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel

_TOTAL_TIMEOUT_SECONDS = 90.0


class MaigretCollector(BaseCollector):
    """Run local maigret CLI in a temp directory when installed."""

    name = "maigret"
    display_name = "Maigret 跨站用户名检测（本地 CLI）"
    region = ExposureRegion.OVERSEAS
    required_any_inputs = ("username",)
    required_env_vars = ()
    required_binary = "maigret"

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        assert target.username is not None
        with tempfile.TemporaryDirectory(prefix="gain_sb_maigret_") as tmpdir:
            proc = await asyncio.create_subprocess_exec(
                "maigret",
                target.username,
                "--top-sites",
                str(settings.maigret_top_sites),
                "--timeout",
                str(settings.maigret_timeout),
                "--json",
                "simple",
                "--folderoutput",
                tmpdir,
                "--no-progressbar",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                await asyncio.wait_for(
                    proc.communicate(), timeout=_TOTAL_TIMEOUT_SECONDS
                )
            except asyncio.TimeoutError:
                proc.kill()
                await proc.communicate()
                raise

            findings: list[ExposureFinding] = []
            for json_file in sorted(Path(tmpdir).glob("*.json")):
                try:
                    payload = json.loads(json_file.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if not isinstance(payload, dict):
                    continue

                for site_name, record in payload.items():
                    if not isinstance(record, dict):
                        continue
                    status_obj = record.get("status")
                    status_text = ""
                    if isinstance(status_obj, dict):
                        status_text = str(status_obj.get("status") or "").strip()
                    elif isinstance(status_obj, str):
                        status_text = status_obj.strip()
                    if status_text.lower() != "claimed":
                        continue

                    url_user = str(record.get("url_user") or "").strip() or None
                    findings.append(
                        ExposureFinding(
                            module=self.name,
                            region=self.region,
                            category="account_footprint",
                            title=f"Maigret 命中公开账号：{site_name}",
                            detail=f"在 {site_name} 检测到同网名已注册公开页面。",
                            reference_url=url_user,
                            risk_level=RiskLevel.LOW,
                            source_name=str(site_name),
                            exposed_fields=["username", "platform_account"],
                            observed_at=None,
                        )
                    )
            return findings
