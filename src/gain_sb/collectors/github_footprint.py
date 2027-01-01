"""GitHub public profile and commit email exposure collector."""

from __future__ import annotations

from urllib.parse import quote

import httpx

from gain_sb import __version__
from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel

_API_BASE = "https://api.github.com"
_PROFILE_FIELDS = ("name", "email", "blog", "company", "location")


def _is_noreply_email(email: str) -> bool:
    lowered = email.strip().lower()
    return (
        lowered.endswith("@users.noreply.github.com")
        or lowered == "noreply@github.com"
    )


class GitHubFootprintCollector(BaseCollector):
    """Inspect public GitHub profile fields and PushEvent author emails."""

    name = "github_footprint"
    display_name = "GitHub 公开画像与提交邮箱"
    region = ExposureRegion.OVERSEAS
    required_any_inputs = ("username",)
    required_env_vars = ()
    optional_env_vars = ("GITHUB_TOKEN",)

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        assert target.username is not None
        username_path = quote(target.username, safe="")
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": f"Gain-SB/{__version__}",
        }
        if settings.github_token:
            headers["Authorization"] = f"Bearer {settings.github_token}"

        profile_resp = await client.get(
            f"{_API_BASE}/users/{username_path}", headers=headers
        )
        if profile_resp.status_code == 404:
            return []
        profile_resp.raise_for_status()
        profile = profile_resp.json()

        findings: list[ExposureFinding] = []
        if isinstance(profile, dict):
            exposed_profile_fields: list[str] = []
            snippets: list[str] = []
            for field in _PROFILE_FIELDS:
                val = profile.get(field)
                if isinstance(val, str) and val.strip():
                    exposed_profile_fields.append(field)
                    snippets.append(f"{field}={val.strip()}")

            if exposed_profile_fields:
                profile_url = (
                    str(profile.get("html_url") or "").strip()
                    or f"https://github.com/{username_path}"
                )
                risk = (
                    RiskLevel.MEDIUM
                    if "email" in exposed_profile_fields
                    else RiskLevel.LOW
                )
                findings.append(
                    ExposureFinding(
                        module=self.name,
                        region=self.region,
                        category="public_profile",
                        title=f"GitHub 公开资料已暴露（{target.username}）",
                        detail="公开可见字段：" + " | ".join(snippets),
                        reference_url=profile_url,
                        risk_level=risk,
                        source_name="GitHub Profile",
                        exposed_fields=exposed_profile_fields,
                        observed_at=None,
                    )
                )

        events_resp = await client.get(
            f"{_API_BASE}/users/{username_path}/events/public",
            params={"per_page": 30},
            headers=headers,
        )
        if events_resp.status_code == 404:
            return findings
        events_resp.raise_for_status()
        events = events_resp.json()
        if not isinstance(events, list):
            return findings

        seen_pairs: set[tuple[str, str]] = set()
        for event in events:
            if not isinstance(event, dict) or event.get("type") != "PushEvent":
                continue
            repo = event.get("repo") or {}
            repo_name = str(repo.get("name") or "").strip()
            created_at = str(event.get("created_at") or "").strip() or None
            payload = event.get("payload") or {}
            commits = payload.get("commits") if isinstance(payload, dict) else None
            if not isinstance(commits, list):
                continue

            for commit in commits:
                if not isinstance(commit, dict):
                    continue
                author = commit.get("author") or {}
                email = str(author.get("email") or "").strip() if isinstance(author, dict) else ""
                if not email or "@" not in email or _is_noreply_email(email):
                    continue
                dedup_key = (repo_name, email.lower())
                if dedup_key in seen_pairs:
                    continue
                seen_pairs.add(dedup_key)

                repo_url = (
                    f"https://github.com/{repo_name}"
                    if repo_name
                    else f"https://github.com/{username_path}"
                )
                findings.append(
                    ExposureFinding(
                        module=self.name,
                        region=self.region,
                        category="code_hosting",
                        title=f"GitHub 公开提交暴露私人邮箱（{repo_name or target.username}）",
                        detail=f"在公开 PushEvent 提交记录中检测到真实作者邮箱：{email}",
                        reference_url=repo_url,
                        risk_level=RiskLevel.HIGH,
                        source_name="GitHub Public Commits",
                        exposed_fields=["commit_email"],
                        observed_at=created_at,
                    )
                )
        return findings
