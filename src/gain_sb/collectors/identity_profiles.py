"""Lightweight public identity profile collector (Gravatar, Keybase, OpenPGP)."""

from __future__ import annotations

import hashlib
from urllib.parse import quote

import httpx

from gain_sb.collectors.base import BaseCollector
from gain_sb.config import Settings
from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel


class IdentityProfilesCollector(BaseCollector):
    """Aggregate public profile hits across Gravatar, Keybase, and OpenPGP."""

    name = "identity_profiles"
    display_name = "公开身份档案（Gravatar/Keybase/PGP）"
    region = ExposureRegion.OVERSEAS
    required_any_inputs = ("email", "username")
    required_env_vars = ()

    async def _collect(
        self,
        target: AuditTarget,
        client: httpx.AsyncClient,
        settings: Settings,
    ) -> list[ExposureFinding]:
        findings: list[ExposureFinding] = []

        if target.email:
            email_norm = target.email.strip().lower()
            findings.extend(await self._check_gravatar(email_norm, client))
            findings.extend(await self._check_openpgp(email_norm, client))

        if target.username:
            findings.extend(await self._check_keybase(target.username, client))

        return findings

    async def _check_gravatar(
        self, email_norm: str, client: httpx.AsyncClient
    ) -> list[ExposureFinding]:
        sha256_hex = hashlib.sha256(email_norm.encode("utf-8")).hexdigest()
        url = f"https://gravatar.com/{sha256_hex}.json"
        response = await client.get(url)
        if response.status_code == 404:
            return []
        response.raise_for_status()
        payload = response.json()
        entries = payload.get("entry") if isinstance(payload, dict) else None
        if not isinstance(entries, list) or not entries:
            return []

        entry = entries[0] if isinstance(entries[0], dict) else {}
        display_name = str(entry.get("displayName") or "").strip()
        about_me = str(entry.get("aboutMe") or "").strip()
        profile_url = str(entry.get("profileUrl") or f"https://gravatar.com/{sha256_hex}").strip()

        exposed_fields = ["email_sha256"]
        parts: list[str] = []
        if display_name:
            exposed_fields.append("display_name")
            parts.append(f"昵称：{display_name}")
        if about_me:
            exposed_fields.append("bio")
            parts.append(f"简介：{about_me}")

        return [
            ExposureFinding(
                module=self.name,
                region=self.region,
                category="public_profile",
                title="Gravatar 公开档案命中",
                detail=" | ".join(parts) or "邮箱 SHA-256 对应公开 Gravatar 档案。",
                reference_url=profile_url,
                risk_level=RiskLevel.LOW,
                source_name="Gravatar",
                exposed_fields=exposed_fields,
                observed_at=None,
            )
        ]

    async def _check_keybase(
        self, username: str, client: httpx.AsyncClient
    ) -> list[ExposureFinding]:
        response = await client.get(
            "https://keybase.io/_/api/1.0/user/lookup.json",
            params={"usernames": username},
        )
        if response.status_code == 404:
            return []
        response.raise_for_status()
        payload = response.json()
        them = payload.get("them") if isinstance(payload, dict) else None
        if not isinstance(them, list) or not them or not isinstance(them[0], dict):
            return []

        user = them[0]
        proofs_summary = user.get("proofs_summary") or {}
        proofs = proofs_summary.get("all") if isinstance(proofs_summary, dict) else None
        if not isinstance(proofs, list) or not proofs:
            return []

        findings: list[ExposureFinding] = []
        for proof in proofs:
            if not isinstance(proof, dict):
                continue
            proof_type = str(proof.get("proof_type") or "account").strip()
            nametag = str(proof.get("nametag") or username).strip()
            service_url = (
                str(proof.get("service_url") or "").strip()
                or f"https://keybase.io/{quote(username, safe='')}"
            )
            findings.append(
                ExposureFinding(
                    module=self.name,
                    region=self.region,
                    category="public_profile",
                    title=f"Keybase 公开社交证明（{proof_type}）",
                    detail=f"已验证绑定账号：{proof_type}:{nametag}",
                    reference_url=service_url,
                    risk_level=RiskLevel.LOW,
                    source_name="Keybase",
                    exposed_fields=["username", f"social_proof:{proof_type}"],
                    observed_at=None,
                )
            )
        return findings

    async def _check_openpgp(
        self, email_norm: str, client: httpx.AsyncClient
    ) -> list[ExposureFinding]:
        url = f"https://keys.openpgp.org/vks/v1/by-email/{quote(email_norm, safe='')}"
        response = await client.get(url)
        if response.status_code == 404:
            return []
        response.raise_for_status()
        if "BEGIN PGP PUBLIC KEY BLOCK" not in response.text:
            return []

        return [
            ExposureFinding(
                module=self.name,
                region=self.region,
                category="public_key",
                title="OpenPGP 密钥服务器存在公开公钥",
                detail="keys.openpgp.org 收录了该邮箱绑定的公开 PGP 公钥块。",
                reference_url=url,
                risk_level=RiskLevel.INFO,
                source_name="OpenPGP Keyserver",
                exposed_fields=["email", "pgp_public_key"],
                observed_at=None,
            )
        ]
