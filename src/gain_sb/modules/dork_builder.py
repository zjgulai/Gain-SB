"""Passive search URL generator for manual browser review only.

This module performs zero outbound network requests and never scrapes sites.
"""

from __future__ import annotations

from urllib.parse import urlencode

from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel


def _baidu_url(query: str) -> str:
    return f"https://www.baidu.com/s?{urlencode({'wd': query})}"


def _google_url(query: str) -> str:
    return f"https://www.google.com/search?{urlencode({'q': query})}"


def _bing_url(query: str) -> str:
    return f"https://www.bing.com/search?{urlencode({'q': query})}"


def _github_search_url(query: str, search_type: str) -> str:
    return f"https://github.com/search?{urlencode({'q': query, 'type': search_type})}"


def _named_identifiers(
    target: AuditTarget, fields: tuple[str, ...]
) -> list[tuple[str, str]]:
    labels = {
        "name": "姓名/称呼",
        "email": "邮箱",
        "username": "网名/账号",
        "phone": "手机号",
        "domain": "域名",
    }
    items: list[tuple[str, str]] = []
    for field in fields:
        value = getattr(target, field)
        if value:
            items.append((labels[field], value))
    return items


def build_passive_dorks(target: AuditTarget) -> list[ExposureFinding]:
    """Build clickable domestic and overseas passive search URLs."""
    if not target.has_any_target():
        return []

    findings: list[ExposureFinding] = []
    primary_items = _named_identifiers(target, ("name", "email", "username"))

    # Domestic public surface: Baidu exact mentions & public documents
    for label, value in primary_items:
        findings.append(
            ExposureFinding(
                module="dork_builder",
                region=ExposureRegion.DOMESTIC,
                category="search_engine",
                title=f"百度精确检索（{label}）",
                detail="手工在浏览器排查境内公开网页是否收录该标识。",
                reference_url=_baidu_url(f'"{value}"'),
                risk_level=RiskLevel.LOW,
            )
        )
        findings.append(
            ExposureFinding(
                module="dork_builder",
                region=ExposureRegion.DOMESTIC,
                category="public_document",
                title=f"百度 PDF 文档检索（{label}）",
                detail="手工核验境内公开 PDF 文档（简历、公告、表格等）是否暴露该标识。",
                reference_url=_baidu_url(f'"{value}" filetype:pdf'),
                risk_level=RiskLevel.MEDIUM,
            )
        )
        findings.append(
            ExposureFinding(
                module="dork_builder",
                region=ExposureRegion.DOMESTIC,
                category="public_document",
                title=f"百度 DOC 文档检索（{label}）",
                detail="手工核验境内公开 Word/DOC 文档是否包含该标识。",
                reference_url=_baidu_url(f'"{value}" filetype:doc'),
                risk_level=RiskLevel.MEDIUM,
            )
        )

    if target.phone:
        findings.append(
            ExposureFinding(
                module="dork_builder",
                region=ExposureRegion.DOMESTIC,
                category="search_engine",
                title="百度精确检索（手机号）",
                detail="手工在浏览器排查境内公开页面是否出现该号码。",
                reference_url=_baidu_url(f'"{target.phone}"'),
                risk_level=RiskLevel.LOW,
            )
        )

    if target.domain:
        findings.append(
            ExposureFinding(
                module="dork_builder",
                region=ExposureRegion.DOMESTIC,
                category="search_engine",
                title="百度站点收录检索（域名）",
                detail="手工核验本人域名在境内搜索引擎中的公开收录范围。",
                reference_url=_baidu_url(f"site:{target.domain}"),
                risk_level=RiskLevel.INFO,
            )
        )

    # Overseas public surface: Google, Bing, and GitHub Code/Commits
    for label, value in primary_items:
        findings.append(
            ExposureFinding(
                module="dork_builder",
                region=ExposureRegion.OVERSEAS,
                category="public_document",
                title=f"Google 公开文档与简历检索（{label}）",
                detail="手工核验境外公开 PDF/DOC 文档、简历或个人主页收录情况。",
                reference_url=_google_url(
                    f'"{value}" (filetype:pdf OR filetype:doc OR "resume" OR "CV")'
                ),
                risk_level=RiskLevel.MEDIUM,
            )
        )
        findings.append(
            ExposureFinding(
                module="dork_builder",
                region=ExposureRegion.OVERSEAS,
                category="search_engine",
                title=f"Bing 精确检索（{label}）",
                detail="手工核验旧论坛、博客与公开资料页是否收录该标识。",
                reference_url=_bing_url(f'"{value}"'),
                risk_level=RiskLevel.LOW,
            )
        )

    github_fields: tuple[str, ...] = (
        ("email", "username", "domain")
        if (target.email or target.username)
        else ("name", "domain")
    )
    for label, value in _named_identifiers(target, github_fields):
        findings.append(
            ExposureFinding(
                module="dork_builder",
                region=ExposureRegion.OVERSEAS,
                category="code_hosting",
                title=f"GitHub Code 检索（{label}）",
                detail="手工排查公开代码仓库中是否硬编码或遗留该标识（需登录 GitHub 查看）。",
                reference_url=_github_search_url(f'"{value}"', "code"),
                risk_level=RiskLevel.MEDIUM,
            )
        )
        findings.append(
            ExposureFinding(
                module="dork_builder",
                region=ExposureRegion.OVERSEAS,
                category="code_hosting",
                title=f"GitHub Commits 检索（{label}）",
                detail="手工排查公开提交记录中是否暴露本人邮箱、网名或域名。",
                reference_url=_github_search_url(f'"{value}"', "commits"),
                risk_level=RiskLevel.MEDIUM,
            )
        )

    if target.domain:
        findings.append(
            ExposureFinding(
                module="dork_builder",
                region=ExposureRegion.OVERSEAS,
                category="search_engine",
                title="Google 站点收录检索（域名）",
                detail="手工核验本人域名在境外搜索引擎中的公开索引范围。",
                reference_url=_google_url(f"site:{target.domain}"),
                risk_level=RiskLevel.INFO,
            )
        )

    return findings
