"""Passive search URL generator for manual browser review only.

This module performs zero outbound network requests and never scrapes sites.
"""

from __future__ import annotations

from urllib.parse import urlencode

from gain_sb.models import AuditTarget, ExposureFinding, ExposureRegion, RiskLevel
from gain_sb.modules.phone_variants import expand_phone_variants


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
        pv = expand_phone_variants(target.phone)
        findings.append(
            ExposureFinding(
                module="dork_builder",
                region=ExposureRegion.DOMESTIC,
                category="search_engine",
                title="百度手机号多格式检索（本地号/短横分隔）",
                detail="手工排查境内公开网页是否以 11 位本地号或短横分隔格式收录该号码。",
                reference_url=_baidu_url(f'"{pv.national_digits}" OR "{pv.hyphen_format}"'),
                risk_level=RiskLevel.LOW,
            )
        )
        if target.name:
            findings.append(
                ExposureFinding(
                    module="dork_builder",
                    region=ExposureRegion.DOMESTIC,
                    category="search_engine",
                    title="百度「姓名 + 手机号」精确检索",
                    detail="手工排查境内网页是否同时暴露本人姓名与本地手机号。",
                    reference_url=_baidu_url(f'"{target.name}" "{pv.national_digits}"'),
                    risk_level=RiskLevel.MEDIUM,
                )
            )
            findings.append(
                ExposureFinding(
                    module="dork_builder",
                    region=ExposureRegion.DOMESTIC,
                    category="public_document",
                    title="百度「姓名 + 手机号」PDF 文档检索",
                    detail="手工排查公开 PDF 简历、通知或表格是否同时含姓名与手机号。",
                    reference_url=_baidu_url(
                        f'"{target.name}" "{pv.national_digits}" filetype:pdf'
                    ),
                    risk_level=RiskLevel.MEDIUM,
                )
            )
            findings.append(
                ExposureFinding(
                    module="dork_builder",
                    region=ExposureRegion.DOMESTIC,
                    category="public_document",
                    title="百度公示表格检索（姓名 XLS/XLSX）",
                    detail="手工排查公开名单、公示或 Excel 表格是否收录本人姓名。",
                    reference_url=_baidu_url(
                        f'"{target.name}" filetype:xls OR filetype:xlsx'
                    ),
                    risk_level=RiskLevel.MEDIUM,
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

    if target.phone:
        pv = expand_phone_variants(target.phone)
        findings.append(
            ExposureFinding(
                module="dork_builder",
                region=ExposureRegion.OVERSEAS,
                category="search_engine",
                title="Google 手机号多格式检索（本地号/E.164）",
                detail="手工排查境外公开网页是否以本地号或国际 E.164 格式收录该号码。",
                reference_url=_google_url(f'"{pv.national_digits}" OR "{pv.e164}"'),
                risk_level=RiskLevel.LOW,
            )
        )
        if target.name:
            findings.append(
                ExposureFinding(
                    module="dork_builder",
                    region=ExposureRegion.OVERSEAS,
                    category="search_engine",
                    title="Google「姓名 + 手机号」精确检索",
                    detail="手工排查境外网页是否同时暴露本人姓名与手机号。",
                    reference_url=_google_url(f'"{target.name}" "{pv.national_digits}"'),
                    risk_level=RiskLevel.MEDIUM,
                )
            )
            findings.append(
                ExposureFinding(
                    module="dork_builder",
                    region=ExposureRegion.OVERSEAS,
                    category="public_document",
                    title="Google「姓名 + 手机号」PDF 文档检索",
                    detail="手工排查境外公开 PDF 文档是否同时包含姓名与手机号。",
                    reference_url=_google_url(
                        f'"{target.name}" "{pv.national_digits}" filetype:pdf'
                    ),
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

    # Zero-cost official self-audit direct verification entries
    findings.append(
        ExposureFinding(
            module="dork_builder",
            region=ExposureRegion.OVERSEAS,
            category="official_self_check",
            title="Google「关于你的搜索结果」官方自查入口",
            detail="登录本人 Google 账号监测并申请移除含个人手机号、邮箱或住址的公开搜索结果。",
            reference_url="https://myactivity.google.com/results-about-you",
            risk_level=RiskLevel.INFO,
            source_name="Google Results About You",
        )
    )
    findings.append(
        ExposureFinding(
            module="dork_builder",
            region=ExposureRegion.DOMESTIC,
            category="official_self_check",
            title="国家企业信用信息公示系统与一证通查核验指引",
            detail="手工核验是否关联企业年报/联系人公示；并可在微信搜索工信部「一证通查 2.0」小程序核查实名绑定手机卡与 App。",
            reference_url="https://www.gsxt.gov.cn/",
            risk_level=RiskLevel.INFO,
            source_name="国家企业信用信息公示系统",
        )
    )

    return findings
