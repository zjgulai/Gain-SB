"""Registry of Gain-SB official public API and local CLI collectors (16 total)."""

from __future__ import annotations

from gain_sb.collectors.base import BaseCollector
from gain_sb.collectors.cn_enterprise import CNEnterpriseCollector
from gain_sb.collectors.dehashed import DeHashedCollector
from gain_sb.collectors.domain_footprint import DomainFootprintCollector
from gain_sb.collectors.github_footprint import GitHubFootprintCollector
from gain_sb.collectors.hibp import HIBPCollector
from gain_sb.collectors.hudsonrock import HudsonRockCollector
from gain_sb.collectors.identity_profiles import IdentityProfilesCollector
from gain_sb.collectors.ipqs import IPQSCollector
from gain_sb.collectors.leakcheck_public import LeakCheckPublicCollector
from gain_sb.collectors.maigret_adapter import MaigretCollector
from gain_sb.collectors.osint_industries import OSINTIndustriesCollector
from gain_sb.collectors.search_bocha import BochaSearchCollector
from gain_sb.collectors.search_serpapi import SerpApiBaiduCollector
from gain_sb.collectors.search_serper import SerperSearchCollector
from gain_sb.collectors.shodan_leakix import ShodanLeakIXCollector
from gain_sb.collectors.xposedornot import XposedOrNotCollector


def build_default_collectors() -> list[BaseCollector]:
    """Instantiate all 16 built-in collectors across Wave 2 and Wave 3."""
    return [
        # Wave 2 (9 official public API collectors)
        XposedOrNotCollector(),
        HudsonRockCollector(),
        LeakCheckPublicCollector(),
        HIBPCollector(),
        GitHubFootprintCollector(),
        IdentityProfilesCollector(),
        SerperSearchCollector(),
        SerpApiBaiduCollector(),
        BochaSearchCollector(),
        # Wave 3 (7 history, tiered/paid, enterprise, and local CLI collectors)
        DomainFootprintCollector(),
        IPQSCollector(),
        DeHashedCollector(),
        OSINTIndustriesCollector(),
        ShodanLeakIXCollector(),
        CNEnterpriseCollector(),
        MaigretCollector(),
    ]


__all__ = [
    "BaseCollector",
    "BochaSearchCollector",
    "CNEnterpriseCollector",
    "DeHashedCollector",
    "DomainFootprintCollector",
    "GitHubFootprintCollector",
    "HIBPCollector",
    "HudsonRockCollector",
    "IPQSCollector",
    "IdentityProfilesCollector",
    "LeakCheckPublicCollector",
    "MaigretCollector",
    "OSINTIndustriesCollector",
    "SerpApiBaiduCollector",
    "SerperSearchCollector",
    "ShodanLeakIXCollector",
    "XposedOrNotCollector",
    "build_default_collectors",
]
