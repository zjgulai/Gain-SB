"""Registry of Gain-SB official public API exposure collectors."""

from __future__ import annotations

from gain_sb.collectors.base import BaseCollector
from gain_sb.collectors.github_footprint import GitHubFootprintCollector
from gain_sb.collectors.hibp import HIBPCollector
from gain_sb.collectors.hudsonrock import HudsonRockCollector
from gain_sb.collectors.identity_profiles import IdentityProfilesCollector
from gain_sb.collectors.leakcheck_public import LeakCheckPublicCollector
from gain_sb.collectors.search_bocha import BochaSearchCollector
from gain_sb.collectors.search_serpapi import SerpApiBaiduCollector
from gain_sb.collectors.search_serper import SerperSearchCollector
from gain_sb.collectors.xposedornot import XposedOrNotCollector


def build_default_collectors() -> list[BaseCollector]:
    """Instantiate the 9 built-in official public API collectors."""
    return [
        XposedOrNotCollector(),
        HudsonRockCollector(),
        LeakCheckPublicCollector(),
        HIBPCollector(),
        GitHubFootprintCollector(),
        IdentityProfilesCollector(),
        SerperSearchCollector(),
        SerpApiBaiduCollector(),
        BochaSearchCollector(),
    ]


__all__ = [
    "BaseCollector",
    "BochaSearchCollector",
    "GitHubFootprintCollector",
    "HIBPCollector",
    "HudsonRockCollector",
    "IdentityProfilesCollector",
    "LeakCheckPublicCollector",
    "SerpApiBaiduCollector",
    "SerperSearchCollector",
    "XposedOrNotCollector",
    "build_default_collectors",
]
