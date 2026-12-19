"""Sync orchestration: NVD feeds -> patch + state (WP-D)."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from plecost_db.model import SyncSummary

FEED_BASE = "https://nvd.nist.gov/feeds/json/cve/2.0"


async def sync(
    state_dir: Path,
    output_patch: Path,
    workdir: Path,
    feed_base: str,
    backfill_since: datetime | None,
    now: datetime,
) -> SyncSummary:
    raise NotImplementedError
