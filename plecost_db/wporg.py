"""wordpress.org slug oracle with a committed cache, state/wporg.json (WP-C)."""
from __future__ import annotations

from datetime import date
from pathlib import Path

import httpx

from plecost_db.model import SlugKind


class WpOrgOracle:
    """Implements model.SlugOracle."""

    @classmethod
    def load(cls, path: Path) -> WpOrgOracle:
        raise NotImplementedError

    def save(self, path: Path) -> None:
        raise NotImplementedError

    def kind(self, slug: str) -> SlugKind:
        raise NotImplementedError

    def by_name(self, name: str) -> str | None:
        raise NotImplementedError

    async def prefetch(
        self,
        client: httpx.AsyncClient,
        slugs: frozenset[str],
        names: frozenset[str],
        today: date,
        concurrency: int = 16,
    ) -> None:
        raise NotImplementedError
