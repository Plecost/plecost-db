"""Streaming NVD JSON 2.0 feed reader (WP-A)."""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import httpx

from plecost_db.model import Cve, FeedMeta


async def fetch_meta(client: httpx.AsyncClient, base: str, name: str) -> FeedMeta:
    raise NotImplementedError


async def download(client: httpx.AsyncClient, base: str, name: str, dest: Path) -> None:
    raise NotImplementedError


def iter_feed(path: Path, expected_sha256: str) -> Iterator[Cve]:
    raise NotImplementedError


def parse_cve(obj: object) -> Cve:
    raise NotImplementedError


def is_wordpress(cve: Cve) -> bool:
    raise NotImplementedError
