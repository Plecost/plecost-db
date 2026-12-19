"""wordpress.org slug oracle with a committed cache, state/wporg.json (WP-C).

Response shapes, confirmed against the live API on 2026-12-19 (UA "Plecost-db (github.com/Plecost/plecost-db)"):
- plugins/info/1.2/?action=plugin_information&request[slug]=S
    live:    200 {"name","slug","version",...}
    closed:  404 {"error":"closed","name":"Adminer","slug":"adminer","closed":true,...}
    missing: 404 {"error":"Plugin not found."}
- themes/info/1.2/?action=theme_information&request[slug]=S
    live:    200 {"name","slug","version",...}
    missing: 404 {"error":"Theme not found"}
- plugins/info/1.2/?action=query_plugins&request[search]=N&request[per_page]=10
    200 {"info":{"page","pages","results"},"plugins":[{"name","slug",...}]}; no hit => "plugins": []
- themes/info/1.2/?action=query_themes&request[search]=N&request[per_page]=10
    200 {"info":{...},"themes":[{"name","slug",...}]}
  Names come back HTML-escaped ("&#8211;", "&amp;"): html.unescape before comparing.

Candidates (WPVulnerability recovery of premium-unresolved CVEs): the top search hits (5 plugins + 3 themes) for a
product name are cached under "candidates" of wporg.json as {name: [[[slug, type], ...], day]}; the key is only
written when non-empty. A name with no hit is searched again after RECHECK_DAYS.

Cache durability: prefetch records every successful lookup in memory as it completes and only
raises FeedError after all lookups finished, so the caller can (and must) do
`try: await oracle.prefetch(...) finally: oracle.save(path)` to keep facts from a failed run.
"""
from __future__ import annotations

import asyncio
import html
import json
import re
from datetime import date, timedelta
from pathlib import Path
from collections.abc import Iterable
from typing import Any

import httpx
from tenacity import AsyncRetrying, retry_if_exception_type, stop_after_attempt, wait_exponential

from plecost_db.model import FeedError, SlugKind
from plecost_db.wpvuln import fetch_capped

USER_AGENT = "Plecost-db (github.com/Plecost/plecost-db)"
RECHECK_DAYS = 30
ATTEMPTS = 3
_BASE = "https://api.wordpress.org"
_WAIT_MULTIPLIER = 2.0  # seconds; tests set it to 0
_KINDS: dict[str, SlugKind] = {
    "plugin": "plugin", "theme": "theme", "both": "both", "closed": "closed",
}
_NON_ALNUM = re.compile(r"[^a-z0-9]+")
CANDIDATES = (("query_plugins", "plugins", 5), ("query_themes", "themes", 3))  # (action, key, per_page)
Candidate = tuple[str, str]  # (slug, "plugin" | "theme")


def normalise(name: str) -> str:
    """Lowercase, HTML-unescaped, non-alphanumerics collapsed to single spaces."""
    return _NON_ALNUM.sub(" ", html.unescape(name).lower()).strip()


class _Transient(Exception):
    pass


class WpOrgOracle:
    """Implements model.SlugOracle."""

    def __init__(self) -> None:
        self._slugs: dict[str, tuple[str, str]] = {}  # slug -> (kind, ISO date)
        self._names: dict[str, tuple[str, str]] = {}  # normalised name -> (slug or "", ISO date)
        self._cands: dict[str, tuple[list[Candidate], str]] = {}  # normalised name -> (search hits, ISO date)

    @classmethod
    def load(cls, path: Path) -> WpOrgOracle:
        oracle = cls()
        if not path.exists():
            return oracle
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data["schema"] != 1:
                raise ValueError("unsupported schema")
            for key, target in (("slugs", oracle._slugs), ("names", oracle._names)):
                for k, (value, day) in data[key].items():
                    date.fromisoformat(day)
                    target[str(k)] = (str(value), str(day))
            for k, (hits, day) in data.get("candidates", {}).items():
                date.fromisoformat(day)
                oracle._cands[str(k)] = ([(str(s), str(t)) for s, t in hits], str(day))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise FeedError(f"corrupt wporg cache {path}: {exc}") from exc
        return oracle

    def save(self, path: Path) -> None:
        data: dict[str, object] = {
            "schema": 1,
            "slugs": {k: list(v) for k, v in self._slugs.items()},
            "names": {k: list(v) for k, v in self._names.items()},
        }
        if self._cands:
            data["candidates"] = {k: [[list(c) for c in v[0]], v[1]] for k, v in self._cands.items()}
        path.write_text(json.dumps(data, sort_keys=True, indent=1) + "\n", encoding="utf-8")

    def kind(self, slug: str) -> SlugKind:
        entry = self._slugs.get(slug)
        if entry is None:
            return "unknown"
        return _KINDS.get(entry[0], "absent")

    def by_name(self, name: str) -> str | None:
        entry = self._names.get(normalise(name))
        return entry[0] if entry and entry[0] else None

    def candidates(self, name: str) -> list[Candidate] | None:
        """Cached search hits for a product name; None = never searched (a failed search must not read as "no hit")."""
        entry = self._cands.get(normalise(name))
        return entry[0] if entry else None

    async def prefetch_candidates(
        self, client: httpx.AsyncClient, names: Iterable[str], today: date, concurrency: int = 4
    ) -> None:
        """Search wordpress.org for each product name not cached (or cached empty for RECHECK_DAYS). Same durability
        contract as prefetch: every success is kept, FeedError only after all searches finished."""
        sem = asyncio.Semaphore(concurrency)
        todo = sorted(
            n for n in {normalise(x) for x in names} - {""}
            if (e := self._cands.get(n)) is None or (not e[0] and date.fromisoformat(e[1]) + timedelta(days=RECHECK_DAYS) <= today)
        )

        async def do(name: str) -> None:
            async with sem:
                self._cands[name] = (await _search(client, name), today.isoformat())

        results = await asyncio.gather(*(do(n) for n in todo), return_exceptions=True)
        errors = [r for r in results if isinstance(r, BaseException)]
        if errors:
            raise FeedError(f"wordpress.org search failed ({len(errors)} of {len(results)}): {errors[0]}") from errors[0]

    def _stale(self, entry: tuple[str, str] | None, empty: str, today: date) -> bool:
        if entry is None:
            return True
        return entry[0] == empty and date.fromisoformat(entry[1]) + timedelta(days=RECHECK_DAYS) <= today

    async def prefetch(
        self,
        client: httpx.AsyncClient,
        slugs: frozenset[str],
        names: frozenset[str],
        today: date,
        concurrency: int = 16,
    ) -> None:
        sem = asyncio.Semaphore(concurrency)
        day = today.isoformat()
        todo_slugs = sorted(s for s in slugs if self._stale(self._slugs.get(s), "absent", today))
        wanted = {normalise(n) for n in names} - {""}
        todo_names = sorted(n for n in wanted if self._stale(self._names.get(n), "", today))

        async def do_slug(slug: str) -> None:
            async with sem:
                self._slugs[slug] = (await _slug_kind(client, slug), day)

        async def do_name(name: str) -> None:
            async with sem:
                self._names[name] = (await _name_slug(client, name), day)

        results = await asyncio.gather(
            *(do_slug(s) for s in todo_slugs), *(do_name(n) for n in todo_names), return_exceptions=True
        )
        errors = [r for r in results if isinstance(r, BaseException)]
        if errors:
            raise FeedError(f"wordpress.org lookup failed ({len(errors)} of {len(results)}): {errors[0]}") from errors[0]


async def _get(client: httpx.AsyncClient, path: str, params: dict[str, str]) -> tuple[int, dict[str, Any]]:
    """GET with tenacity retries; returns (status, json) for 200 and 404, raises FeedError otherwise."""
    retrying = AsyncRetrying(
        stop=stop_after_attempt(ATTEMPTS),
        wait=wait_exponential(multiplier=_WAIT_MULTIPLIER),
        retry=retry_if_exception_type((_Transient, httpx.TransportError)),
        reraise=True,
    )
    try:
        async for attempt in retrying:
            with attempt:
                status, raw = await fetch_capped(client, f"{_BASE}/{path}", {"User-Agent": USER_AGENT}, params)
                if status not in (200, 404):
                    raise _Transient(f"HTTP {status} for {path}")
                try:
                    body = json.loads(raw)
                except ValueError as exc:
                    raise _Transient(f"non-JSON response for {path}") from exc
                if not isinstance(body, dict):
                    raise _Transient(f"unexpected JSON for {path}")
                return status, body
    except (_Transient, httpx.TransportError) as exc:
        raise FeedError(f"wordpress.org request failed after {ATTEMPTS} attempts: {exc}") from exc
    raise AssertionError("unreachable")  # pragma: no cover


async def _slug_kind(client: httpx.AsyncClient, slug: str) -> str:
    status, body = await _get(
        client, "plugins/info/1.2/", {"action": "plugin_information", "request[slug]": slug}
    )
    if body.get("error") == "closed":
        return "closed"
    is_plugin = status == 200 and "error" not in body
    status, body = await _get(
        client, "themes/info/1.2/", {"action": "theme_information", "request[slug]": slug}
    )
    is_theme = status == 200 and "error" not in body
    if is_plugin and is_theme:
        return "both"
    return "plugin" if is_plugin else "theme" if is_theme else "absent"


async def _name_slug(client: httpx.AsyncClient, name: str) -> str:
    hits: set[str] = set()
    for action, key in (("query_plugins", "plugins"), ("query_themes", "themes")):
        _, body = await _get(
            client,
            ("plugins" if key == "plugins" else "themes") + "/info/1.2/",
            {"action": action, "request[search]": name, "request[per_page]": "10"},
        )
        items = body.get(key)
        if not isinstance(items, list):
            continue
        for item in items:
            if isinstance(item, dict) and normalise(str(item.get("name", ""))) == name and item.get("slug"):
                hits.add(str(item["slug"]))
    return next(iter(hits)) if len(hits) == 1 else ""


async def _search(client: httpx.AsyncClient, name: str) -> list[Candidate]:
    out: list[Candidate] = []
    for action, key, per_page in CANDIDATES:
        _, body = await _get(
            client, f"{key}/info/1.2/",
            {"action": action, "request[search]": name, "request[per_page]": str(per_page)},
        )
        items = body.get(key)
        if isinstance(items, list):
            out += [(str(i["slug"]), key[:-1]) for i in items if isinstance(i, dict) and i.get("slug")]
    return out
