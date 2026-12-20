"""Deterministic recovery of `premium-unresolved` CVEs through WPVulnerability (no LLM).

NVD gives a product name but no wordpress.org slug. Method, measured on 100 hand-labelled CVEs
(tools/llm-pilot/README.md: 72 correct, 2 doubtful, 26 abstained):
1. the top wordpress.org search hits for the product name are the candidates (wporg.json "candidates", cached);
2. a candidate is accepted only if WPVulnerability lists that exact CVE id for it;
3. exactly one accepting candidate -> its WPVulnerability row (slug, range and text come from WPVulnerability for that
   CVE id) goes into the candidate file and wpvuln.merge adds it because the CVE has no NVD row; two or more ->
   ambiguous, nothing is added; none -> nothing.

The CVEs come from state/sync.json "unresolved" ({cve_id: [names]}, kept by feeds.sync until NVD maps or rejects the
CVE). State state/wpvuln.json "recovery" ({cve_id: [day, slug]}): a recovered CVE is never tried again, any other is
retried every RESWEEP_DAYS, oldest first, at most MAX_RECOVER per run. A failed lookup (wordpress.org search or
WPVulnerability) leaves the CVE untried: a missing candidate must not read as "no hit".

Cost per run: at most MAX_RECOVER CVEs x (2 wordpress.org searches per uncached name + up to 8 WPVulnerability
requests, shared between CVEs with the same candidate).
"""
from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from datetime import date
from pathlib import Path

import httpx

from plecost_db import wpvuln
from plecost_db.model import FeedError, Record, SoftwareType
from plecost_db.wporg import Candidate, WpOrgOracle

log = logging.getLogger(__name__)

MAX_CANDIDATES = 8  # 5 plugins + 3 themes per name, as in the pilot


@dataclass(frozen=True, slots=True)
class Recovery:
    rows: list[Record]
    tried: dict[str, tuple[str, str]]  # cve_id -> (day, slug or "")


def unresolved(state_dir: Path) -> dict[str, list[str]]:
    path = state_dir / "sync.json"
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8")).get("unresolved", {})
        return {str(k): [str(n) for n in v] for k, v in raw.items()}
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise FeedError(f"corrupt unresolved list in {path}: {exc}") from exc


def due_cves(todo: dict[str, list[str]], tried: dict[str, tuple[str, str]], today: date, full: bool = False) -> list[str]:
    """Never tried or tried >= RESWEEP_DAYS ago, never a recovered one; oldest first, at most MAX_RECOVER (all if `full`)."""
    horizon = today.toordinal() - wpvuln.RESWEEP_DAYS

    def last(cve: str) -> str:
        return tried.get(cve, ("", ""))[0]

    stale = [c for c in todo if not tried.get(c, ("", ""))[1]
             and (not last(c) or date.fromisoformat(last(c)).toordinal() <= horizon)]
    return sorted(stale, key=lambda c: (last(c), c))[: None if full else wpvuln.MAX_RECOVER]


async def recover(
    client: httpx.AsyncClient, state_dir: Path, api: str, today: date, sem: asyncio.Semaphore,
    full: bool = False,
) -> Recovery:
    todo = unresolved(state_dir)
    due = due_cves(todo, wpvuln._load_recovery(state_dir), today, full)
    if not due:
        return Recovery([], {})
    oracle = WpOrgOracle.load(state_dir / "wporg.json")
    try:
        await oracle.prefetch_candidates(client, {n for c in due for n in todo[c]}, today)
    except FeedError as exc:
        log.warning("recovery: %s", exc)  # CVEs of the failed names stay untried below
    finally:
        oracle.save(state_dir / "wporg.json")

    per_cve: dict[str, list[Candidate]] = {}
    for cve in due:
        found = [oracle.candidates(n) for n in todo[cve]]
        if any(f is None for f in found):
            continue
        slugs = dict.fromkeys(c for f in found for c in f or [] if wpvuln._SLUG.fullmatch(c[0]))
        per_cve[cve] = list(slugs)[:MAX_CANDIDATES]

    cache: dict[Candidate, list[Record] | None] = {}

    async def lookup(c: Candidate) -> None:
        slug, kind = c
        t: SoftwareType = "plugin" if kind == "plugin" else "theme"
        async with sem:
            try:
                cache[c] = wpvuln.to_records(wpvuln.parse(await wpvuln._fetch(client, api, kind, slug), kind, slug), t, slug)
            except FeedError:
                cache[c] = None

    await asyncio.gather(*(lookup(c) for c in sorted({c for cs in per_cve.values() for c in cs})))

    rows: list[Record] = []
    result: dict[str, tuple[str, str]] = {}
    for cve, cands in per_cve.items():
        if any(cache[c] is None for c in cands):
            continue  # an unreachable candidate could be the second hit: retry later
        hits = [(c, r) for c in cands for r in cache[c] or [] if r["cve_id"] == cve]
        if len(hits) == 1:
            rows.append(hits[0][1])
        result[cve] = (today.isoformat(), hits[0][0][0] if len(hits) == 1 else "")
    return Recovery(rows, result)
