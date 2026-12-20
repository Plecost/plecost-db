"""WPVulnerability source (plugins and themes only; core stays with NVD): parse, map, sweep, merge.

API (https://www.wpvulnerability.net/{plugin|theme}/{slug}/, CC0 data, unsigned upstream): every response is
validated here before our signature covers it (slug echo, https links on allowlisted hosts only, control
characters stripped, lengths capped).

Row rules
- cpe_vendor="wpvulnerability", cpe_product=slug, match_confidence=0.9, has_exploit == kev (decision D1),
  exploit_refs always [].
- One row per CVE id of an entry (source with a cve.org link). Entries without a CVE get the id
  "WPV-" + sha256(f"{type}|{slug}|{range}")[:20] (24 chars, stable when upstream adds or drops entries).
- Non-CVE entries whose range equals the range of a CVE entry are dropped (same vulnerability, just not
  linked); the remaining non-CVE entries with an identical range collapse to one row (highest severity,
  then lowest uuid, supplies title/description/references).

State: state/wpvuln.json = {"schema":1,"slugs":{"plugin:<slug>":"YYYY-MM-DD"},"recovery":{cve:[day,slug]}}, last-fetch
date only (no ETags); "recovery" is optional (see recover.py). `sync` never writes it: `promote` does, after both
release uploads succeeded (same idea as sync.json).

Universe: wporg.json slugs, `absent` ones in both types (premium products such as revslider or flatsome are not on
wordpress.org but are in WPVulnerability), plus everything already fetched.

Merge edge case (review 23): deletes work by cve_id and an upsert of the same id in the same patch cancels the
delete. So a WPVulnerability CVE row for slug A stays in the table if NVD later maps that CVE to slug B in the
same patch; it is accepted (it still describes a real vulnerability of A) and counted as `kept`.
"""
from __future__ import annotations

import asyncio
import hashlib
import html
import json
import logging
import math
import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

import httpx
from packaging.version import InvalidVersion, Version
from tenacity import AsyncRetrying, retry_if_exception_type, stop_after_attempt, wait_exponential

from plecost_db.mapping import COLUMN_MAX
from plecost_db.model import FeedError, Record, SoftwareType

log = logging.getLogger(__name__)

API = "https://www.wpvulnerability.net"
USER_AGENT = "plecost-db (+https://github.com/Plecost/plecost-db)"
VENDOR = "wpvulnerability"
CONCURRENCY = 4
ATTEMPTS = 4
RESWEEP_DAYS = 7
MAX_FAILED_RATIO = 0.20     # more failed slugs than this: the day is not trustworthy, write nothing
MAX_BYTES = 4 * 1024 * 1024  # stop sweeping once candidate rows reach this (patch gate is 45 MiB, NVD gets 40)
# A weekly slice re-fetches ~1/7 of the slugs; real upstream edits or retractions touch a few percent of their
# rows. More than 30% of the existing rows of the swept slugs changed or vanished means upstream was rewritten
# or tampered with: fail instead of signing it. Only checked with >= 50 existing rows (small samples are noisy).
MAX_CHANGED_RATIO = 0.30
MIN_CHANGE_BASE = 50
# New rows are capped too: a tampered upstream can inject rows without changing or removing any existing one. The
# first sweep after the 2002 backfill (tools/backfill-2002-2026-12-19.md) added 466 rows over 1,056 swept slugs
# (0.44 per slug), so the limits are about 3x that: 2 rows per swept slug and 1,500 in absolute terms.
# `--allow-bulk-add` lifts them for a deliberate bootstrap only.
MAX_ADDED_PER_SLUG = 2
MAX_ADDED_ABS = 1500
MAX_RECOVER = 100  # premium-unresolved CVEs tried per run (recover.py); also added to the new-row limit
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # one API response (a plugin with hundreds of advisories is well below)
_WAIT_MULTIPLIER = 1.0  # seconds; tests set it to 0
_CHUNK = 16

_HOSTS = ("wordfence.com", "wpscan.com", "patchstack.com", "cve.org", "euvd.enisa.europa.eu", "wpvulnerability.net")
_TITLE_ORDER = ("wordfence.com", "wpscan.com", "patchstack.com")
_DESC_ORDER = ("wordfence.com", "cve.org", "wpscan.com", "patchstack.com", "euvd.enisa.europa.eu")
_SLUG = re.compile(r"[a-z0-9][a-z0-9._-]{0,99}")
_CVE = re.compile(r"CVE-\d{4}-\d{4,19}")
_DAY = re.compile(r"\d{4}-\d{2}-\d{2}")
_CONTROL = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|[\x00-\x1f\x7f-\x9f]")
_SEV = {"critical": "CRITICAL", "c": "CRITICAL", "high": "HIGH", "h": "HIGH", "medium": "MEDIUM", "m": "MEDIUM",
        "low": "LOW", "l": "LOW", "none": "LOW", "n": "LOW"}
_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_SUFFIX = " Vulnerability data from WPVulnerability."

Row = dict[str, object]
Key = tuple[str, str]  # (software_type, slug)


@dataclass(frozen=True, slots=True)
class Entry:
    uuid: str
    range_key: str
    start_incl: str | None
    start_excl: str | None
    end_incl: str | None
    end_excl: str | None
    unfixed: bool
    severity: str
    score: float | None
    kev: bool
    title: str
    description: str
    references: tuple[str, ...]
    published: str
    cves: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class WpvSummary:
    due: int
    swept: int
    failed: int
    rows: int
    bytes: int
    capped: bool


def _d(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def _s(value: object) -> str:
    return value if isinstance(value, str) else ""


def _clean(text: str, cap: int) -> str:
    return " ".join(_CONTROL.sub(" ", text).split())[:cap].strip()


def _host(url: str) -> str | None:
    """Allowlisted base host of an https URL, else None."""
    if len(url) > 300 or _CONTROL.search(url) or " " in url:
        return None
    try:
        p = urlparse(url)
        name = (p.hostname or "").lower()
        if p.scheme != "https" or p.username or p.password or p.port not in (None, 443):
            return None
    except ValueError:
        return None
    return next((h for h in _HOSTS if name == h or name.endswith("." + h)), None)


def _version(value: object) -> str | None:
    text = _s(value).strip()
    if not text:
        return None
    if len(text) > COLUMN_MAX["version_end_excl"]:  # consumer column length
        raise InvalidVersion(text[:50])
    Version(text)  # InvalidVersion propagates: the caller skips the entry
    return text


def _entry(raw: Mapping[str, object], software_type: str, slug: str) -> Entry | None:
    op = _d(raw.get("operator"))
    try:
        lo, hi = _version(op.get("min_version")), _version(op.get("max_version"))
    except InvalidVersion:
        return None
    lo_op, hi_op = _s(op.get("min_operator")), _s(op.get("max_operator"))
    if (lo and lo_op not in ("ge", "gt")) or (hi and hi_op not in ("lt", "le")):
        return None
    unfixed = _s(op.get("unfixed")) == "1" and hi is None
    if lo is None and hi is None and not unfixed:
        return None
    start_incl = lo if lo and lo_op == "ge" else ("0" if unfixed and not lo else None)
    start_excl = lo if lo and lo_op == "gt" else None
    uuid = _s(raw.get("uuid"))[:64]
    if not uuid:
        return None

    raw_sources = raw.get("source")
    sources = [(h, _d(s)) for s in (raw_sources if isinstance(raw_sources, list) else []) if (h := _host(_s(_d(s).get("link"))))]
    cves = tuple(sorted({
        _s(s.get("id")) for h, s in sources if h == "cve.org" and _CVE.fullmatch(_s(s.get("id"))) and len(_s(s.get("id"))) <= 30
    }))
    title = next((_s(s.get("name")) for want in _TITLE_ORDER for h, s in sources if h == want and _s(s.get("name"))), "")
    title = html.unescape(title or _s(raw.get("name")))
    title = _clean(_CVE.sub("", title.replace(f"[{slug}]", "")), 160).strip(" -:") or f"Vulnerability in {slug}"
    desc = next(
        (_s(s.get("description")) for want in _DESC_ORDER for h, s in sources if h == want and _s(s.get("description"))),
        _s(raw.get("description")),
    )
    desc = _clean(html.unescape(re.sub(r"^\[[a-z]{2}\]\s*", "", desc)) or title, 1000 - len(_SUFFIX))
    refs = list(dict.fromkeys(_s(s.get("link")) for _, s in sources))[:9]
    refs.append(f"{API}/{software_type}/{slug}/")

    impact = _d(raw.get("impact"))
    c3, c2 = _d(impact.get("cvss3")), _d(impact.get("cvss"))
    severity = _SEV.get(_s(c3.get("severity")).lower()) or _SEV.get(_s(c2.get("severity")).lower()) or "MEDIUM"
    score: float | None = None
    for cvss in (c3, c2):
        try:
            value = float(_s(cvss.get("score")))
        except ValueError:
            continue
        if 0.0 < value <= 10.0:  # 0.0 means unscored upstream
            score = value
            break
    days = sorted(d for _, s in sources if _DAY.fullmatch(d := _s(s.get("date"))))
    return Entry(
        uuid=uuid, range_key=f"{lo_op}:{lo or ''}|{hi_op}:{hi or ''}|{int(unfixed)}",
        start_incl=start_incl, start_excl=start_excl,
        end_incl=hi if hi and hi_op == "le" else None, end_excl=hi if hi and hi_op == "lt" else None,
        unfixed=unfixed, severity=severity, score=score, kev=_d(impact.get("ssvc")).get("kev") is True,
        title=title, description=desc, references=tuple(refs),
        published=days[0] if days else "1970-01-01", cves=cves,
    )


def parse(doc: object, software_type: str, slug: str) -> list[Entry]:
    """Validated entries of one response. Raises FeedError if the response is not about `slug`."""
    if software_type not in ("plugin", "theme") or not _SLUG.fullmatch(slug):
        raise FeedError(f"wpvulnerability: invalid type/slug {software_type!r}/{slug!r}")
    data = _d(_d(doc).get("data"))
    if _s(data.get(software_type)) != slug:
        raise FeedError(f"wpvulnerability: response is not about {software_type} {slug}")
    raw = data.get("vulnerability")
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise FeedError(f"wpvulnerability: malformed vulnerability list for {slug}")
    entries = [e for r in raw if isinstance(r, dict) and (e := _entry(r, software_type, slug)) is not None]
    if len(entries) < len(raw):
        log.warning("wpvulnerability %s %s: dropped %d unusable entries (bad or over-long version, no range)",
                    software_type, slug, len(raw) - len(entries))
    return entries


def _pick(entries: Iterable[Entry]) -> Entry:
    return min(entries, key=lambda e: (-_RANK[e.severity], e.uuid))


def _remediation(software_type: str, e: Entry) -> str:
    if e.end_excl:
        return f"Update the {software_type} to version {e.end_excl} or later."
    if e.end_incl:
        return f"Update the {software_type} to a version newer than {e.end_incl}."
    return f"No fixed version is known: remove or replace the {software_type}."


def _record(cve_id: str, software_type: SoftwareType, slug: str, e: Entry) -> Record:
    return {
        "cve_id": cve_id, "software_type": software_type, "slug": slug,
        "cpe_vendor": VENDOR, "cpe_product": slug, "match_confidence": 0.9,
        "version_start_incl": e.start_incl, "version_start_excl": e.start_excl,
        "version_end_incl": e.end_incl, "version_end_excl": e.end_excl,
        "cvss_score": e.score, "severity": e.severity, "title": e.title,
        "description": e.description + _SUFFIX, "remediation": _remediation(software_type, e),
        "references": list(e.references), "has_exploit": e.kev, "kev": e.kev,
        "published_at": e.published, "exploit_refs": [],
    }


def to_records(entries: Iterable[Entry], software_type: SoftwareType, slug: str) -> list[Record]:
    """Rows of one slug, sorted by cve_id: CVE rows, then one WPV row per distinct range not covered by a CVE."""
    if software_type == "core" or not _SLUG.fullmatch(slug):
        raise FeedError(f"wpvuln: unsupported {software_type!r}/{slug!r}")
    items = list(entries)
    by_id: dict[str, list[Entry]] = {}
    for e in items:
        for cve in e.cves:
            by_id.setdefault(cve, []).append(e)
    rows = {cve: _record(cve, software_type, slug, _pick(es)) for cve, es in by_id.items()}
    covered = {e.range_key for e in items if e.cves}
    loose: dict[str, list[Entry]] = {}
    for e in items:
        if not e.cves and e.range_key not in covered:
            loose.setdefault(e.range_key, []).append(e)
    for rng, es in loose.items():
        wid = "WPV-" + hashlib.sha256(f"{software_type}|{slug}|{rng}".encode()).hexdigest()[:20]
        rows[wid] = _record(wid, software_type, slug, _pick(es))
    return [rows[k] for k in sorted(rows)]


def _load_state(state_dir: Path) -> dict[str, str]:
    path = state_dir / "wpvuln.json"
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data["schema"] != 1:
            raise ValueError("unsupported schema")
        slugs = {str(k): str(v) for k, v in data["slugs"].items()}
        for k, v in slugs.items():
            date.fromisoformat(v)
            if k.partition(":")[0] not in ("plugin", "theme"):
                raise ValueError(f"bad key {k}")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise FeedError(f"corrupt wpvuln state {path}: {exc}") from exc
    return slugs


def _load_recovery(state_dir: Path) -> dict[str, tuple[str, str]]:
    """cve_id -> (last tried day, recovered slug or "") of the premium-unresolved recovery."""
    path = state_dir / "wpvuln.json"
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8")).get("recovery", {})
        out = {str(k): (str(v[0]), str(v[1])) for k, v in raw.items()}
        for day, _ in out.values():
            date.fromisoformat(day)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
        raise FeedError(f"corrupt wpvuln recovery state {path}: {exc}") from exc
    return out


def _universe(state_dir: Path, fetched: Iterable[str]) -> list[Key]:
    """wporg.json slugs (plugin/theme/both/closed/absent; both and absent -> both types) plus everything already fetched."""
    keys: set[Key] = set()
    path = state_dir / "wporg.json"
    if path.exists():
        try:
            for slug, (kind, _day) in json.loads(path.read_text(encoding="utf-8"))["slugs"].items():
                for t in {"plugin": ("plugin",), "closed": ("plugin",), "theme": ("theme",), "both": ("plugin", "theme"),
                                                   "absent": ("plugin", "theme")}.get(kind, ()):
                    keys.add((t, slug))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise FeedError(f"corrupt wporg cache {path}: {exc}") from exc
    for k in fetched:
        t, _, slug = k.partition(":")
        keys.add((t, slug))
    return sorted(k for k in keys if _SLUG.fullmatch(k[1]))


def due(universe: Iterable[Key], fetched: Mapping[str, str], today: date) -> list[Key]:
    """Never fetched or fetched >= 7 days ago, oldest first (never = oldest), at most ceil(N/7)."""
    keys = sorted(set(universe))
    horizon = today.toordinal() - RESWEEP_DAYS

    def last(k: Key) -> str:
        return fetched.get(f"{k[0]}:{k[1]}", "")

    stale = [k for k in keys if not last(k) or date.fromisoformat(last(k)).toordinal() <= horizon]
    stale.sort(key=lambda k: (last(k), k))
    return stale[: math.ceil(len(keys) / RESWEEP_DAYS)]


class _Transient(Exception):
    pass


async def fetch_capped(
    client: httpx.AsyncClient, url: str, headers: Mapping[str, str], params: Mapping[str, str] | None = None,
) -> tuple[int, bytes]:
    """GET streaming the body; FeedError once it exceeds MAX_RESPONSE_BYTES (counted after decompression)."""
    async with client.stream("GET", url, headers=headers, params=params) as resp:
        body = bytearray()
        async for chunk in resp.aiter_bytes():
            body += chunk
            if len(body) > MAX_RESPONSE_BYTES:
                raise FeedError(f"{url}: response larger than {MAX_RESPONSE_BYTES} bytes")
        return resp.status_code, bytes(body)


async def _fetch(client: httpx.AsyncClient, api: str, software_type: str, slug: str) -> object:
    retrying = AsyncRetrying(
        stop=stop_after_attempt(ATTEMPTS),
        wait=wait_exponential(multiplier=_WAIT_MULTIPLIER),
        retry=retry_if_exception_type((_Transient, httpx.TransportError)),
        reraise=True,
    )
    url = f"{api.rstrip('/')}/{software_type}/{slug}/"
    try:
        async for attempt in retrying:
            with attempt:
                status, body = await fetch_capped(client, url, {"User-Agent": USER_AGENT, "Accept": "application/json"})
                if status == 429 or status >= 500:
                    raise _Transient(f"HTTP {status}")
                if status != 200:
                    raise FeedError(f"wpvulnerability: HTTP {status} for {url}")
                try:
                    return json.loads(body)
                except ValueError as exc:
                    raise _Transient("non-JSON response") from exc
    except (_Transient, httpx.TransportError) as exc:
        raise FeedError(f"wpvulnerability: {url} failed after {ATTEMPTS} attempts: {exc}") from exc
    raise AssertionError("unreachable")  # pragma: no cover


async def sync(state_dir: Path, out: Path, today: date, api: str = API, full: bool = False) -> WpvSummary:
    """Fetch today's slice and write the candidate file `out`; never touches state/wpvuln.json (see promote).

    `full` (bootstrap, once): the whole universe regardless of last-fetch dates, no MAX_BYTES cut and the recovery
    queue without its MAX_RECOVER cap. Same concurrency, retries and failure ratio as a daily run."""
    fetched = _load_state(state_dir)
    universe = _universe(state_dir, fetched)
    todo = universe if full else due(universe, fetched, today)
    sem = asyncio.Semaphore(CONCURRENCY)
    swept: list[Key] = []
    rows: list[Record] = []
    failed = 0
    size = 0

    async def one(client: httpx.AsyncClient, k: Key) -> list[Record] | None:
        async with sem:
            try:
                t: SoftwareType = "plugin" if k[0] == "plugin" else "theme"
                return to_records(parse(await _fetch(client, api, k[0], k[1]), k[0], k[1]), t, k[1])
            except FeedError:
                return None

    capped = False
    recovery: dict[str, list[str]] = {}
    async with httpx.AsyncClient(timeout=30, follow_redirects=False) as client:
        for i in range(0, len(todo), _CHUNK):
            chunk = todo[i : i + _CHUNK]
            for k, result in zip(chunk, await asyncio.gather(*(one(client, k) for k in chunk)), strict=True):
                if result is None:
                    failed += 1
                else:
                    swept.append(k)
                    rows.extend(result)
                    size += len(json.dumps(result, separators=(",", ":")))
            if not full and size >= MAX_BYTES and i + _CHUNK < len(todo):
                capped = True
                break
        from plecost_db import recover  # lazy: recover imports this module

        found = await recover.recover(client, state_dir, api, today, sem, full)
        rows.extend(found.rows)
        size += len(json.dumps(found.rows, separators=(",", ":")))
        recovery = {k: list(v) for k, v in found.tried.items()}
    if todo and failed / (len(swept) + failed) > MAX_FAILED_RATIO:
        raise FeedError(f"wpvulnerability: {failed} of {len(swept) + failed} slugs failed, nothing written")
    candidate: dict[str, object] = {
        "date": today.isoformat(), "source": VENDOR,
        "swept": [list(k) for k in swept], "upsert": sorted(rows, key=lambda r: (r["cve_id"], r["slug"])),
    }
    if recovery:
        candidate["recovery"] = recovery
    out.write_text(json.dumps(candidate, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
    return WpvSummary(len(todo), len(swept), failed, len(rows), size, capped)


def promote(state_dir: Path, candidate: Path) -> None:
    """Record the swept slugs of an uploaded candidate file as fetched on its date."""
    try:
        doc = json.loads(candidate.read_text(encoding="utf-8"))
        day = str(doc["date"])
        date.fromisoformat(day)
        swept = [f"{t}:{s}" for t, s in doc["swept"]]
        tried = doc.get("recovery", {})
        recovery = dict(_load_recovery(state_dir))
        recovery.update({str(k): (str(v[0]), str(v[1])) for k, v in tried.items()})
        for d, _ in recovery.values():
            date.fromisoformat(d)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
        raise FeedError(f"bad wpvuln candidate {candidate}: {exc}") from exc
    slugs = _load_state(state_dir)
    slugs.update(dict.fromkeys(swept, day))
    state: dict[str, object] = {"schema": 1, "slugs": slugs}
    if recovery:
        state["recovery"] = {k: list(v) for k, v in recovery.items()}
    (state_dir / "wpvuln.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def _rows(doc: Mapping[str, object], name: str) -> list[Row]:
    raw = doc.get("upsert", [])
    if not isinstance(raw, list) or not all(isinstance(r, dict) for r in raw):
        raise FeedError(f"{name}: 'upsert' must be a list of objects")
    return [r for r in raw if isinstance(r, dict)]


def merge(
    table: Mapping[Key, Row], patch: Mapping[str, object], extra: Mapping[str, object],
    rejected: Collection[str] = (), allow_bulk_add: bool = False,
) -> tuple[dict[str, object], dict[str, int]]:
    """Fold a WPVulnerability candidate into today's NVD patch (table = materialised previous full, keyed
    (cve_id, slug)). Rules: NVD wins on any shared CVE id, except that an NVD row without a lower bound takes the lower
    bound of the WPV row of the same id and slug (`_complete_start`, counted as `completed`); unchanged rows are not re-published; WPV rows of
    swept slugs that vanished upstream are deleted unless the id has an NVD row; ids NVD rejected (`rejected`, plus
    today's deletes) are never added and their existing WPV rows are deleted; kev/has_exploit of WPV rows are forced False (KEV is NVD's); too many added rows refuse (see MAX_ADDED_*);
    output is sorted."""
    nvd_rows = _rows(patch, "patch")
    raw_del = patch.get("delete", [])
    deletes = [d for d in raw_del if isinstance(d, str)] if isinstance(raw_del, list) else []
    nvd_ids = {str(r.get("cve_id")) for r in nvd_rows} | {k[0] for k, r in table.items() if r.get("cpe_vendor") != VENDOR}
    rej = set(rejected)
    rejected_or_deleted = set(deletes) | rej
    blocked = nvd_ids | rejected_or_deleted
    upserts: dict[Key, Row] = {(str(r.get("cve_id")), str(r.get("slug"))): r for r in nvd_rows}
    counts = {"added": 0, "changed": 0, "unchanged": 0, "skipped_nvd": 0, "deleted": 0, "kept": 0, "completed": 0}

    swept = {(str(t), str(s)) for t, s in (p for p in _list(extra.get("swept")) if len(p) == 2)}
    existing = {k: r for k, r in table.items() if r.get("cpe_vendor") == VENDOR and (str(r.get("software_type")), k[1]) in swept}
    wanted: set[Key] = set()
    for raw_row in _rows(extra, "extra"):
        # KEV only ever comes from the NVD feed's cisaExploitAdd (D1), and a CVE id with an NVD row blocks the WPV row
        # above, so a WPV row is never KEV: upstream ssvc.kev (unsigned third-party data) is discarded.
        row = {**raw_row, "kev": False, "has_exploit": False}
        key = (str(row.get("cve_id")), str(row.get("slug")))
        if row.get("cpe_vendor") != VENDOR or key[0] in blocked:
            counts["skipped_nvd"] += 1
            base = upserts.get(key) or table.get(key)
            if row.get("cpe_vendor") == VENDOR and key[0] not in rejected_or_deleted and base and base.get("cpe_vendor") != VENDOR:
                done = _complete_start(base, row)
                if done is not None:
                    upserts[key] = done
                    counts["completed"] += 1
        elif key in upserts:
            counts["skipped_nvd"] += 1
        else:
            wanted.add(key)
            old = table.get(key)
            if old is None:
                counts["added"] += 1
            elif old == row:
                counts["unchanged"] += 1
                continue
            else:
                counts["changed"] += 1
            upserts[key] = row
    rec = extra.get("recovery")  # {cve: [day, slug]}: rows found by recover.py, at most MAX_RECOVER, on top of the limit
    n_recovered = sum(1 for v in rec.values() if isinstance(v, list) and len(v) == 2 and v[1]) if isinstance(rec, dict) else 0
    limit = min(MAX_ADDED_ABS, max(MIN_CHANGE_BASE, MAX_ADDED_PER_SLUG * len(swept))) + min(MAX_RECOVER, n_recovered)
    if counts["added"] > limit and not allow_bulk_add:
        raise FeedError(
            f"wpvulnerability: {counts['added']} new rows for {len(swept)} swept slugs (limit {limit}): refusing "
            "(a deliberate bootstrap needs --allow-bulk-add)"
        )
    vanished = {k for k in existing if k not in wanted}
    gone = {k for k in vanished if k[0] not in nvd_ids and k[0] not in rej}
    if len(existing) >= MIN_CHANGE_BASE and (counts["changed"] + len(gone)) / len(existing) > MAX_CHANGED_RATIO:
        raise FeedError(
            f"wpvulnerability: {counts['changed'] + len(gone)} of {len(existing)} existing rows of the swept slugs "
            f"changed or vanished (limit {MAX_CHANGED_RATIO:.0%}): refusing"
        )
    for cve_id in sorted({k[0] for k, r in table.items() if r.get("cpe_vendor") == VENDOR and k[0] in rej} - set(deletes)):
        deletes.append(cve_id)
        counts["deleted"] += 1
    upsert_ids = {k[0] for k in upserts}
    for cve_id in sorted({k[0] for k in vanished}):
        # a delete is by id (all slugs) and a same-patch upsert cancels it: keep the stale row (module docstring)
        if cve_id in nvd_ids or cve_id in upsert_ids or any(k[0] == cve_id and k not in vanished for k in table):
            counts["kept"] += 1
        elif cve_id not in deletes:
            deletes.append(cve_id)
            counts["deleted"] += 1
    result = {k: v for k, v in patch.items() if k not in ("upsert", "delete")}
    result["upsert"] = [upserts[k] for k in sorted(upserts)]
    result["delete"] = sorted(set(deletes))
    return result, counts


def _ver(row: Row, key: str) -> Version | None:
    v = row.get(key)
    return Version(v) if isinstance(v, str) and v else None


def _complete_start(base: Row, wpv: Row) -> Row | None:
    """NVD row with the lower bound of the WPVulnerability row of the same CVE id and slug, or None when it does not apply.

    Applies only if the NVD row has no lower bound (both start fields empty) and the WPV row has one. The NVD upper
    bound is always kept (WPV's is not used). If the WPV start would leave an empty range (start above or at the NVD
    end) or a version does not parse, the NVD row stays as it is and a warning is logged."""
    if any(base.get(k) for k in ("version_start_incl", "version_start_excl")):
        return None
    start = {k: wpv.get(k) for k in ("version_start_incl", "version_start_excl") if wpv.get(k)}
    if not start:
        return None
    try:
        lo_incl, lo_excl = _ver(wpv, "version_start_incl"), _ver(wpv, "version_start_excl")
        hi_incl, hi_excl = _ver(base, "version_end_incl"), _ver(base, "version_end_excl")
    except InvalidVersion:
        log.warning("wpvulnerability %s %s: unparsable version, NVD range kept", base.get("cve_id"), base.get("slug"))
        return None
    empty = (
        (lo_incl is not None and ((hi_incl is not None and lo_incl > hi_incl) or (hi_excl is not None and lo_incl >= hi_excl)))
        or (lo_excl is not None and ((hi_incl is not None and lo_excl >= hi_incl) or (hi_excl is not None and lo_excl >= hi_excl)))
    )
    if empty:
        log.warning("wpvulnerability %s %s: WPV start %s is not below the NVD end, NVD range kept",
                    base.get("cve_id"), base.get("slug"), start)
        return None
    return {**base, "version_start_incl": start.get("version_start_incl"), "version_start_excl": start.get("version_start_excl")}


def _list(value: object) -> list[list[object]]:
    return [p for p in value if isinstance(p, list)] if isinstance(value, list) else []
