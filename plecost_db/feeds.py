"""Incremental sync from the NVD JSON 2.0 data feeds (no API, no CPE dependency).

NVD stopped enriching most WordPress CVEs (no `configurations`), so records
without CPE data are mapped from their references (slug), description
(component type, affected version) and metrics (CVSS).
"""
from __future__ import annotations

import gzip
import hashlib
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from plecost.database.engine import make_engine, make_session_factory
from plecost.database.models import Base, NormalizedVuln, PluginsWordlist, ThemesWordlist
from plecost_db.updater import _fetch_kev_ids, _upsert_vuln_free, process_nvd_batch

logger = logging.getLogger(__name__)

FEED_BASE = "https://nvd.nist.gov/feeds/json/cve/2.0"
MODIFIED_FEED = "nvdcve-2.0-modified"
MODIFIED_WINDOW_DAYS = 8  # the modified feed only covers the last 8 days
DESCRIPTION_CONFIDENCE = 0.9
DESCRIPTION_SOURCE = "nvd-description"


class FeedError(Exception):
    """Source, download, checksum, parse or state error: the job must fail."""


# --------------------------------------------------------------------------
# Mapping from references / description / metrics
# --------------------------------------------------------------------------

_SLUG = r"([a-z0-9][a-z0-9_\-]{0,100})"
_REF_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"wordpress\.org/plugins/" + _SLUG + r"(?:[/?#]|$)"), "plugin"),
    (re.compile(r"wordpress\.org/themes/" + _SLUG + r"(?:[/?#]|$)"), "theme"),
    (re.compile(r"plugins\.trac\.wordpress\.org/(?:browser|changeset/[^/]+)/" + _SLUG + r"(?:[/?#]|$)"), "plugin"),
    (re.compile(r"themes\.trac\.wordpress\.org/(?:browser|changeset/[^/]+)/" + _SLUG + r"(?:[/?#]|$)"), "theme"),
    (re.compile(r"plugins\.svn\.wordpress\.org/" + _SLUG + r"/"), "plugin"),
    (re.compile(r"patchstack\.com/database/(?:wordpress/)?plugin/" + _SLUG + r"/", re.I), "plugin"),
    (re.compile(r"patchstack\.com/database/(?:wordpress/)?theme/" + _SLUG + r"/", re.I), "theme"),
]
_NOT_SLUGS = {"browse", "search", "tags", "trunk", "new", "popular", "featured"}

_VER = r"v?(\d+(?:\.\d+)*)"
_RANGE_RE = re.compile(r"from\s+(n/a|\d+(?:\.\d+)*)\s+(?:through|to)\s+" + _VER, re.I)
_END_INCL_RES = [
    re.compile(r"up\s+to,?\s+and\s+including,?\s+" + _VER, re.I),
    re.compile(r"(?:<=|&lt;=|≤)\s*" + _VER),
    re.compile(r"\bthrough\s+" + _VER, re.I),
]
_END_EXCL_RES = [
    re.compile(r"up\s+to,?\s+but\s+not\s+including,?\s+" + _VER, re.I),
    re.compile(r"\bbefore\s+" + _VER, re.I),
    re.compile(r"\bprior\s+to\s+" + _VER, re.I),
    re.compile(r"\bearlier\s+than\s+" + _VER, re.I),
    re.compile(r"(?<![<=])(?:<|&lt;)\s*" + _VER),
]
_PLUGIN_RE = re.compile(r"plugin\s+for\s+WordPress", re.I)
_THEME_RE = re.compile(r"theme\s+for\s+WordPress", re.I)
_CORE_RE = re.compile(r"\bWordPress(?:\s+core)?\s+(?:before|prior\s+to|through|up\s+to|<=?|versions?)\b", re.I)


def slug_from_refs(refs: list[str]) -> tuple[str, str] | None:
    """First (slug, software_type) found in reference URLs, or None."""
    for url in refs:
        for pattern, sw_type in _REF_PATTERNS:
            m = pattern.search(url)
            if m and m.group(1).lower() not in _NOT_SLUGS:
                return m.group(1).lower(), sw_type
    return None


def version_bounds(desc: str) -> dict[str, str | None] | None:
    """Affected range from an English description, or None if absent/ambiguous."""
    out: dict[str, str | None] = {
        "version_start_incl": None, "version_start_excl": None,
        "version_end_incl": None, "version_end_excl": None,
    }
    m = _RANGE_RE.search(desc)
    if m:
        if m.group(1).lower() != "n/a" and m.group(1) != "0":
            out["version_start_incl"] = m.group(1)
        out["version_end_incl"] = m.group(2)
        return out
    incl = {m2.group(1) for r in _END_INCL_RES for m2 in r.finditer(desc)}
    excl = {m2.group(1) for r in _END_EXCL_RES for m2 in r.finditer(desc)}
    if len(incl) + len(excl) != 1:  # none, or several ranges: too risky to guess
        return None
    if incl:
        out["version_end_incl"] = next(iter(incl))
    else:
        out["version_end_excl"] = next(iter(excl))
    return out


def _cvss(metrics: dict[str, Any]) -> tuple[float | None, str]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        entries = metrics.get(key) or []
        if entries:
            best = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            data = best.get("cvssData", {})
            sev = str(data.get("baseSeverity", "")).upper()
            return data.get("baseScore"), sev if sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "MEDIUM"
    return None, "MEDIUM"


def map_by_description(cve: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """Map a CVE without CPE data. Returns (record, "") or (None, reason)."""
    cve_id = str(cve.get("id", ""))
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    refs = [r["url"] for r in cve.get("references", []) if "url" in r]
    bounds = version_bounds(desc)
    if bounds is None:
        return None, "no unambiguous affected version in description"
    found = slug_from_refs(refs)
    if found:
        slug, sw_type = found
    elif _CORE_RE.search(desc) and not (_PLUGIN_RE.search(desc) or _THEME_RE.search(desc)):
        slug, sw_type = "wordpress", "core"
    else:
        return None, "no slug in references"
    if sw_type == "plugin" and _THEME_RE.search(desc) and not _PLUGIN_RE.search(desc):
        sw_type = "theme"  # description is more specific than a shared trac/svn URL
    score, severity = _cvss(cve.get("metrics", {}))
    published = str(cve.get("published", ""))
    return {
        "cve_id": cve_id,
        "software_type": sw_type,
        "slug": slug,
        "cpe_vendor": DESCRIPTION_SOURCE,
        "cpe_product": slug,
        "match_confidence": DESCRIPTION_CONFIDENCE,
        **bounds,
        "cvss_score": score,
        "severity": severity,
        "title": f"{slug}: {cve_id}",
        "description": desc,
        "remediation": ("Update WordPress to the latest version." if sw_type == "core"
                        else "Update the plugin/theme to the latest version."),
        "references": refs,
        "has_exploit": False,
        "published_at": published[:10],
    }, ""


def _is_wordpress(cve: dict[str, Any]) -> bool:
    blob = json.dumps(cve.get("descriptions", [])) + json.dumps(cve.get("references", []))
    blob += json.dumps(cve.get("configurations", []))
    return "wordpress" in blob.lower()


def _has_cpe(cve: dict[str, Any]) -> bool:
    return any(
        node.get("cpeMatch")
        for conf in cve.get("configurations", []) for node in conf.get("nodes", [])
    )


# --------------------------------------------------------------------------
# Feed download
# --------------------------------------------------------------------------

def parse_meta(text: str) -> dict[str, str]:
    meta = dict(line.split(":", 1) for line in text.splitlines() if ":" in line)
    if "sha256" not in meta or "lastModifiedDate" not in meta:
        raise FeedError("feed .meta is missing sha256/lastModifiedDate")
    meta["sha256"] = meta["sha256"].strip().lower()
    return meta


async def fetch_meta(client: httpx.AsyncClient, base: str, name: str) -> dict[str, str]:
    try:
        r = await client.get(f"{base}/{name}.meta")
        r.raise_for_status()
    except httpx.HTTPError as e:
        raise FeedError(f"cannot fetch {name}.meta: {e}") from e
    return parse_meta(r.text)


async def download_feed(
    client: httpx.AsyncClient, base: str, name: str, meta: dict[str, str], workdir: Path,
) -> list[dict[str, Any]]:
    """Stream the .json.gz to disk, check the .meta sha256 (of the uncompressed JSON), parse."""
    dest = workdir / f"{name}.json.gz"
    try:
        async with client.stream("GET", f"{base}/{name}.json.gz") as r:
            r.raise_for_status()
            with dest.open("wb") as fh:
                async for chunk in r.aiter_bytes():
                    fh.write(chunk)
    except httpx.HTTPError as e:
        raise FeedError(f"cannot download {name}.json.gz: {e}") from e
    try:
        digest = hashlib.sha256()
        with gzip.open(dest, "rb") as gz:
            while chunk := gz.read(1 << 20):
                digest.update(chunk)
        if digest.hexdigest() != meta["sha256"]:
            raise FeedError(f"{name}: sha256 mismatch with .meta")
        # shortcut: whole file parsed in memory (~50 MB modified, a few hundred MB per year)
        with gzip.open(dest, "rb") as gz:
            data = json.load(gz)
        vulns = data["vulnerabilities"]
    except (OSError, EOFError, ValueError, KeyError) as e:
        raise FeedError(f"cannot parse {name}.json.gz: {e}") from e
    finally:
        dest.unlink(missing_ok=True)
    if not isinstance(vulns, list):
        raise FeedError(f"{name}: unexpected format")
    return vulns


# --------------------------------------------------------------------------
# State + sync
# --------------------------------------------------------------------------

def load_state(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        str(state["last_modified"])
    except (ValueError, KeyError) as e:
        raise FeedError(f"corrupt state file {path}: {e}") from e
    return dict(state)


def _parse_meta_date(value: str) -> datetime:
    dt = datetime.fromisoformat(value.strip())
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


async def _slugs(sf: async_sessionmaker[AsyncSession]) -> tuple[list[str], list[str]]:
    async with sf() as session:
        plugins = (await session.execute(select(PluginsWordlist.slug))).scalars().all()
        themes = (await session.execute(select(ThemesWordlist.slug))).scalars().all()
    return list(plugins), list(themes)


async def sync_feeds(
    db_url: str,
    state_path: Path,
    output_patch: Path,
    workdir: Path,
    feed_base: str = FEED_BASE,
    backfill_since: str | None = None,
) -> dict[str, Any]:
    """Run one sync. Raises FeedError on any source problem; state is written last."""
    state = load_state(state_path)
    now = datetime.now(timezone.utc)
    workdir.mkdir(parents=True, exist_ok=True)

    async with httpx.AsyncClient(
        timeout=120, follow_redirects=True,
        headers={"User-Agent": "Plecost/4.0 (security research; github.com/Plecost/plecost)"},
    ) as client:
        vulns: list[dict[str, Any]] = []
        feed_sha: str | None = None
        if backfill_since:
            try:
                since = datetime.fromisoformat(backfill_since)
            except ValueError as e:
                raise FeedError(f"bad --backfill-since: {e}") from e
            threshold = since.strftime("%Y-%m-%dT%H:%M:%S")
            for year in range(since.year, now.year + 1):
                name = f"nvdcve-2.0-{year}"
                meta = await fetch_meta(client, feed_base, name)
                vulns += await download_feed(client, feed_base, name, meta, workdir)
        else:
            if state is None:
                raise FeedError(f"no state file at {state_path}: run once with --backfill-since")
            threshold = str(state["last_modified"])
            meta = await fetch_meta(client, feed_base, MODIFIED_FEED)
            feed_sha = meta["sha256"]
            gap_limit = _parse_meta_date(meta["lastModifiedDate"]) - timedelta(days=MODIFIED_WINDOW_DAYS)
            last = datetime.fromisoformat(threshold).replace(tzinfo=timezone.utc)
            if last < gap_limit:
                raise FeedError(
                    f"state ({threshold}) is older than the modified feed window; "
                    "run with --backfill-since to recover the gap"
                )
            if feed_sha != state.get("feed_sha256"):
                vulns = await download_feed(client, feed_base, MODIFIED_FEED, meta, workdir)

        newer = [v for v in vulns if str(v.get("cve", {}).get("lastModified", "")) > threshold]
        wp = [v for v in newer
              if _is_wordpress(v["cve"]) and v["cve"].get("vulnStatus") != "Rejected"]

        engine = make_engine(db_url)
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            sf = make_session_factory(engine)
            plugin_slugs, theme_slugs = await _slugs(sf)

            records: list[dict[str, Any]] = []
            cpe_items = [v for v in wp if _has_cpe(v["cve"])]
            if cpe_items:
                await process_nvd_batch(cpe_items, sf, plugin_slugs, theme_slugs, records, http_client=client)
            mapped_ids = {r["cve_id"] for r in records}
            kev = await _fetch_kev_ids(client)

            unmapped: list[tuple[str, str]] = []
            desc_records: list[dict[str, Any]] = []
            for v in wp:
                cve = v["cve"]
                if cve["id"] in mapped_ids:
                    continue
                rec, reason = map_by_description(cve)
                if rec is None:
                    unmapped.append((cve["id"], reason))
                else:
                    rec["has_exploit"] = cve["id"] in kev
                    desc_records.append(rec)
            async with sf() as session:
                for rec in desc_records:
                    await _upsert_vuln_free(session, _to_row(rec))
                await session.commit()
            records += desc_records
        finally:
            await engine.dispose()

    patch = {
        "date": now.strftime("%Y-%m-%d"),
        "source": "nvd-feed",
        "upsert": records,
        "delete": [],
    }
    output_patch.parent.mkdir(parents=True, exist_ok=True)
    output_patch.write_text(json.dumps(patch, indent=2, ensure_ascii=False), encoding="utf-8")

    last_modified = max(
        [threshold] + [str(v["cve"]["lastModified"]) for v in newer]
    )
    summary = {
        "last_modified": last_modified,
        "feed_sha256": feed_sha,
        "updated_at": now.isoformat(),
        "counts": {
            "records_newer": len(newer), "wordpress": len(wp), "mapped": len(records),
            "mapped_by_description": len(desc_records), "unmapped": len(unmapped),
        },
        "unmapped_ids": [i for i, _ in unmapped],
    }
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    for cve_id, reason in unmapped:
        logger.warning("unmapped WordPress CVE %s: %s", cve_id, reason)
    return summary


def _to_row(rec: dict[str, Any]) -> NormalizedVuln:
    return NormalizedVuln(
        cve_id=rec["cve_id"], software_type=rec["software_type"], slug=rec["slug"],
        cpe_vendor=rec["cpe_vendor"], cpe_product=rec["cpe_product"],
        match_confidence=rec["match_confidence"],
        version_start_incl=rec["version_start_incl"], version_start_excl=rec["version_start_excl"],
        version_end_incl=rec["version_end_incl"], version_end_excl=rec["version_end_excl"],
        cvss_score=rec["cvss_score"], severity=rec["severity"], title=rec["title"],
        description=rec["description"], remediation=rec["remediation"],
        references_json=json.dumps(rec["references"]), has_exploit=rec["has_exploit"],
        published_at=rec["published_at"],
    )
