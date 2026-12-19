"""Sync orchestration: NVD feeds -> daily patch + committed state (WP-D).

Timestamps: only the `.meta` `lastModifiedDate` and the per-record `lastModified` (both UTC) are used;
they are handled here as naive UTC datetimes. The feed header `timestamp` is local Eastern and ignored.
"""
from __future__ import annotations

import json
import logging
import pickle
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from plecost_db import mapping, nvd
from plecost_db.model import Cve, FeedError, FeedMeta, SyncSummary
from plecost_db.wporg import WpOrgOracle

FEED_BASE = "https://nvd.nist.gov/feeds/json/cve/2.0"
MODIFIED = "nvdcve-2.0-modified"
FIRST_YEAR = 2002
BUDGET = 40 << 20                    # patch byte budget (clients and the release gate cap at 45 MiB)
OVERLAP = timedelta(hours=24)        # modified mode re-reads a day: idempotent and safe against skew
STALE = timedelta(hours=36)
GAP = timedelta(days=8)              # the modified feed only covers the last 8 days
_TIERS = {"nvd-affected": "affected", "nvd-reference": "reference", "wporg-name": "name", "nvd-description": "description"}

log = logging.getLogger(__name__)


@dataclass(slots=True)
class _Entry:
    lm: datetime
    blob: bytes | None               # WordPress, not Rejected: the pickled Cve, compressed (peak RSS in a backfill)
    rejected: bool


@dataclass(slots=True)
class _Group:
    lm: datetime
    cve_id: str
    rows: tuple[tuple[str, str, bytes], ...]   # (slug, cpe_vendor, compact JSON of the record): dicts cost 3x
    delete: bool
    reason: str
    wp_component: bool
    size: int
    names: tuple[str, ...] = ()                # premium-unresolved only: what recover.py searches by


def _ts(text: str) -> datetime:
    """NVD timestamp -> naive UTC."""
    try:
        d = datetime.fromisoformat(text)
    except ValueError as exc:
        raise FeedError(f"bad timestamp {text!r}") from exc
    return d.astimezone(UTC).replace(tzinfo=None) if d.tzinfo else d


def _fmt(d: datetime) -> str:
    return d.isoformat(timespec="milliseconds")


def _compact(obj: object) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass(frozen=True, slots=True)
class _State:
    raw: dict[str, object]
    last_modified: datetime | None
    feed_sha256: str | None
    budget_cut: bool


def _load_state(path: Path, allow_missing: bool) -> _State:
    if not path.is_file():
        if allow_missing:
            return _State({}, None, None, False)
        raise FeedError(f"{path} not found: commit state/sync.json or pass --backfill-since")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise FeedError(f"corrupt state {path}: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("last_modified"), str):
        raise FeedError(f"corrupt state {path}: missing last_modified")
    sha = raw.get("modified_feed_sha256", raw.get("feed_sha256"))
    run = raw.get("run")
    return _State(
        raw,
        _ts(str(raw["last_modified"])),
        sha if isinstance(sha, str) else None,
        isinstance(run, dict) and run.get("budget_cut") is True,
    )


def _thaw(blob: bytes) -> Cve:
    cve = pickle.loads(zlib.decompress(blob))  # our own bytes, never external input
    if not isinstance(cve, Cve):
        raise FeedError("internal: corrupt in-memory CVE")
    return cve


def _scan(path: Path, sha: str, threshold: datetime) -> tuple[dict[str, _Entry], datetime | None]:
    """Whole feed or nothing: the result is only returned once the sha256 has been verified."""
    found: dict[str, _Entry] = {}
    top: datetime | None = None
    for cve in nvd.iter_feed(path, sha):
        lm = _ts(cve.last_modified)
        if top is None or lm > top:
            top = lm
        if lm <= threshold:
            continue
        rejected = cve.status == "Rejected"
        keep = None if rejected or not nvd.is_wordpress(cve) else zlib.compress(pickle.dumps(cve))
        prev = found.get(cve.id)
        if prev is None or lm >= prev.lm:
            found[cve.id] = _Entry(lm, keep, rejected)
    return found, top


async def _read_feed(
    client: httpx.AsyncClient, base: str, name: str, workdir: Path, threshold: datetime,
    into: dict[str, _Entry], meta: FeedMeta | None = None,
) -> tuple[FeedMeta, datetime | None]:
    """Download, stream and delete one feed; a sha mismatch re-fetches meta and the file once."""
    dest = workdir / f"{name}.json.gz"
    for attempt in (1, 2):
        meta = meta or await nvd.fetch_meta(client, base, name)
        try:
            await nvd.download(client, base, name, dest)
            found, top = _scan(dest, meta.sha256, threshold)
        except FeedError as exc:
            if attempt == 2 or "sha256 mismatch" not in str(exc):
                raise
            meta = None
            continue
        finally:
            dest.unlink(missing_ok=True)
        for cid, e in found.items():  # newest wins; the later-read feed wins ties
            prev = into.get(cid)
            if prev is None or e.lm >= prev.lm:
                into[cid] = e
        return meta, top
    raise AssertionError("unreachable")


def _cut(groups: list[_Group], budget: int) -> int:
    """Number of leading groups to keep: whole `lastModified` values only, so resuming strictly after the
    last kept timestamp loses nothing and repeats nothing."""
    total = 0
    for i, g in enumerate(groups):
        if total + g.size > budget:
            while i > 0 and groups[i - 1].lm == g.lm:
                i -= 1
            if i == 0:
                raise FeedError(f"the first group of records ({g.cve_id}, {g.size} bytes) exceeds the patch budget")
            return i
        total += g.size
    return len(groups)


async def sync(
    state_dir: Path,
    output_patch: Path,
    workdir: Path,
    feed_base: str,
    backfill_since: datetime | None,
    now: datetime,
) -> SyncSummary:
    now_utc = now.astimezone(UTC) if now.tzinfo else now.replace(tzinfo=UTC)
    state_dir.mkdir(parents=True, exist_ok=True)
    workdir.mkdir(parents=True, exist_ok=True)
    state = _load_state(state_dir / "sync.json", allow_missing=backfill_since is not None)
    explicit = backfill_since is not None
    stored = state.last_modified

    async with httpx.AsyncClient(timeout=httpx.Timeout(60.0, read=300.0), follow_redirects=True) as client:
        meta = await nvd.fetch_meta(client, feed_base, MODIFIED)
        meta_lm = meta.last_modified.astimezone(UTC).replace(tzinfo=None)
        if now_utc.replace(tzinfo=None) - meta_lm > STALE:
            raise FeedError(f"modified feed stale: last modified {_fmt(meta_lm)}")

        if backfill_since is not None:
            mode, threshold = "backfill", _ts(backfill_since.isoformat())
        else:
            assert stored is not None
            # After a budget cut resume strictly after the cut boundary: an overlap would loop forever.
            threshold = stored if state.budget_cut else stored - OVERLAP
            mode = "backfill" if threshold < meta_lm - GAP else "modified"

        entries: dict[str, _Entry] = {}
        mod_meta = meta
        mod_top: datetime | None = None
        if mode == "modified" and not explicit and not state.budget_cut and meta.sha256 == state.feed_sha256:
            pass  # same feed as the last completed run: nothing new
        else:
            if mode == "backfill":
                for year in range(FIRST_YEAR, now_utc.year + 1):
                    await _read_feed(client, feed_base, f"nvdcve-2.0-{year}", workdir, threshold, entries)
            # In backfill the modified feed is read last (newest wins) and gives the high-water mark.
            mod_meta, mod_top = await _read_feed(
                client, feed_base, MODIFIED, workdir, threshold, entries, meta if mode == "modified" else None
            )

        wp = [(cid, e.blob) for cid, e in sorted(entries.items()) if e.blob is not None]
        oracle = WpOrgOracle.load(state_dir / "wporg.json")
        slugs: set[str] = set()
        names: set[str] = set()
        for _, blob in wp:
            s, n = mapping.candidates(_thaw(blob))
            slugs |= s
            names |= n
        try:
            await oracle.prefetch(client, frozenset(slugs), frozenset(names), now_utc.date())
        finally:
            oracle.save(state_dir / "wporg.json")  # facts only: keep them even when the run fails

    groups: list[_Group] = []
    for cid, blob in wp:
        cve = _thaw(blob)
        res = mapping.map_cve(cve, oracle)
        rows = tuple((r["slug"], r["cpe_vendor"], _compact(r)) for r in res.records)
        size = sum(len(b) + 1 for _, _, b in rows) or len(cid)
        product = tuple(n[:100] for n in mapping.product_names(cve)[:3]) if res.reason == "premium-unresolved" else ()
        groups.append(_Group(entries[cid].lm, cid, rows, False, res.reason, res.wp_component, size, product))
    for cid, e in entries.items():
        if e.rejected:
            groups.append(_Group(e.lm, cid, (), True, "rejected", False, len(cid) + 3))
    records_newer = len(entries)
    del entries, wp  # peak RSS: the mapped rows are all that is needed from here
    groups.sort(key=lambda g: (g.lm, g.cve_id))

    keep = _cut(groups, BUDGET)
    cut = keep < len(groups)
    groups = groups[:keep]
    if cut:
        new_lm = groups[-1].lm
        if not explicit and stored is not None and new_lm <= stored:
            raise FeedError(f"budget cut did not advance last_modified ({_fmt(new_lm)} <= {_fmt(stored)})")
    else:
        new_lm = max([x for x in (mod_top, None if explicit else stored) if x is not None] or [threshold])

    upsert = sorted((g.cve_id, slug, vendor, raw) for g in groups for slug, vendor, raw in g.rows)
    delete = sorted(g.cve_id for g in groups if g.delete)
    patch = (
        b'{"date":"' + now_utc.date().isoformat().encode() + b'","source":"nvd-feed","upsert":['
        + b",".join(raw for _, _, _, raw in upsert) + b'],"delete":' + _compact(delete) + b"}"
    )

    tiers = {t: 0 for t in ("cpe", *_TIERS.values())}
    for _, _, vendor, _ in upsert:
        tiers[_TIERS.get(vendor, "cpe")] += 1
    wp_groups = [g for g in groups if not g.delete]
    unmapped = [g for g in wp_groups if not g.rows]
    for g in unmapped:
        if g.wp_component:
            log.warning("unmapped WordPress CVE %s: %s", g.cve_id, g.reason)
    counts = {
        "records_newer": records_newer, "wordpress": len(wp_groups),
        "wp_component": sum(g.wp_component for g in wp_groups), "mapped_records": len(upsert),
        "unmapped": len(unmapped), "unmapped_wp_component": sum(g.wp_component for g in unmapped),
        "rejected_deleted": len(delete),
    }

    output_patch.parent.mkdir(parents=True, exist_ok=True)
    output_patch.write_bytes(patch)
    new_state: dict[str, object] = {
        "schema": 2, "last_modified": _fmt(new_lm), "modified_feed_sha256": mod_meta.sha256,
    }
    if "release_schema" in state.raw:
        new_state["release_schema"] = state.raw["release_schema"]
    new_state["updated_at"] = now_utc.isoformat(timespec="seconds")
    new_state["run"] = {
        "mode": mode, "since": _fmt(threshold) if mode == "backfill" else None, "budget_cut": cut,
        "counts": {**counts, "by_tier": tiers},
    }
    old_rejected = state.raw.get("rejected")  # every NVD-rejected id ever seen: the WPVulnerability merge must not resurrect them
    new_state["rejected"] = sorted({*(old_rejected if isinstance(old_rejected, list) else []), *delete})
    # premium-unresolved CVEs stay until NVD maps, rejects or re-lists them (any group of this run replaces the old entry)
    old_unresolved = state.raw.get("unresolved")
    seen = {g.cve_id for g in groups}
    new_state["unresolved"] = dict(sorted({
        **{k: v for k, v in (old_unresolved if isinstance(old_unresolved, dict) else {}).items() if k not in seen},
        **{g.cve_id: list(g.names) for g in unmapped if g.names},
    }.items()))
    new_state["unmapped"] = [{"id": g.cve_id, "reason": g.reason, "wp_component": g.wp_component} for g in unmapped]
    (state_dir / "sync.json").write_text(json.dumps(new_state, indent=1) + "\n", encoding="utf-8")
    return SyncSummary(mode, _fmt(new_lm), {**counts, **{f"tier_{t}": n for t, n in tiers.items()}}, cut, len(patch))
