"""WP-D: feeds.sync end to end against respx-served NVD feeds and wordpress.org. Legacy cases of the old
sync_feeds (git 9e184e9) are kept where they still apply."""
from __future__ import annotations

import gzip
import hashlib
import json
import math
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
import respx
from tenacity import wait_none
from typer.testing import CliRunner

from plecost_db import feeds, nvd, wporg
from plecost_db.cli import app
from plecost_db.model import FeedError

BASE = "http://feeds.test/cve/2.0"
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
META_LM = "2026-12-19T11:00:00+00:00"
STATE0 = "2026-12-15T00:00:00.000"
WPORG = r"https://api\.wordpress\.org/.*"


def vuln(cid: str, desc: str, refs: list[str], lm: str, status: str = "Deferred",
         conf: list[dict[str, object]] | None = None) -> dict[str, object]:
    cve: dict[str, object] = {
        "id": cid, "published": "2026-12-01T10:00:00.000", "lastModified": lm, "vulnStatus": status,
        "descriptions": [{"lang": "en", "value": desc}], "references": [{"url": u} for u in refs], "metrics": {},
    }
    if conf:
        cve["configurations"] = conf
    return {"cve": cve}


def plugin(cid: str, slug: str, lm: str, ver: str = "1.4") -> dict[str, object]:
    return vuln(cid, f"The {slug} plugin for WordPress is vulnerable in all versions up to, and including, {ver}.",
                [f"https://wordpress.org/plugins/{slug}/"], lm)


CPE_CONF: list[dict[str, object]] = [{"nodes": [{"cpeMatch": [{
    "vulnerable": True, "criteria": "cpe:2.3:a:vendor:akismet:*:*:*:*:*:wordpress:*:*",
    "versionEndExcluding": "5.0"}]}]}]

VULNS = [
    plugin("CVE-2026-0001", "foo", "2026-12-18T10:00:00.000"),
    vuln("CVE-2026-0002", "Akismet issue", ["https://wordpress.org/plugins/akismet/"],
         "2026-12-18T11:00:00.000", status="Analyzed", conf=CPE_CONF),
    vuln("CVE-2026-0003", "The Bar plugin for WordPress has XSS, no version given.",
         ["https://wordpress.org/plugins/bar/"], "2026-12-18T12:00:00.000"),
    vuln("CVE-2026-0004", "Linux kernel bug", [], "2026-12-18T13:00:00.000"),
    plugin("CVE-2026-0005", "old", "2020-01-01T00:00:00.000", "1.0"),
]


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    for fn in (nvd._get_text, nvd._stream_to):
        monkeypatch.setattr(getattr(fn, "retry"), "wait", wait_none())
    monkeypatch.setattr(wporg, "_WAIT_MULTIPLIER", 0.0)


@pytest.fixture
def net() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:
        router.get(url__regex=WPORG).mock(return_value=httpx.Response(200, json={"slug": "x"}))
        yield router


def serve(net: respx.MockRouter, name: str, vulns: list[dict[str, object]], *, sha: str | None = None,
          status: int = 200, lm: str = META_LM) -> None:
    raw = json.dumps({"format": "NVD_CVE", "vulnerabilities": vulns}).encode()
    real = hashlib.sha256(raw).hexdigest()
    net.get(f"{BASE}/{name}.meta").mock(return_value=httpx.Response(200, text=f"lastModifiedDate:{lm}\nsha256:{sha or real}\n"))
    net.get(f"{BASE}/{name}.json.gz").mock(return_value=httpx.Response(status, content=gzip.compress(raw)))


def serve_years(net: respx.MockRouter, by_year: dict[int, list[dict[str, object]]]) -> None:
    for year in range(feeds.FIRST_YEAR, NOW.year + 1):
        serve(net, f"nvdcve-2.0-{year}", by_year.get(year, []))


@dataclass
class Env:
    state_dir: Path
    patch: Path
    work: Path

    @property
    def state(self) -> dict[str, object]:
        data = json.loads((self.state_dir / "sync.json").read_text())
        assert isinstance(data, dict)
        return data

    def write_state(self, **kw: object) -> None:
        doc: dict[str, object] = {"schema": 2, "last_modified": STATE0, "modified_feed_sha256": None, **kw}
        self.state_dir.mkdir(exist_ok=True)
        (self.state_dir / "sync.json").write_text(json.dumps(doc))

    def upserts(self) -> list[dict[str, object]]:
        doc = json.loads(self.patch.read_text())
        assert doc["source"] == "nvd-feed"
        return list(doc["upsert"])

    def ids(self) -> list[str]:
        return [str(r["cve_id"]) for r in self.upserts()]

    async def run(self, since: datetime | None = None, now: datetime = NOW) -> feeds.SyncSummary:
        return await feeds.sync(self.state_dir, self.patch, self.work, BASE, since, now)


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path / "state", tmp_path / "patch.json", tmp_path / "work")


async def test_end_to_end_two_runs(env: Env, net: respx.MockRouter) -> None:
    env.write_state()
    serve(net, feeds.MODIFIED, VULNS)
    summary = await env.run()
    assert summary.mode == "modified" and not summary.budget_cut
    assert env.ids() == ["CVE-2026-0001", "CVE-2026-0002"]  # 0003 unmapped, 0004 not WP, 0005 old
    by_id = {str(r["cve_id"]): r for r in env.upserts()}
    assert by_id["CVE-2026-0001"]["version_end_incl"] == "1.4"
    assert by_id["CVE-2026-0002"]["version_end_excl"] == "5.0"  # CPE path
    doc = json.loads(env.patch.read_text())
    assert doc["date"] == "2026-12-19" and doc["delete"] == []
    assert summary.patch_bytes == env.patch.stat().st_size
    st = env.state
    assert st["last_modified"] == "2026-12-18T13:00:00.000" and st["schema"] == 2
    assert st["updated_at"] == "2026-12-19T12:00:00+00:00"
    run = st["run"]
    assert isinstance(run, dict) and run["mode"] == "modified" and run["budget_cut"] is False
    assert run["counts"]["mapped_records"] == 2 and run["counts"]["unmapped"] == 1
    assert st["unmapped"] == [{"id": "CVE-2026-0003", "reason": "no-version", "wp_component": True}]
    assert (env.state_dir / "wporg.json").is_file()

    # second run, same feed sha: no download, an empty patch is legitimate, state keeps last_modified
    net.get(f"{BASE}/{feeds.MODIFIED}.json.gz").mock(return_value=httpx.Response(500))
    await env.run()
    assert env.upserts() == [] and env.state["last_modified"] == "2026-12-18T13:00:00.000"


async def test_release_schema_survives_a_run(env: Env, net: respx.MockRouter) -> None:
    env.write_state(release_schema=2)
    serve(net, feeds.MODIFIED, VULNS)
    await env.run()
    assert env.state["release_schema"] == 2


async def test_second_run_uses_24h_overlap_and_picks_newer(env: Env, net: respx.MockRouter) -> None:
    env.write_state()
    serve(net, feeds.MODIFIED, VULNS)
    await env.run()
    serve(net, feeds.MODIFIED, [*VULNS, plugin("CVE-2026-0006", "baz", "2026-12-19T01:00:00.000", "2.0")])
    await env.run()
    # stored 12-18T13:00 - 24h = 12-17T13:00: the day before is re-emitted (idempotent), 2020 is not
    assert env.ids() == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0006"]
    assert env.state["last_modified"] == "2026-12-19T01:00:00.000"


async def test_same_input_twice_is_byte_identical(env: Env, net: respx.MockRouter, tmp_path: Path) -> None:
    env.write_state()
    serve(net, feeds.MODIFIED, VULNS)
    other = Env(tmp_path / "state2", tmp_path / "patch2.json", tmp_path / "work2")
    other.write_state()
    await env.run()
    await other.run()
    assert env.patch.read_bytes() == other.patch.read_bytes()


async def test_sha_mismatch_retries_once_then_fails_leaving_state(env: Env, net: respx.MockRouter) -> None:
    env.write_state()
    before = (env.state_dir / "sync.json").read_text()
    serve(net, feeds.MODIFIED, VULNS, sha="0" * 64)
    with pytest.raises(FeedError, match="sha256 mismatch"):
        await env.run()
    assert (env.state_dir / "sync.json").read_text() == before and not env.patch.exists()
    gz = [c for c in net.calls if str(c.request.url).endswith(".json.gz")]
    assert len(gz) == 2  # one retry, not more


async def test_sha_mismatch_recovers_when_the_refetch_is_good(env: Env, net: respx.MockRouter) -> None:
    env.write_state()
    raw = json.dumps({"vulnerabilities": VULNS}).encode()
    good = hashlib.sha256(raw).hexdigest()
    # the meta fetched for the stale check is bad; the one re-fetched after the mismatch is good
    net.get(f"{BASE}/{feeds.MODIFIED}.meta").mock(side_effect=[
        httpx.Response(200, text=f"lastModifiedDate:{META_LM}\nsha256:{'1' * 64}\n"),
        httpx.Response(200, text=f"lastModifiedDate:{META_LM}\nsha256:{good}\n"),
    ])
    net.get(f"{BASE}/{feeds.MODIFIED}.json.gz").mock(return_value=httpx.Response(200, content=gzip.compress(raw)))
    await env.run()
    assert env.ids() == ["CVE-2026-0001", "CVE-2026-0002"]


async def test_download_error_fails(env: Env, net: respx.MockRouter) -> None:
    env.write_state()
    serve(net, feeds.MODIFIED, VULNS, status=503)
    with pytest.raises(FeedError, match="cannot download"):
        await env.run()
    assert not env.patch.exists()


async def test_stale_modified_feed_fails(env: Env, net: respx.MockRouter) -> None:
    env.write_state()
    serve(net, feeds.MODIFIED, VULNS, lm="2026-12-17T00:00:00+00:00")
    with pytest.raises(FeedError, match="stale"):
        await env.run()


async def test_missing_and_corrupt_state(env: Env, net: respx.MockRouter) -> None:
    serve(net, feeds.MODIFIED, VULNS)
    with pytest.raises(FeedError, match="--backfill-since"):
        await env.run()
    env.state_dir.mkdir(exist_ok=True)
    (env.state_dir / "sync.json").write_text("{oops")
    with pytest.raises(FeedError, match="corrupt state"):
        await env.run()


async def test_nine_day_gap_backfills_every_year_and_finds_old_id_cve(env: Env, net: respx.MockRouter) -> None:
    env.write_state(last_modified="2026-12-01T00:00:00.000")
    old_id = plugin("CVE-2025-9999", "zed", "2026-12-17T08:00:00.000", "3.0")  # F2: ID year != modification year
    serve_years(net, {2025: [old_id], 2026: [plugin("CVE-2026-0001", "foo", "2026-12-10T10:00:00.000", "1.0")]})
    # the modified feed has a newer version of CVE-2026-0001 (newest wins) and sets last_modified
    serve(net, feeds.MODIFIED, [plugin("CVE-2026-0001", "foo", "2026-12-19T05:00:00.000", "1.9")])
    summary = await env.run()
    assert summary.mode == "backfill"
    assert env.ids() == ["CVE-2025-9999", "CVE-2026-0001"]
    assert {str(r["cve_id"]): r["version_end_incl"] for r in env.upserts()}["CVE-2026-0001"] == "1.9"
    assert env.state["last_modified"] == "2026-12-19T05:00:00.000"
    years = {str(c.request.url).rsplit("/", 1)[1] for c in net.calls if c.request.url.host == "feeds.test"}
    assert all(f"nvdcve-2.0-{y}.json.gz" in years for y in range(feeds.FIRST_YEAR, 2027))
    assert not list(env.work.iterdir())  # downloaded feeds are deleted


async def test_explicit_backfill_without_state(env: Env, net: respx.MockRouter) -> None:
    serve_years(net, {2026: [VULNS[0], VULNS[1]]})
    serve(net, feeds.MODIFIED, [])
    summary = await env.run(since=datetime(2026, 12, 18, 10, 30, tzinfo=UTC))
    assert summary.mode == "backfill"
    assert env.ids() == ["CVE-2026-0002"]  # 0001 (10:00) is before the window
    assert env.state["last_modified"] == "2026-12-18T10:30:00.000"  # nothing newer in the modified feed


async def test_rejected_goes_to_delete(env: Env, net: respx.MockRouter) -> None:
    env.write_state()
    serve(net, feeds.MODIFIED, [
        vuln("CVE-2026-0100", "** REJECT ** x", [], "2026-12-18T09:00:00.000", status="Rejected"),
        plugin("CVE-2026-0001", "foo", "2026-12-18T10:00:00.000"),
    ])
    await env.run()
    doc = json.loads(env.patch.read_text())
    assert doc["delete"] == ["CVE-2026-0100"] and [r["cve_id"] for r in doc["upsert"]] == ["CVE-2026-0001"]
    run = env.state["run"]
    assert isinstance(run, dict) and run["counts"]["rejected_deleted"] == 1
    assert env.state["rejected"] == ["CVE-2026-0100"]


async def test_rejected_ids_accumulate_across_runs(env: Env, net: respx.MockRouter) -> None:
    env.write_state(rejected=["CVE-2020-0001"])
    serve(net, feeds.MODIFIED, [
        vuln("CVE-2026-0100", "** REJECT ** x", [], "2026-12-18T09:00:00.000", status="Rejected"),
    ])
    await env.run()
    assert env.state["rejected"] == ["CVE-2020-0001", "CVE-2026-0100"]


async def test_malformed_required_field_fails(env: Env, net: respx.MockRouter) -> None:
    env.write_state()
    serve(net, feeds.MODIFIED, [{"cve": {"lastModified": "2026-12-18T10:00:00.000", "vulnStatus": "Analyzed"}}])
    with pytest.raises(FeedError):
        await env.run()
    assert not env.patch.exists()


async def test_wporg_failure_keeps_cache_and_state(env: Env, net: respx.MockRouter) -> None:
    env.write_state()
    before = (env.state_dir / "sync.json").read_text()
    net.get(url__regex=WPORG).mock(  # replaces the fixture's route (same pattern)
        side_effect=lambda req: httpx.Response(500 if "slug%5D=bad" in str(req.url) else 200, json={"slug": "x"})
    )
    serve(net, feeds.MODIFIED, [plugin("CVE-2026-0001", "good", "2026-12-18T10:00:00.000"),
                                plugin("CVE-2026-0002", "bad", "2026-12-18T11:00:00.000")])
    with pytest.raises(FeedError, match="wordpress.org"):
        await env.run()
    cache = json.loads((env.state_dir / "wporg.json").read_text())
    assert "good" in cache["slugs"] and "bad" not in cache["slugs"]  # amendment 10: facts survive a failed run
    assert (env.state_dir / "sync.json").read_text() == before and not env.patch.exists()


# --- budget cut (BLOCKER 1) -------------------------------------------------------------------

def dense(n: int) -> list[dict[str, object]]:
    """n records inside one 2h window, distinct lastModified, identical shape (equal byte size)."""
    return [plugin(f"CVE-2026-{1000 + i}", f"p{1000 + i}", f"2026-12-18T10:{i:02d}:00.000") for i in range(n)]


async def test_cut_inside_dense_cluster_finishes_in_ceil_total_over_budget_runs(
    env: Env, net: respx.MockRouter, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    total, per_run = 12, 5
    serve(net, feeds.MODIFIED, dense(total))
    probe = Env(tmp_path / "ps", tmp_path / "pp.json", tmp_path / "pw")
    probe.write_state()
    await probe.run()
    size = (probe.patch.stat().st_size - len('{"date":"2026-12-19","source":"nvd-feed","upsert":[],"delete":[]}')) // total
    monkeypatch.setattr(feeds, "BUDGET", int(size * (per_run + 0.5)))

    env.write_state()
    seen: list[str] = []
    runs = 0
    while True:
        runs += 1
        summary = await env.run()
        ids = env.ids()
        assert not set(ids) & set(seen)  # strictly after the cut: no overlap, nothing twice
        seen += ids
        if not summary.budget_cut:
            break
        assert runs < 10, "budget cut loops forever"
    assert runs == math.ceil(total / per_run) == 3
    assert sorted(seen) == sorted(f"CVE-2026-{1000 + i}" for i in range(total))  # nothing lost
    assert env.state["last_modified"] == "2026-12-18T10:11:00.000"


async def test_cut_state_is_flagged_and_resumes_after_the_boundary(
    env: Env, net: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    env.write_state()
    serve(net, feeds.MODIFIED, dense(4))
    monkeypatch.setattr(feeds, "BUDGET", 1100)
    summary = await env.run()
    assert summary.budget_cut and 0 < len(env.ids()) < 4
    run = env.state["run"]
    assert isinstance(run, dict) and run["budget_cut"] is True
    assert env.state["last_modified"] == max(f"2026-12-18T10:{i:02d}:00.000" for i in range(len(env.ids())))


async def test_cut_that_does_not_advance_fails(env: Env, net: respx.MockRouter, monkeypatch: pytest.MonkeyPatch) -> None:
    env.write_state(last_modified="2026-12-18T13:00:00.000")  # overlap re-reads records older than stored
    serve(net, feeds.MODIFIED, dense(3))
    monkeypatch.setattr(feeds, "BUDGET", 600)
    with pytest.raises(FeedError, match="did not advance"):
        await env.run()
    assert not env.patch.exists()


async def test_single_group_over_budget_fails(env: Env, net: respx.MockRouter, monkeypatch: pytest.MonkeyPatch) -> None:
    env.write_state()
    serve(net, feeds.MODIFIED, dense(1))
    monkeypatch.setattr(feeds, "BUDGET", 10)
    with pytest.raises(FeedError, match="exceeds the patch budget"):
        await env.run()


# --- CLI ---------------------------------------------------------------------------------------

def test_cli_exit_code_on_failure(env: Env, net: respx.MockRouter) -> None:
    env.write_state()
    serve(net, feeds.MODIFIED, VULNS, status=500)
    res = CliRunner().invoke(app, ["sync-feed", "--state-dir", str(env.state_dir),
                                   "--output-patch", str(env.patch), "--feed-base", BASE])
    assert res.exit_code == 1 and "sync-feed failed" in res.output


def test_cli_rejects_a_malformed_backfill_value(env: Env) -> None:
    res = CliRunner().invoke(app, ["sync-feed", "--state-dir", str(env.state_dir), "--output-patch", str(env.patch),
                                   "--backfill-since", "$(rm -rf /)"])
    assert res.exit_code == 2
