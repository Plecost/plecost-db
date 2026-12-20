"""Recovery of premium-unresolved CVEs: universe, candidate cache, due list, ambiguity, merge limit."""
import asyncio
import json
from datetime import date
from pathlib import Path

import httpx
import pytest
import respx

from plecost_db import recover, wporg, wpvuln
from plecost_db.model import FeedError
from plecost_db.recover import due_cves
from plecost_db.wporg import WpOrgOracle
from plecost_db.wpvuln import merge, promote

TODAY = date(2026, 12, 19)
API = "https://api.test"
PI = "https://api.wordpress.org/plugins/info/1.2/"
TI = "https://api.wordpress.org/themes/info/1.2/"


@pytest.fixture(autouse=True)
def _fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wpvuln, "_WAIT_MULTIPLIER", 0.0)
    monkeypatch.setattr(wporg, "_WAIT_MULTIPLIER", 0.0)


def _wpv(slug: str, cves: list[str], kind: str = "plugin") -> dict[str, object]:
    vulns = [{
        "uuid": f"u-{slug}-{c}", "name": "n",
        "operator": {"min_version": None, "min_operator": None, "max_version": "2.0", "max_operator": "lt", "unfixed": "0"},
        "source": [{"id": c, "name": "n", "link": f"https://www.cve.org/CVERecord?id={c}", "description": "d", "date": "2020-01-02"}],
        "impact": None,
    } for c in cves]
    return {"error": 0, "data": {kind: slug, "vulnerability": vulns or None}}


def _search(names: dict[str, list[str]], themes: list[str] | None = None) -> None:
    """wordpress.org search: the plugin slugs per normalised name, the same theme slugs for every name."""
    def plugins(req: httpx.Request) -> httpx.Response:
        found = names.get(req.url.params["request[search]"], [])
        assert req.url.params["request[per_page]"] == "5"
        return httpx.Response(200, json={"plugins": [{"slug": s, "name": s} for s in found]})

    respx.get(PI, params={"action": "query_plugins"}).mock(side_effect=plugins)
    respx.get(TI, params={"action": "query_themes"}).mock(
        return_value=httpx.Response(200, json={"themes": [{"slug": s, "name": s} for s in themes or []]})
    )


def _state(tmp: Path, unresolved: dict[str, list[str]], wporg_slugs: dict[str, list[str]] | None = None) -> None:
    (tmp / "sync.json").write_text(json.dumps({"schema": 2, "last_modified": "x", "unresolved": unresolved}), encoding="utf-8")
    (tmp / "wporg.json").write_text(json.dumps({"schema": 1, "slugs": wporg_slugs or {}, "names": {}}), encoding="utf-8")


def test_universe_takes_absent_slugs_in_both_types(tmp_path: Path) -> None:
    _state(tmp_path, {}, {"revslider": ["absent", "2026-12-01"], "foo": ["plugin", "2026-12-01"], "old": ["closed", "2026-12-01"]})
    assert wpvuln._universe(tmp_path, []) == [
        ("plugin", "foo"), ("plugin", "old"), ("plugin", "revslider"), ("theme", "revslider")
    ]


@respx.mock
async def test_candidates_are_cached_and_empty_ones_rechecked(tmp_path: Path) -> None:
    _search({"foo pro": ["foo", "foo-lite"], "bar": []}, themes=["foo-theme"])
    oracle = WpOrgOracle()
    async with httpx.AsyncClient() as client:
        await oracle.prefetch_candidates(client, ["Foo Pro", "BAR"], TODAY)
    assert oracle.candidates("foo  pro!") == [("foo", "plugin"), ("foo-lite", "plugin"), ("foo-theme", "theme")]
    assert oracle.candidates("bar") == [("foo-theme", "theme")]
    assert oracle.candidates("never searched") is None  # None: a failed search never reads as "no hit"
    oracle.save(tmp_path / "w.json")
    again = WpOrgOracle.load(tmp_path / "w.json")
    assert again.candidates("foo pro") == oracle.candidates("foo pro")
    calls = len(respx.calls)
    async with httpx.AsyncClient() as client:
        await again.prefetch_candidates(client, ["foo pro"], date(2026, 12, 20))
    assert len(respx.calls) == calls  # cached


@respx.mock
async def test_failed_search_keeps_the_other_names(tmp_path: Path) -> None:
    respx.get(PI, params={"action": "query_plugins", "request[search]": "bad"}).mock(return_value=httpx.Response(500))
    respx.get(PI, params={"action": "query_plugins", "request[search]": "good"}).mock(
        return_value=httpx.Response(200, json={"plugins": [{"slug": "good", "name": "good"}]})
    )
    respx.get(TI).mock(return_value=httpx.Response(200, json={"themes": []}))
    oracle = WpOrgOracle()
    async with httpx.AsyncClient() as client:
        with pytest.raises(FeedError, match="search failed"):
            await oracle.prefetch_candidates(client, ["bad", "good"], TODAY)
    assert oracle.candidates("good") == [("good", "plugin")] and oracle.candidates("bad") is None


def test_due_cves_skips_recovered_retries_after_a_week_and_caps(monkeypatch: pytest.MonkeyPatch) -> None:
    todo = {"CVE-1": ["a"], "CVE-2": ["a"], "CVE-3": ["a"], "CVE-4": ["a"]}
    tried = {"CVE-1": ("2026-12-01", "foo"), "CVE-2": ("2026-12-15", ""), "CVE-3": ("2026-12-12", "")}
    assert due_cves(todo, tried, TODAY) == ["CVE-4", "CVE-3"]  # never tried first; CVE-3 is exactly 7 days old
    monkeypatch.setattr(wpvuln, "MAX_RECOVER", 1)
    assert due_cves(todo, tried, TODAY) == ["CVE-4"]
    assert due_cves(todo, tried, TODAY, full=True) == ["CVE-4", "CVE-3"]  # --full drains the queue past the cap


@respx.mock
async def test_one_hit_is_recovered_two_hits_are_ambiguous_none_is_tried(tmp_path: Path) -> None:
    _state(tmp_path, {"CVE-2020-1001": ["one"], "CVE-2020-1002": ["two"], "CVE-2020-1003": ["none"]})
    _search({"one": ["a", "b"], "two": ["a", "b"], "none": ["b"]})
    respx.get(f"{API}/plugin/a/").mock(return_value=httpx.Response(200, json=_wpv("a", ["CVE-2020-1001", "CVE-2020-1002"])))
    respx.get(f"{API}/plugin/b/").mock(return_value=httpx.Response(200, json=_wpv("b", ["CVE-2020-1002"])))
    async with httpx.AsyncClient() as client:
        got = await recover.recover(client, tmp_path, API, TODAY, asyncio.Semaphore(4))
    assert [(r["cve_id"], r["slug"], r["version_end_excl"], r["cpe_vendor"]) for r in got.rows] == [
        ("CVE-2020-1001", "a", "2.0", "wpvulnerability")
    ]
    assert got.tried == {"CVE-2020-1001": ("2026-12-19", "a"), "CVE-2020-1002": ("2026-12-19", ""), "CVE-2020-1003": ("2026-12-19", "")}
    assert WpOrgOracle.load(tmp_path / "wporg.json").candidates("one") == [("a", "plugin"), ("b", "plugin")]  # cached


@respx.mock
async def test_an_unreachable_candidate_leaves_the_cve_untried(tmp_path: Path) -> None:
    _state(tmp_path, {"CVE-2020-1001": ["one"]})
    _search({"one": ["a", "b"]})
    respx.get(f"{API}/plugin/a/").mock(return_value=httpx.Response(200, json=_wpv("a", ["CVE-2020-1001"])))
    respx.get(f"{API}/plugin/b/").mock(return_value=httpx.Response(500))  # could be the second hit
    async with httpx.AsyncClient() as client:
        got = await recover.recover(client, tmp_path, API, TODAY, asyncio.Semaphore(4))
    assert got.rows == [] and got.tried == {}


async def test_nothing_to_recover_makes_no_request(tmp_path: Path) -> None:
    async with httpx.AsyncClient() as client:
        got = await recover.recover(client, tmp_path, API, TODAY, asyncio.Semaphore(4))  # no sync.json at all
    assert got.rows == [] and got.tried == {}


def test_promote_records_recovery_and_keeps_older_entries(tmp_path: Path) -> None:
    (tmp_path / "wpvuln.json").write_text(json.dumps({"schema": 1, "slugs": {}, "recovery": {"CVE-0": ["2026-12-01", "x"]}}))
    cand = tmp_path / "c.json"
    cand.write_text(json.dumps({"date": "2026-12-19", "swept": [], "upsert": [], "recovery": {"CVE-1": ["2026-12-19", ""]}}))
    promote(tmp_path, cand)
    assert json.loads((tmp_path / "wpvuln.json").read_text())["recovery"] == {
        "CVE-0": ["2026-12-01", "x"], "CVE-1": ["2026-12-19", ""]
    }
    cand.write_text(json.dumps({"date": "2026-12-19", "swept": [], "upsert": [], "recovery": {"CVE-1": "nope"}}))
    with pytest.raises(FeedError):
        promote(tmp_path, cand)


def test_recovered_rows_extend_the_new_row_limit_but_only_by_what_the_file_declares() -> None:
    rows = [{"cve_id": f"CVE-2020-{i}", "slug": "a", "cpe_vendor": "wpvulnerability", "software_type": "plugin"} for i in range(60)]
    extra: dict[str, object] = {"swept": [["plugin", "a"]], "upsert": rows}
    with pytest.raises(FeedError, match="refusing"):
        merge({}, {"upsert": [], "delete": []}, extra)  # 60 > max(50, 2 * 1)
    extra["recovery"] = {f"CVE-2020-{i}": ["2026-12-19", "a"] for i in range(10)}
    _, counts = merge({}, {"upsert": [], "delete": []}, extra)
    assert counts["added"] == 60
