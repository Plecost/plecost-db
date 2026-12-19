import asyncio
import json
from datetime import date
from pathlib import Path

import httpx
import pytest
import respx

from plecost_db import wporg, wpvuln
from plecost_db.model import FeedError
from plecost_db.wporg import WpOrgOracle, normalise

TODAY = date(2026, 12, 19)
PI = "https://api.wordpress.org/plugins/info/1.2/"
TI = "https://api.wordpress.org/themes/info/1.2/"


@pytest.fixture(autouse=True)
def _fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wporg, "_WAIT_MULTIPLIER", 0.0)


def _route(url: str, action: str, slug: str, status: int, body: dict[str, object]) -> respx.Route:
    return respx.get(url, params={"action": action, "request[slug]": slug}).mock(
        return_value=httpx.Response(status, json=body)
    )


def _plugin(slug: str, ok: bool, body: dict[str, object] | None = None) -> respx.Route:
    if ok:
        return _route(PI, "plugin_information", slug, 200, {"slug": slug})
    return _route(PI, "plugin_information", slug, 404, body or {"error": "Plugin not found."})


def _theme(slug: str, ok: bool) -> respx.Route:
    if ok:
        return _route(TI, "theme_information", slug, 200, {"slug": slug})
    return _route(TI, "theme_information", slug, 404, {"error": "Theme not found"})


async def _run(oracle: WpOrgOracle, slugs: set[str], names: set[str] | None = None, day: date = TODAY) -> None:
    async with httpx.AsyncClient() as client:
        await oracle.prefetch(client, frozenset(slugs), frozenset(names or ()), day)


@respx.mock
async def test_kinds() -> None:
    _plugin("p", True)
    _theme("p", False)
    _plugin("adminer", False, {"error": "closed", "closed": True})
    _plugin("t", False)
    _theme("t", True)
    _plugin("b", True)
    _theme("b", True)
    _plugin("x", False)
    _theme("x", False)
    o = WpOrgOracle()
    assert o.kind("p") == "unknown"
    await _run(o, {"p", "adminer", "t", "b", "x"})
    assert [o.kind(s) for s in ("p", "adminer", "t", "b", "x", "never")] == [
        "plugin", "closed", "theme", "both", "absent", "unknown",
    ]


def _search(url: str, action: str, name: str, key: str, items: list[tuple[str, str]]) -> None:
    respx.get(url, params={"action": action, "request[search]": name, "request[per_page]": "10"}).mock(
        return_value=httpx.Response(200, json={key: [{"name": n, "slug": s} for n, s in items]})
    )


@respx.mock
async def test_names_exact_ambiguous_and_escaped() -> None:
    _search(PI, "query_plugins", "akismet anti spam", "plugins",
            [("Akismet Anti-Spam", "akismet"), ("Akismet Anti&#8211;Spam Pro", "pro")])
    _search(TI, "query_themes", "akismet anti spam", "themes", [])
    _search(PI, "query_plugins", "twin", "plugins", [("Twin", "twin-a"), ("TWIN", "twin-b")])
    _search(TI, "query_themes", "twin", "themes", [])
    _search(PI, "query_plugins", "a b", "plugins", [("A &amp; B", "ab")])
    _search(TI, "query_themes", "a b", "themes", [])
    _search(PI, "query_plugins", "nothing", "plugins", [])
    _search(TI, "query_themes", "nothing", "themes", [])
    o = WpOrgOracle()
    await _run(o, set(), {"Akismet Anti-Spam", "Twin", "A & B", "nothing"})
    assert o.by_name("akismet  ANTI-spam") == "akismet"
    assert o.by_name("Twin") is None
    assert o.by_name("A &amp; B") == "ab"
    assert o.by_name("nothing") is None
    assert o.by_name("unseen") is None
    assert normalise("A &amp; B--c") == "a b c"


@respx.mock
async def test_cache_stops_repeat_calls_and_absent_rechecked_after_30_days() -> None:
    p = _plugin("x", False)
    t = _theme("x", False)
    o = WpOrgOracle()
    await _run(o, {"x"})
    await _run(o, {"x"}, day=date(2027, 1, 17))  # 29 days
    assert p.call_count == 1 and t.call_count == 1
    await _run(o, {"x"}, day=date(2027, 1, 18))  # 30 days
    assert p.call_count == 2 and t.call_count == 2
    q = _plugin("ok", True)
    _theme("ok", False)
    await _run(o, {"ok"})
    await _run(o, {"ok"}, day=date(2030, 1, 1))  # positives never rechecked
    assert q.call_count == 1


@respx.mock
async def test_empty_name_rechecked_after_30_days() -> None:
    respx.get(PI).mock(return_value=httpx.Response(200, json={"plugins": []}))
    respx.get(TI).mock(return_value=httpx.Response(200, json={"themes": []}))
    o = WpOrgOracle()
    await _run(o, set(), {"nm"})
    n = respx.calls.call_count
    await _run(o, set(), {"nm"}, day=date(2027, 1, 1))
    assert respx.calls.call_count == n
    await _run(o, set(), {"nm"}, day=date(2027, 1, 18))
    assert respx.calls.call_count == 2 * n


@respx.mock
async def test_concurrency_bound() -> None:
    live = peak = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal live, peak
        live += 1
        peak = max(peak, live)
        await asyncio.sleep(0.01)
        live -= 1
        return httpx.Response(404, json={"error": "x"})

    respx.get(PI).mock(side_effect=handler)
    respx.get(TI).mock(side_effect=handler)
    async with httpx.AsyncClient() as client:
        await WpOrgOracle().prefetch(client, frozenset(f"s{i}" for i in range(20)), frozenset(), TODAY, concurrency=3)
    assert peak == 3


@respx.mock
async def test_retries_then_succeeds_and_user_agent() -> None:
    route = respx.get(PI).mock(side_effect=[httpx.Response(500), httpx.Response(200, json={"slug": "a"})])
    _theme("a", False)
    o = WpOrgOracle()
    await _run(o, {"a"})
    assert o.kind("a") == "plugin" and route.call_count == 2
    assert route.calls.last.request.headers["user-agent"] == wporg.USER_AGENT


@respx.mock
async def test_failure_raises_feederror_and_keeps_successes() -> None:
    _plugin("good", True)
    _theme("good", False)
    bad = respx.get(PI, params={"action": "plugin_information", "request[slug]": "bad"}).mock(
        return_value=httpx.Response(503)
    )
    o = WpOrgOracle()
    with pytest.raises(FeedError):
        await _run(o, {"good", "bad"})
    assert bad.call_count == wporg.ATTEMPTS
    assert o.kind("good") == "plugin" and o.kind("bad") == "unknown"


@respx.mock
async def test_network_error_is_feederror() -> None:
    respx.get(PI).mock(side_effect=httpx.ConnectError("boom"))
    with pytest.raises(FeedError):
        await _run(WpOrgOracle(), {"a"})


def test_save_byte_stable_and_load_errors(tmp_path: Path) -> None:
    a, b = WpOrgOracle(), WpOrgOracle()
    for o, order in ((a, ("z", "a")), (b, ("a", "z"))):
        for s in order:
            o._slugs[s] = ("plugin", "2026-12-19")
        o._names["n"] = ("", "2026-12-19")
    pa, pb = tmp_path / "a.json", tmp_path / "b.json"
    a.save(pa)
    b.save(pb)
    assert pa.read_bytes() == pb.read_bytes()
    assert WpOrgOracle.load(tmp_path / "missing.json").kind("a") == "unknown"
    pa.write_text("{nope")
    with pytest.raises(FeedError):
        WpOrgOracle.load(pa)
    pa.write_text(json.dumps({"schema": 9, "slugs": {}, "names": {}}))
    with pytest.raises(FeedError):
        WpOrgOracle.load(pa)


@respx.mock
async def test_integration_prefetch_save_load_roundtrip_after_failed_run(tmp_path: Path) -> None:
    """The WP-D pattern: save in finally keeps facts from a run that failed."""
    path = tmp_path / "wporg.json"
    _plugin("alive", True)
    _theme("alive", True)
    _plugin("closedone", False, {"error": "closed"})
    respx.get(PI, params={"action": "plugin_information", "request[slug]": "boom"}).mock(
        return_value=httpx.Response(500)
    )
    _search(PI, "query_plugins", "my plugin", "plugins", [("My Plugin", "my-plugin")])
    _search(TI, "query_themes", "my plugin", "themes", [])
    o = WpOrgOracle.load(path)
    try:
        with pytest.raises(FeedError):
            await _run(o, {"alive", "closedone", "boom"}, {"My Plugin"})
    finally:
        o.save(path)
    loaded = WpOrgOracle.load(path)
    assert [loaded.kind(s) for s in ("alive", "closedone", "boom")] == ["both", "closed", "unknown"]
    assert loaded.by_name("my plugin") == "my-plugin"
    before = path.read_bytes()
    loaded.save(path)
    assert path.read_bytes() == before


@respx.mock
async def test_oversized_response_is_a_feed_error_not_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wpvuln, "MAX_RESPONSE_BYTES", 50)
    route = _plugin("big", False, {"pad": "x" * 200})
    with pytest.raises(FeedError, match="larger than"):
        await _run(WpOrgOracle(), {"big"})
    assert route.call_count == 1
