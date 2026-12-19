"""Premium-unresolved recovery end to end: the real feeds.sync leaves the CVEs in state/sync.json, the real
wpvuln.sync searches wordpress.org and WPVulnerability (respx, a real WPVulnerability response from tests/fixtures),
the real merge adds the row, promote records the attempt. Replays the pilot method (tools/llm-pilot)."""
from __future__ import annotations

import json
from datetime import date
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx

from plecost_db import feeds, wpvuln
from plecost_db.wpvuln import merge, promote, sync
from tests.integration.test_feeds_sync import Env, env, fast, plugin, serve, vuln  # noqa: F401  (fixtures)
from tests.integration.test_feeds_sync import net as feeds_net  # noqa: F401  (fixture with the wordpress.org catch-all)

FIX = Path(__file__).parent.parent / "fixtures" / "wpvuln"
API = "https://api.test"
PI = "https://api.wordpress.org/plugins/info/1.2/"
TI = "https://api.wordpress.org/themes/info/1.2/"
DAY1, DAY2, DAY8 = date(2026, 12, 19), date(2026, 12, 20), date(2026, 12, 26)


@pytest.fixture
def net() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:  # no wordpress.org catch-all: the searches are recorded below
        yield router


def _cve(cid: str, name: str) -> dict[str, object]:
    return vuln(cid, f"The {name} plugin for WordPress is vulnerable to Stored XSS in versions up to 5.3.1.", [], "2026-12-18T10:00:00.000")


def _wpv(slug: str, cves: list[str]) -> dict[str, object]:
    vulns = [{
        "uuid": f"u-{slug}-{c}", "name": "n",
        "operator": {"min_version": None, "min_operator": None, "max_version": "2.0", "max_operator": "lt", "unfixed": "0"},
        "source": [{"id": c, "name": "n", "link": f"https://www.cve.org/CVERecord?id={c}", "description": "d", "date": "2020-01-02"}],
        "impact": None,
    } for c in cves]
    return {"error": 0, "data": {"plugin": slug, "vulnerability": vulns or None}}


async def test_unresolved_cves_are_recovered_through_the_real_pipeline(env: Env, net: respx.MockRouter) -> None:  # noqa: F811
    env.write_state()
    serve(net, feeds.MODIFIED, [
        _cve("CVE-2020-35489", "Contact Form Seven Pro"),   # one candidate lists it: recovered
        _cve("CVE-2020-35490", "Twin Widgets Pro"),         # two candidates list it: ambiguous, nothing
        _cve("CVE-2020-35491", "Lonely Product Pro"),       # no candidate lists it
    ])
    await env.run()
    st = env.state
    assert st["unresolved"] == {
        "CVE-2020-35489": ["Contact Form Seven Pro"], "CVE-2020-35490": ["Twin Widgets Pro"],
        "CVE-2020-35491": ["Lonely Product Pro"],
    }
    assert env.ids() == []  # the NVD patch has nothing for them

    hits = {"contact form seven pro": ["contact-form-7", "cf7-extras"], "twin widgets pro": ["twin-a", "twin-b"],
            "lonely product pro": ["lonely"]}
    net.get(PI, params={"action": "query_plugins"}).mock(side_effect=lambda r: httpx.Response(200, json={
        "plugins": [{"slug": s, "name": s} for s in hits[r.url.params["request[search]"]]]}))
    net.get(TI, params={"action": "query_themes"}).mock(return_value=httpx.Response(200, json={"themes": []}))
    net.get(f"{API}/plugin/contact-form-7/").mock(
        return_value=httpx.Response(200, json=json.loads((FIX / "plugin_contact-form-7.json").read_text())))
    for slug, cves in {"cf7-extras": [], "twin-a": ["CVE-2020-35490"], "twin-b": ["CVE-2020-35490"], "lonely": []}.items():
        net.get(f"{API}/plugin/{slug}/").mock(return_value=httpx.Response(200, json=_wpv(slug, cves)))

    out = env.state_dir / "candidate.json"
    summary = await sync(env.state_dir, out, DAY1, API)  # wporg.json has no slug: nothing in the rotation
    assert summary.due == 0 and summary.rows == 1
    doc = json.loads(out.read_text())
    assert [(r["cve_id"], r["slug"], r["software_type"], r["cpe_vendor"], r["version_end_excl"]) for r in doc["upsert"]] == [
        ("CVE-2020-35489", "contact-form-7", "plugin", "wpvulnerability", "5.3.2")  # range of WPVulnerability for that id
    ]
    assert doc["recovery"] == {"CVE-2020-35489": ["2026-12-19", "contact-form-7"], "CVE-2020-35490": ["2026-12-19", ""],
                               "CVE-2020-35491": ["2026-12-19", ""]}

    patch = json.loads(env.patch.read_text())
    merged, counts = merge({}, patch, doc)  # the existing merge adds it: the CVE has no NVD row
    assert counts["added"] == 1 and merged["upsert"] == doc["upsert"]

    promote(env.state_dir, out)
    calls = len(net.calls)
    assert (await sync(env.state_dir, out, DAY2, API)).rows == 0 and len(net.calls) == calls  # nothing due the next day
    again = await sync(env.state_dir, out, DAY8, API)  # a week later: the two unrecovered CVEs are retried, not the recovered one
    assert again.rows == 0 and set(json.loads(out.read_text())["recovery"]) == {"CVE-2020-35490", "CVE-2020-35491"}
    assert not [c for c in net.calls[calls:] if c.request.url.path == "/plugin/contact-form-7/"]


async def test_unresolved_survive_runs_until_nvd_maps_or_rejects_them(env: Env, feeds_net: respx.MockRouter) -> None:  # noqa: F811
    env.write_state()
    serve(feeds_net, feeds.MODIFIED, [_cve("CVE-2020-35489", "Alpha Pro"), _cve("CVE-2020-35490", "Beta Pro"),
                                      _cve("CVE-2020-35491", "Gamma Pro")])
    await env.run()
    first = env.state["unresolved"]
    assert isinstance(first, dict) and set(first) == {"CVE-2020-35489", "CVE-2020-35490", "CVE-2020-35491"}
    serve(feeds_net, feeds.MODIFIED, [  # a later run: NVD maps the first, rejects the second, says nothing of the third
        plugin("CVE-2020-35489", "alpha", "2026-12-18T20:00:00.000"),
        vuln("CVE-2020-35490", "** REJECT ** x", [], "2026-12-18T21:00:00.000", status="Rejected"),
    ], lm="2026-12-19T11:30:00+00:00")
    await env.run()
    assert env.state["unresolved"] == {"CVE-2020-35491": ["Gamma Pro"]}
