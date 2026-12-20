import copy
import json
from datetime import date
from pathlib import Path

import httpx
import pytest
import respx

from plecost_db import wpvuln
from plecost_db.model import FeedError
from plecost_db.wpvuln import Row, due, merge, parse, promote, sync, to_records

FIX = Path(__file__).parent.parent / "fixtures" / "wpvuln"
TODAY = date(2026, 12, 19)


@pytest.fixture(autouse=True)
def _fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wpvuln, "_WAIT_MULTIPLIER", 0.0)


def _doc(name: str) -> dict[str, object]:
    data = json.loads((FIX / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _cf7() -> list[wpvuln.Entry]:
    return parse(_doc("plugin_contact-form-7.json"), "plugin", "contact-form-7")


def _entry(**over: object) -> dict[str, object]:
    base: dict[str, object] = {
        "uuid": "u1", "name": "X [x] < 2", "description": None,
        "operator": {"min_version": None, "min_operator": None, "max_version": "2", "max_operator": "lt", "unfixed": "0"},
        "source": [], "impact": None,
    }
    base.update(over)
    return base


def _resp(slug: str, entries: list[dict[str, object]] | None, kind: str = "plugin") -> dict[str, object]:
    return {"error": 0, "data": {kind: slug, "vulnerability": entries}}


def _src(sid: str, name: str, link: str, desc: str = "d", day: str = "2020-01-02") -> dict[str, str]:
    return {"id": sid, "name": name, "link": link, "description": desc, "date": day}


def test_contact_form_7_rows() -> None:
    rows = to_records(_cf7(), "plugin", "contact-form-7")
    ids = [r["cve_id"] for r in rows]
    assert len(rows) == 11 and ids == sorted(ids)
    assert sum(i.startswith("CVE-") for i in ids) == 10  # 15 entries: 10 with a CVE, 2 duplicate ranges dropped, 3 collapse to 1
    wpv = [r for r in rows if r["cve_id"].startswith("WPV-")]
    assert len(wpv) == 1 and len(wpv[0]["cve_id"]) == 24 and wpv[0]["version_end_excl"] == "3.5.3"
    by = {r["cve_id"]: r for r in rows}
    r = by["CVE-2020-35489"]
    assert (r["severity"], r["cvss_score"], r["version_end_excl"], r["version_start_incl"]) == ("CRITICAL", 10.0, "5.3.2", None)
    assert r["title"] == "Contact Form 7 <= 5.3.1 - Arbitrary File Upload via Bypass"  # Wordfence first, no CVE/[slug]
    assert r["cpe_vendor"] == "wpvulnerability" and r["cpe_product"] == "contact-form-7" and r["match_confidence"] == 0.9
    assert r["description"].endswith(" Vulnerability data from WPVulnerability.") and len(r["description"]) <= 1000
    assert r["references"][-1] == "https://www.wpvulnerability.net/plugin/contact-form-7/"
    assert r["has_exploit"] is False and r["kev"] is False and r["exploit_refs"] == [] and r["published_at"] == "2020-12-17"
    r = by["CVE-2026-114432"]
    assert (r["version_start_incl"], r["version_end_excl"], r["severity"]) == ("6.2", "6.2.4", "CRITICAL")
    assert by["CVE-2014-2265"]["cvss_score"] is None  # unscored upstream


def test_wpv_id_is_stable_and_picks_highest_severity_then_lowest_uuid() -> None:
    def e(uuid: str, sev: str | None) -> dict[str, object]:
        impact = {"cvss3": {"severity": sev, "score": "5.0"}} if sev else None
        return _entry(uuid=uuid, name="N " + uuid, impact=impact)

    def rows(entries: list[dict[str, object]]) -> list[wpvuln.Record]:
        return to_records(parse(_resp("x", entries), "plugin", "x"), "plugin", "x")

    a = rows([e("b", "low"), e("c", "high"), e("a", "high")])
    assert len(a) == 1 and a[0]["severity"] == "HIGH" and a[0]["title"] == "N a"
    b = rows([e("zzz", "critical")])  # upstream adds an entry: same id, only the severity moves
    assert a[0]["cve_id"] == b[0]["cve_id"] and b[0]["severity"] == "CRITICAL"
    assert rows([e("a", None)])[0]["severity"] == "MEDIUM"  # missing -> MEDIUM


def test_ranges_and_skips() -> None:
    def rng(**op: object) -> list[wpvuln.Record]:
        base = {"min_version": None, "min_operator": None, "max_version": None, "max_operator": None, "unfixed": "0"}
        base.update(op)
        return to_records(parse(_resp("x", [_entry(operator=base)]), "plugin", "x"), "plugin", "x")

    r = rng(min_version="1.0", min_operator="gt", max_version="2.0", max_operator="le")[0]
    assert (r["version_start_excl"], r["version_end_incl"], r["version_start_incl"], r["version_end_excl"]) == ("1.0", "2.0", None, None)
    r = rng(unfixed="1")[0]
    assert r["version_start_incl"] == "0" and r["remediation"].startswith("No fixed version")
    assert rng(unfixed="1", min_version="3", min_operator="ge")[0]["version_start_incl"] == "3"
    assert rng() == []                                              # no bounds at all
    assert rng(max_version="not a version", max_operator="lt") == []  # unparsable bound
    assert rng(max_version="2", max_operator="weird") == []         # unknown operator
    assert rng(max_version="1." + "0" * 49, max_operator="lt") == []  # valid PEP 440 but over the consumer's String(50)
    assert len(rng(max_version="1." + "0" * 48, max_operator="lt")) == 1


def test_trust_validation() -> None:
    with pytest.raises(FeedError):
        parse(_resp("other", []), "plugin", "x")           # response about another slug
    with pytest.raises(FeedError):
        parse(_resp("x", [], kind="theme"), "plugin", "x")  # wrong type key
    with pytest.raises(FeedError):
        parse(_resp("../x", []), "plugin", "../x")
    assert parse(_doc("plugin_unknown.json"), "plugin", "this-slug-does-not-exist-xyz") == []

    evil = "\x1b[31mred\x1b[0m\x07 title " + "A" * 500
    entry = _entry(
        name=evil,
        source=[
            _src("CVE-2024-1111", "CVE-2024-1111", "https://www.cve.org/CVERecord?id=CVE-2024-1111", "ok"),
            _src("CVE-2024-2222", "x", "http://www.cve.org/x"),                      # http: dropped
            _src("CVE-2024-3333", "x", "https://cve.org.evil.example/x"),            # lookalike host: dropped
            _src("CVE-2024-4444", "x", "https://user:pw@www.cve.org/x"),             # userinfo: dropped
            _src("x", "x", "https://evil.example/p"),
            _src("CVE-2024-5555", "x", "javascript:alert(1)"),
        ],
    )
    (e,) = parse(_resp("x", [entry]), "plugin", "x")
    assert e.cves == ("CVE-2024-1111",)
    assert e.references == ("https://www.cve.org/CVERecord?id=CVE-2024-1111", "https://www.wpvulnerability.net/plugin/x/")
    assert "\x1b" not in e.title and "\x07" not in e.title and len(e.title) <= 160 and e.title.startswith("red title")
    bad_ids = [_src("CVE-2024-1", "x", "https://www.cve.org/x"), _src("CVE-9-99999", "x", "https://www.cve.org/x")]
    assert parse(_resp("x", [_entry(source=bad_ids)]), "plugin", "x")[0].cves == ()


def test_entry_with_two_cves_gives_two_rows() -> None:
    src = [_src(f"CVE-2024-{n}", f"CVE-2024-{n}", f"https://www.cve.org/CVERecord?id=CVE-2024-{n}") for n in (1111, 2222)]
    rows = to_records(parse(_resp("x", [_entry(source=src)]), "plugin", "x"), "plugin", "x")
    assert [r["cve_id"] for r in rows] == ["CVE-2024-1111", "CVE-2024-2222"]


def test_kev_sets_flags() -> None:
    entry = _entry(impact={"ssvc": {"kev": True, "exploitation": "active"}},
                   source=[_src("CVE-2024-1111", "a", "https://www.cve.org/x")])
    (r,) = to_records(parse(_resp("x", [entry]), "plugin", "x"), "plugin", "x")
    assert r["kev"] is True and r["has_exploit"] is True and r["exploit_refs"] == []
    entry["impact"] = {"ssvc": {"kev": False, "exploitation": "poc"}}
    (r,) = to_records(parse(_resp("x", [entry]), "plugin", "x"), "plugin", "x")
    assert r["has_exploit"] is False  # D1: KEV only


def test_theme_astra() -> None:
    rows = to_records(parse(_doc("theme_astra.json"), "theme", "astra"), "theme", "astra")
    assert len(rows) == 6 and {r["software_type"] for r in rows} == {"theme"}
    assert all(r["references"][-1] == "https://www.wpvulnerability.net/theme/astra/" for r in rows)
    assert all(len(r["cve_id"]) <= 30 for r in rows)


def test_due() -> None:
    universe = [("plugin", f"p{i:02d}") for i in range(15)]
    assert len(due(universe, {}, TODAY)) == 3  # ceil(15/7)
    fetched = {"plugin:p00": "2026-12-12", "plugin:p01": "2026-12-13", "plugin:p02": "2026-12-19"}
    fetched.update({f"plugin:p{i:02d}": "2026-12-18" for i in range(3, 15)})
    # only p00 (7 days old) is due; p01 is 6 days old; oldest first
    assert due(universe, fetched, TODAY) == [("plugin", "p00")]
    fetched["plugin:p01"] = "2026-12-11"
    assert due(universe, fetched, TODAY) == [("plugin", "p01"), ("plugin", "p00")]
    assert due([], {}, TODAY) == []


def _table(rows: list[wpvuln.Record]) -> dict[tuple[str, str], Row]:
    return {(r["cve_id"], r["slug"]): dict(r) for r in rows}


def _extra(rows: list[wpvuln.Record], swept: list[list[str]] | None = None) -> dict[str, object]:
    return {"date": "2026-12-19", "source": "wpvulnerability", "swept": swept or [["plugin", "contact-form-7"]], "upsert": rows}


def _nvd_row(cve: str, slug: str) -> Row:
    return {"cve_id": cve, "slug": slug, "software_type": "plugin", "cpe_vendor": "nvd"}


def test_merge_rules() -> None:
    cand = to_records(_cf7(), "plugin", "contact-form-7")
    # 1: NVD row in the previous table, NVD upsert today, and a delete today all block the candidate
    table = {("CVE-2014-2265", "other"): _nvd_row("CVE-2014-2265", "other")}
    patch: dict[str, object] = {"source": "nvd-feed", "date": "2026-12-19",
                                "upsert": [_nvd_row("CVE-2018-20979", "contact-form-7")], "delete": ["CVE-2020-35489"]}
    out, counts = merge(table, patch, _extra(cand))
    ids = [r["cve_id"] for r in out["upsert"]]
    assert counts["skipped_nvd"] == 3 and counts["added"] == 8
    assert ids == sorted(ids) and "CVE-2014-2265" not in ids and "CVE-2020-35489" not in ids
    assert ids.count("CVE-2018-20979") == 1 and out["source"] == "nvd-feed"  # the NVD row, not ours
    assert out["delete"] == ["CVE-2020-35489"]

    # 5: rows equal to the table are not re-published; an edited one is
    table = _table(cand)
    out, counts = merge(table, {"upsert": [], "delete": []}, _extra(cand))
    assert out["upsert"] == [] and counts["unchanged"] == 11 and out["delete"] == []
    edited = copy.deepcopy(cand)
    edited[0]["title"] = "new title"
    out, counts = merge(table, {"upsert": [], "delete": []}, _extra(edited))
    assert [r["title"] for r in out["upsert"]] == ["new title"] and counts["changed"] == 1

    # 3: a row of a swept slug missing upstream is deleted; of an unswept slug it is not
    other = to_records(parse(_doc("theme_astra.json"), "theme", "astra"), "theme", "astra")
    table = {**_table(cand), **_table(other)}
    out, counts = merge(table, {"upsert": [], "delete": []}, _extra(cand[1:]))
    assert out["delete"] == [cand[0]["cve_id"]] and counts["deleted"] == 1
    # ... unless the id also has an NVD row
    table[(cand[0]["cve_id"], "elsewhere")] = _nvd_row(cand[0]["cve_id"], "elsewhere")
    out, counts = merge(table, {"upsert": [], "delete": []}, _extra(cand[1:]))
    assert out["delete"] == [] and counts["deleted"] == 0


def test_merge_edge_case_delete_cancelled_by_upsert_is_not_emitted() -> None:
    cand = to_records(_cf7(), "plugin", "contact-form-7")
    gone = cand[0]["cve_id"]
    table = _table(cand)
    patch: dict[str, object] = {"upsert": [_nvd_row(gone, "other-slug")], "delete": []}
    out, counts = merge(table, patch, _extra(cand[1:]))
    assert out["delete"] == [] and counts["kept"] == 1  # documented: the stale row for the old slug stays


def test_merge_rejected_ids_never_added_and_existing_deleted() -> None:
    cand = to_records(_cf7(), "plugin", "contact-form-7")
    rid = cand[0]["cve_id"]
    out, counts = merge({}, {"upsert": [], "delete": []}, _extra(cand), rejected=[rid])
    assert rid not in [r["cve_id"] for r in out["upsert"]] and counts["skipped_nvd"] == 1 and counts["added"] == 10
    # an existing row (of an unswept slug too) goes away, and does not count toward the mass-change limit
    table = _table(cand[:1]) | {(rid, "other"): dict(cand[0], slug="other")}
    out, counts = merge(table, {"upsert": [], "delete": []}, _extra(cand[1:]), rejected=[rid])
    assert out["delete"] == [rid] and counts["deleted"] == 1


def test_merge_refuses_mass_change() -> None:
    cand = to_records(_cf7(), "plugin", "contact-form-7")
    many = [dict(cand[0], cve_id=f"CVE-2020-{1000 + i}") for i in range(60)]
    table = {(str(r["cve_id"]), "contact-form-7"): dict(r) for r in many}
    changed = [dict(r, title="rewritten") for r in many[:30]] + many[30:]
    with pytest.raises(FeedError, match="refusing"):
        merge(table, {"upsert": [], "delete": []}, _extra(changed))
    with pytest.raises(FeedError, match="refusing"):
        merge(table, {"upsert": [], "delete": []}, _extra([]))
    merge(table, {"upsert": [], "delete": []}, _extra(many))  # nothing changed: fine


def _cve_entry() -> dict[str, object]:
    return _entry(source=[_src("CVE-2024-1111", "a", "https://www.cve.org/x")])


def _state(tmp_path: Path, wporg: dict[str, list[str]], fetched: dict[str, str] | None = None) -> None:
    (tmp_path / "wporg.json").write_text(json.dumps({"schema": 1, "slugs": wporg, "names": {}}), encoding="utf-8")
    if fetched is not None:
        (tmp_path / "wpvuln.json").write_text(json.dumps({"schema": 1, "slugs": fetched}), encoding="utf-8")


@respx.mock
async def test_sync_and_promote(tmp_path: Path) -> None:
    _state(tmp_path, {"contact-form-7": ["plugin", "2026-12-01"], "astra": ["theme", "2026-12-01"]})
    respx.get("https://api.test/plugin/contact-form-7/").mock(return_value=httpx.Response(200, json=_doc("plugin_contact-form-7.json")))
    respx.get("https://api.test/theme/astra/").mock(return_value=httpx.Response(200, json=_doc("theme_astra.json")))
    out = tmp_path / "wpvuln-candidate.json"
    summary = await sync(tmp_path, out, TODAY, "https://api.test")  # ceil(2/7) = 1 slug per day, plugin first
    assert (summary.due, summary.swept, summary.failed, summary.rows, summary.capped) == (1, 1, 0, 11, False)
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["swept"] == [["plugin", "contact-form-7"]] and len(doc["upsert"]) == 11
    assert doc["date"] == "2026-12-19" and doc["source"] == "wpvulnerability"
    assert not (tmp_path / "wpvuln.json").exists()  # state is promoted only after the uploads
    assert all(c.request.headers["user-agent"] == wpvuln.USER_AGENT for c in respx.calls)
    promote(tmp_path, out)
    state = json.loads((tmp_path / "wpvuln.json").read_text(encoding="utf-8"))
    assert state == {"schema": 1, "slugs": {"plugin:contact-form-7": "2026-12-19"}}
    summary = await sync(tmp_path, out, date(2026, 12, 20), "https://api.test")  # next day: the theme
    assert (summary.swept, summary.rows) == (1, 6)
    promote(tmp_path, out)
    assert (await sync(tmp_path, out, date(2026, 12, 21), "https://api.test")).due == 0


@respx.mock
async def test_sync_retries_then_fails_over_20_percent(tmp_path: Path) -> None:
    slugs = {f"p{i}": ["plugin", "2026-12-01"] for i in range(10)}  # due: ceil(10/7) = 2
    _state(tmp_path, slugs)
    ok = respx.get("https://api.test/plugin/p0/").mock(
        side_effect=[httpx.Response(429), httpx.Response(503), httpx.ConnectTimeout("t"),
                     httpx.Response(200, json=_resp("p0", None))]
        + [httpx.Response(200, json=_resp("p0", None))] * 3
    )
    respx.get("https://api.test/plugin/p1/").mock(return_value=httpx.Response(500))
    out = tmp_path / "c.json"
    with pytest.raises(FeedError, match="1 of 2 slugs failed"):
        await sync(tmp_path, out, TODAY, "https://api.test")
    assert ok.call_count == 4 and not out.exists()
    # a lying response (other slug) counts as failed as well
    respx.get("https://api.test/plugin/p1/").mock(return_value=httpx.Response(200, json=_resp("evil", None)))
    with pytest.raises(FeedError):
        await sync(tmp_path, out, TODAY, "https://api.test")
    # 1 failure out of 8 due is tolerated (12.5%) and left unswept for tomorrow
    _state(tmp_path, {f"q{i}": ["plugin", "2026-12-01"] for i in range(50)})
    respx.get(url__regex=r"https://api\.test/plugin/q\d+/").mock(
        side_effect=lambda req: httpx.Response(500) if req.url.path == "/plugin/q0/"
        else httpx.Response(200, json=_resp(req.url.path.split("/")[2], None))
    )
    summary = await sync(tmp_path, out, TODAY, "https://api.test")
    assert (summary.due, summary.swept, summary.failed) == (8, 7, 1)
    assert ["plugin", "q0"] not in json.loads(out.read_text(encoding="utf-8"))["swept"]


@respx.mock
async def test_sync_stops_at_byte_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wpvuln, "MAX_BYTES", 1)
    monkeypatch.setattr(wpvuln, "_CHUNK", 1)
    _state(tmp_path, {"contact-form-7": ["plugin", "2026-12-01"], "astra": ["theme", "2026-12-01"], "a": ["plugin", "x"],
                      "b": ["plugin", "x"], "c": ["plugin", "x"], "d": ["plugin", "x"], "e": ["plugin", "x"], "f": ["plugin", "x"]})
    respx.get(url__regex=r"https://api\.test/plugin/.*").mock(
        side_effect=lambda req: httpx.Response(200, json=_resp(req.url.path.split("/")[2], [_cve_entry()]))
    )
    summary = await sync(tmp_path, tmp_path / "c.json", TODAY, "https://api.test")
    assert summary.capped and summary.swept == 1


def test_corrupt_state(tmp_path: Path) -> None:
    (tmp_path / "wpvuln.json").write_text("{nope", encoding="utf-8")
    with pytest.raises(FeedError, match="corrupt wpvuln state"):
        wpvuln._load_state(tmp_path)


def test_merge_kev_never_comes_from_upstream_ssvc() -> None:
    cand = [dict(r, kev=True, has_exploit=True) for r in to_records(_cf7(), "plugin", "contact-form-7")]
    out, _ = merge({}, {"upsert": [], "delete": []}, _extra(cand))
    assert len(out["upsert"]) == len(cand)
    assert all(r["kev"] is False and r["has_exploit"] is False for r in out["upsert"])


def test_merge_refuses_bulk_additions_unless_allowed() -> None:
    rows = [dict(to_records(_cf7(), "plugin", "contact-form-7")[0], cve_id=f"CVE-2020-{1000 + i}") for i in range(60)]
    with pytest.raises(FeedError, match="--allow-bulk-add"):  # 60 rows for 1 swept slug: limit is 50
        merge({}, {"upsert": [], "delete": []}, _extra(rows))
    out, counts = merge({}, {"upsert": [], "delete": []}, _extra(rows), allow_bulk_add=True)
    assert counts["added"] == 60 and len(out["upsert"]) == 60
    # the real bootstrap shape (0.44 rows per swept slug) passes: 466 rows over 1,056 slugs
    swept = [["plugin", f"s{i}"] for i in range(1056)]
    boot = [dict(rows[0], cve_id=f"CVE-2021-{i}", slug=f"s{i}") for i in range(466)]
    _, counts = merge({}, {"upsert": [], "delete": []}, _extra(boot, swept))
    assert counts["added"] == 466


@respx.mock
async def test_oversized_response_fails_the_slug(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wpvuln, "MAX_RESPONSE_BYTES", 100)
    _state(tmp_path, {"contact-form-7": ["plugin", "2026-12-01"]})
    route = respx.get("https://api.test/plugin/contact-form-7/").mock(
        return_value=httpx.Response(200, json=_doc("plugin_contact-form-7.json"))
    )
    with pytest.raises(FeedError, match="1 of 1 slugs failed"):
        await sync(tmp_path, tmp_path / "c.json", TODAY, "https://api.test")
    assert route.call_count == 1  # over the cap is final, not retried


def _gold_62062() -> Row:
    """The real mapped NVD row of the gold fixture CVE-2026-62062 (elementor, 'from n/a through 4.3.1')."""
    from plecost_db import mapping
    from plecost_db.nvd import parse_cve
    from tests.unit.test_gold import FakeOracle

    fx = json.loads(Path(__file__).parent.parent.joinpath("fixtures", "gold", "CVE-2026-62062.json").read_text(encoding="utf-8"))
    (rec,) = mapping.map_cve(parse_cve(fx["cve"]), FakeOracle(fx["oracle"])).records
    return dict(rec)


def _wpv_row(cve: str, slug: str, **bounds: str | None) -> Row:
    keys = ("version_start_incl", "version_start_excl", "version_end_incl", "version_end_excl")
    return {"cve_id": cve, "slug": slug, "software_type": "plugin", "cpe_vendor": "wpvulnerability",
            **dict.fromkeys(keys), **bounds}


def test_merge_wpv_completes_open_start() -> None:
    nvd = _gold_62062()
    assert nvd["version_start_incl"] is None and nvd["version_start_excl"] is None and nvd["version_end_incl"] == "4.3.1"
    wpv = _wpv_row("CVE-2026-62062", "elementor", version_start_incl="4.3.0", version_end_excl="4.3.2")
    ex = _extra([wpv], [["plugin", "elementor"]])
    # NVD row in today's patch: 4.3.0 to <=4.3.1 (NVD's upper bound kept, WPV's end not used)
    out, counts = merge({}, {"upsert": [nvd], "delete": []}, ex)
    (row,) = out["upsert"]
    assert counts["completed"] == 1 and counts["added"] == 0 and row["cpe_vendor"] == nvd["cpe_vendor"]
    assert (row["version_start_incl"], row["version_start_excl"], row["version_end_incl"], row["version_end_excl"]) == (
        "4.3.0", None, "4.3.1", None)
    # NVD row only in the previous table: re-published with the lower bound, and stable afterwards
    out, counts = merge({("CVE-2026-62062", "elementor"): nvd}, {"upsert": [], "delete": []}, ex)
    assert counts["completed"] == 1 and out["upsert"][0]["version_start_incl"] == "4.3.0"
    out2, counts2 = merge({("CVE-2026-62062", "elementor"): out["upsert"][0]}, {"upsert": [], "delete": []}, ex)
    assert counts2["completed"] == 0 and out2["upsert"] == []
    # an exclusive WPV start is copied as exclusive
    out, _ = merge({}, {"upsert": [nvd], "delete": []}, _extra([_wpv_row("CVE-2026-62062", "elementor", version_start_excl="4.2.9")]))
    assert out["upsert"][0]["version_start_excl"] == "4.2.9" and out["upsert"][0]["version_start_incl"] is None


def test_merge_wpv_start_not_applied_when_it_would_not_help() -> None:
    nvd = _gold_62062()
    ex = lambda **b: _extra([_wpv_row("CVE-2026-62062", "elementor", **b)], [["plugin", "elementor"]])  # noqa: E731
    # NVD already has a lower bound: NVD wins untouched
    closed = dict(nvd, version_start_incl="3.0.0")
    out, counts = merge({}, {"upsert": [closed], "delete": []}, ex(version_start_incl="4.3.0"))
    assert out["upsert"] == [closed] and counts["completed"] == 0
    # WPV has no lower bound either
    out, counts = merge({}, {"upsert": [nvd], "delete": []}, ex(version_end_excl="4.3.2"))
    assert out["upsert"] == [nvd] and counts["completed"] == 0
    # WPV start above the NVD end (4.3.1): would be empty, NVD kept (and logged)
    for b in ({"version_start_incl": "4.4.0"}, {"version_start_excl": "4.3.1"}):
        out, counts = merge({}, {"upsert": [nvd], "delete": []}, ex(**b))
        assert out["upsert"] == [nvd] and counts["completed"] == 0
    # an id NVD deleted today is not resurrected nor completed
    out, counts = merge({}, {"upsert": [], "delete": ["CVE-2026-62062"]}, ex(version_start_incl="4.3.0"))
    assert out["upsert"] == [] and counts["completed"] == 0
    # a different slug under the same id is not completed
    out, counts = merge({}, {"upsert": [nvd], "delete": []},
                        _extra([_wpv_row("CVE-2026-62062", "other", version_start_incl="1.0")], [["plugin", "other"]]))
    assert counts["completed"] == 0 and out["upsert"] == [nvd]


def test_merge_wpv_start_above_nvd_end_logs(caplog: pytest.LogCaptureFixture) -> None:
    nvd = _gold_62062()
    with caplog.at_level("WARNING", logger="plecost_db.wpvuln"):
        merge({}, {"upsert": [nvd], "delete": []},
              _extra([_wpv_row("CVE-2026-62062", "elementor", version_start_incl="5.0")], [["plugin", "elementor"]]))
    assert "NVD range kept" in caplog.text


@respx.mock
async def test_sync_full_sweeps_everything_ignoring_rotation_and_byte_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wpvuln, "MAX_BYTES", 1)
    monkeypatch.setattr(wpvuln, "_CHUNK", 1)
    # all fetched yesterday: a daily run finds nothing due, --full still sweeps all 30 slugs of the universe
    slugs = {f"p{i:02d}": ["plugin", "2026-12-01"] for i in range(30)}
    _state(tmp_path, slugs, fetched={f"plugin:{s}": "2026-12-18" for s in slugs})
    route = respx.get(url__regex=r"https://api\.test/plugin/.*").mock(
        side_effect=lambda req: httpx.Response(200, json=_resp(req.url.path.split("/")[2], [_cve_entry()]))
    )
    out = tmp_path / "c.json"
    assert (await sync(tmp_path, out, TODAY, "https://api.test")).due == 0
    summary = await sync(tmp_path, out, TODAY, "https://api.test", full=True)
    assert (summary.due, summary.swept, summary.failed, summary.capped) == (30, 30, 0, False)
    assert route.call_count == 30 and len(json.loads(out.read_text(encoding="utf-8"))["swept"]) == 30
    # the failure ratio still guards a full run
    respx.get(url__regex=r"https://api\.test/plugin/.*").mock(return_value=httpx.Response(500))
    with pytest.raises(FeedError, match="slugs failed"):
        await sync(tmp_path, out, TODAY, "https://api.test", full=True)
