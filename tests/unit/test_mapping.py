"""WP-B: pure CVE mapping. Legacy cases ported from tests/unit/test_feeds.py at commit 9e184e9."""
from __future__ import annotations

import inspect
import re

import pytest

from plecost_db import mapping
from plecost_db.mapping import (
    UNMAPPED_REASONS, _add, _hull, _R, _Target, _validate, candidates, map_cve, slug_from_refs, version_bounds,
)
from plecost_db.model import Affected, Cve, CpeMatch, MapResult, SlugKind, VersionSpec

WORDFENCE = (
    "The WPvivid Backup plugin for WordPress is vulnerable to Cross-Site Request Forgery in all "
    "versions up to, and including, 2.2.53. This is due to missing nonce validation."
)
PATCHSTACK = (
    "Missing Authorization vulnerability in GiveWP Seamless Donations allows exploiting "
    "incorrectly configured access control. This issue affects Seamless Donations: from n/a through 5.3."
)
WPSCAN = "The Activity WordPress plugin before 8.0.2 does not sanitise a parameter, leading to XSS"
WP_ORG = "https://wordpress.org/plugins/"


class FakeOracle:
    def __init__(self, kinds: dict[str, SlugKind] | None = None, names: dict[str, str] | None = None) -> None:
        self.kinds = kinds or {}
        self.names = names or {}

    def kind(self, slug: str) -> SlugKind:
        return self.kinds.get(slug, "unknown")

    def by_name(self, name: str) -> str | None:
        return self.names.get(name)


def cve(
    desc: str = "", refs: tuple[str, ...] = (), *, id: str = "CVE-2026-1", affected: tuple[Affected, ...] = (),
    cpe: tuple[CpeMatch, ...] = (), kev: bool = False, exploits: tuple[str, ...] = (), status: str = "Analyzed", score: float | None = None,
    severity: str = "MEDIUM", published: str = "2026-12-01T10:00:00.000",
) -> Cve:
    return Cve(id, "src", published, "2026-12-02T10:00:00.000", status, desc, refs, score, severity,
               affected, cpe, kev, exploits)


def aff(product: str = "Foo", *versions: VersionSpec, vendor: str = "Acme", url: str = "", pkg: str = "",
        source: str = "cna") -> Affected:
    return Affected(source, vendor, product, url, pkg, "unaffected", tuple(versions))


def vs(version: str = "0", lt: str | None = None, lte: str | None = None, status: str = "affected") -> VersionSpec:
    return VersionSpec(version, lt, lte, status)


def cpe(product: str, *, vendor: str = "v", target: str = "wordpress", ver: str = "*",
        si: str | None = None, se: str | None = None, ei: str | None = None, ee: str | None = None) -> CpeMatch:
    return CpeMatch(f"cpe:2.3:a:{vendor}:{product}:{ver}:*:*:*:*:{target}:*:*", si, se, ei, ee)


def one(res: MapResult):  # type: ignore[no-untyped-def]  # tests are outside mypy
    assert res.reason == "" and len(res.records) == 1, res
    return res.records[0]


def bounds(rec) -> tuple[str | None, ...]:  # type: ignore[no-untyped-def]
    return (rec["version_start_incl"], rec["version_start_excl"], rec["version_end_incl"], rec["version_end_excl"])


# ---------------------------------------------------------------- legacy ports

def test_wordfence_style_record_maps() -> None:
    c = cve(WORDFENCE, ("https://plugins.trac.wordpress.org/browser/wpvivid-backuprestore/tags/0.9/x.php#L1",),
            score=6.5, severity="MEDIUM")
    rec = one(map_cve(c, FakeOracle()))
    assert rec["slug"] == "wpvivid-backuprestore" and rec["software_type"] == "plugin"
    assert rec["version_end_incl"] == "2.2.53" and rec["version_end_excl"] is None
    assert rec["cvss_score"] == 6.5 and rec["severity"] == "MEDIUM"
    assert rec["cpe_vendor"] == "nvd-reference" and rec["cpe_product"] == "wpvivid-backuprestore"


def test_patchstack_style_record_maps_theme_from_ref() -> None:
    c = cve(PATCHSTACK, ("https://patchstack.com/database/wordpress/theme/some-theme/vulnerability/x",))
    rec = one(map_cve(c, FakeOracle()))
    assert (rec["slug"], rec["software_type"], rec["version_end_incl"]) == ("some-theme", "theme", "5.3")
    assert rec["version_start_incl"] is None


def test_core_record() -> None:
    rec = one(map_cve(cve("WordPress before 6.4.2 allows XSS."), FakeOracle()))
    assert (rec["slug"], rec["software_type"], rec["version_end_excl"]) == ("wordpress", "core", "6.4.2")
    assert rec["title"].startswith("WordPress Core")


@pytest.mark.parametrize("desc,key,val", [
    ("affects versions before 1.2.3", "version_end_excl", "1.2.3"),
    ("prior to 2.0", "version_end_excl", "2.0"),
    ("Plugin <= 4.5.6 XSS", "version_end_incl", "4.5.6"),
    ("Plugin < 4.5.6 XSS", "version_end_excl", "4.5.6"),
    ("from 1.0 through 2.0.", "version_end_incl", "2.0"),
])
def test_version_patterns(desc: str, key: str, val: str) -> None:
    b = version_bounds(desc)
    assert b is not None and b[key] == val


def test_range_with_start() -> None:
    b = version_bounds("from 1.0 through 2.0")
    assert b is not None and b["version_start_incl"] == "1.0"


def test_ambiguous_or_missing_version_is_unmapped() -> None:
    assert version_bounds("before 1.2 and also before 3.4") is None
    res = map_cve(cve("A plugin for WordPress has XSS.", (WP_ORG + "foo/",)), FakeOracle())
    assert res.records == () and res.reason == "no-version" and res.wp_component


def test_no_slug_is_unmapped() -> None:
    res = map_cve(cve("A plugin for WordPress is vulnerable up to 1.0", ("https://example.com/x",)), FakeOracle())
    assert res.records == () and res.reason == "no-slug" and res.wp_component


def test_slug_refs() -> None:
    assert slug_from_refs(["https://wordpress.org/plugins/akismet/#developers"]) == ("akismet", "plugin")
    assert slug_from_refs(["https://themes.trac.wordpress.org/browser/twentytwenty/1.0/x"]) == ("twentytwenty", "theme")
    assert slug_from_refs(["https://plugins.trac.wordpress.org/changeset/3012345/foo-bar/trunk/a.php"]) == ("foo-bar", "plugin")
    assert slug_from_refs(["https://wordpress.org/plugins/browse/"]) is None
    assert slug_from_refs(["https://example.com"]) is None


# ------------------------------------------------- G-005 / G2-018 / G2-019 / G2-020

def test_dedup_higher_confidence_wins_and_ranges_merge() -> None:  # G-005, G2-018
    targets: dict[str, _Target] = {}
    _add(targets, _Target("foo", "plugin", 0.9, "nvd-reference", "foo", [_R(ei="1.0")]))
    _add(targets, _Target("foo", "plugin", 1.0, "v", "p", [_R(ei="2.0")]))
    _add(targets, _Target("foo", "plugin", 0.8, "late", "late", [_R(ei="3.0")]))
    assert len(targets) == 1 and targets["foo"].conf == 1.0 and targets["foo"].vendor == "v"
    assert [r.ei for r in targets["foo"].ranges] == ["1.0", "2.0", "3.0"]


def test_exploit_refs_in_record_but_has_exploit_stays_kev_only() -> None:  # decision D1
    o = FakeOracle()
    refs = (WP_ORG + "foo/",)
    with_x = one(map_cve(cve("before 1.0", refs, exploits=("https://x.test/e",)), o))
    without = one(map_cve(cve("before 1.0", refs), o))
    assert with_x["exploit_refs"] == ["https://x.test/e"] and without["exploit_refs"] == []
    assert not with_x["has_exploit"] and not with_x["kev"]


def test_one_record_per_cve_slug() -> None:  # G2-018
    c = cve(cpe=(cpe("foo", ei="1.0"), cpe("foo", ei="2.0"), cpe("foo", ei="2.0")))
    rec = one(map_cve(c, FakeOracle({"foo": "plugin"})))
    assert rec["version_end_incl"] == "2.0" and rec["match_confidence"] == 0.95


def test_kev_comes_from_feed_record() -> None:  # G2-019
    o = FakeOracle()
    refs = (WP_ORG + "foo/",)
    yes = one(map_cve(cve("before 1.0", refs, kev=True), o))
    no = one(map_cve(cve("before 1.0", refs), o))
    assert (yes["has_exploit"], yes["kev"]) == (True, True) and (no["has_exploit"], no["kev"]) == (False, False)


def test_naive_timestamps_and_no_clock() -> None:  # G2-020
    rec = one(map_cve(cve("before 1.0", (WP_ORG + "foo/",), published="2026-12-01T10:00:00.000"), FakeOracle()))
    assert rec["published_at"] == "2026-12-01"
    src = inspect.getsource(mapping)
    assert "import datetime" not in src and "from datetime" not in src and "httpx" not in src and "open(" not in src


# --------------------------------------------------------------- slug and type

def test_rejected() -> None:
    res = map_cve(cve("before 1.0", (WP_ORG + "foo/",), status="Rejected"), FakeOracle())
    assert res == MapResult((), "rejected", False)


def test_core_by_cpe_keeps_real_vendor_and_hulls_ranges() -> None:  # CVE-2026-60137
    ms = tuple(cpe("wordpress", vendor="wordpress", target="*", si=a, ee=b)
               for a, b in (("6.8", "6.8.6"), ("6.9", "6.9.2"), ("7.0", "7.0.2")))
    rec = one(map_cve(cve(cpe=ms), FakeOracle()))
    assert rec["slug"] == "wordpress" and rec["software_type"] == "core"
    assert bounds(rec) == ("6.8", None, None, "7.0.2")
    assert (rec["cpe_vendor"], rec["cpe_product"], rec["match_confidence"]) == ("wordpress", "wordpress", 0.95)


def test_core_by_single_cpe_full_confidence() -> None:
    rec = one(map_cve(cve(cpe=(cpe("wordpress", vendor="wordpress", ee="6.4.2"),)), FakeOracle()))
    assert rec["match_confidence"] == 1.0 and rec["version_end_excl"] == "6.4.2"


def test_core_by_affected_vendor_and_product() -> None:
    c = cve(affected=(aff("WordPress", vs("0", lt="6.5.1"), vendor="WordPress"),))
    rec = one(map_cve(c, FakeOracle()))
    assert (rec["slug"], rec["software_type"], rec["version_end_excl"]) == ("wordpress", "core", "6.5.1")


@pytest.mark.parametrize("vendor", ["WordPress Foundation", "WordPress.org", "Automattic", "n/a"])
def test_core_by_affected_with_cna_vendor_spellings(vendor: str) -> None:  # CVE-2026-114570, CVE-2026-66666
    c = cve(affected=(aff("WordPress", vs("6.6", lte="6.6.9"), vendor=vendor),))
    rec = one(map_cve(c, FakeOracle()))
    assert (rec["slug"], rec["software_type"], rec["version_start_incl"], rec["version_end_incl"]) == (
        "wordpress", "core", "6.6", "6.6.9")


def test_core_product_of_a_third_party_vendor_is_not_core() -> None:
    c = cve(affected=(aff("WordPress", vs("0", lt="1.2"), vendor="Some Agency"),))
    assert map_cve(c, FakeOracle()).records == ()


def test_description_range_with_versions_wording_keeps_its_start() -> None:  # CVE-2026-3906
    b = version_bounds("WordPress core is vulnerable in versions 6.9 through 6.9.1.")
    assert b is not None and (b["version_start_incl"], b["version_end_incl"]) == ("6.9", "6.9.1")
    assert version_bounds("all versions through 5.2") == {
        "version_start_incl": None, "version_start_excl": None, "version_end_incl": "5.2", "version_end_excl": None}


def test_ninjaforms_cpe_spellings_alias_to_ninja_forms() -> None:  # CVE-2021-24381, CVE-2023-4109
    for product in ("contact_form", "ninja_forms_contact_form"):
        c = cve(cpe=(cpe(product, vendor="ninjaforms", ee="3.5.8.2"),))
        rec = one(map_cve(c, FakeOracle({"ninja-forms": "plugin"})))
        assert (rec["slug"], rec["version_end_excl"]) == ("ninja-forms", "3.5.8.2")


def test_core_by_description_not_when_plugin_wording() -> None:
    res = map_cve(cve("The Foo plugin for WordPress through 1.0 is vulnerable"), FakeOracle())
    assert res.records == ()


def test_cpe_canonical_confirmed_on_wporg() -> None:  # CVE-2026-22850
    c = cve(cpe=(cpe("koko_analytics", ee="1.2"),))
    rec = one(map_cve(c, FakeOracle({"koko-analytics": "plugin"})))
    assert (rec["slug"], rec["match_confidence"], rec["cpe_product"]) == ("koko-analytics", 1.0, "koko_analytics")


def test_cpe_canonical_absent_falls_to_reference_slug() -> None:  # CVE-2026-28554
    c = cve(refs=(WP_ORG + "wpforo/",), cpe=(cpe("wpforo_forum", ee="3.0"),))
    rec = one(map_cve(c, FakeOracle({"wpforo-forum": "absent", "wpforo": "plugin"})))
    assert rec["slug"] == "wpforo" and rec["match_confidence"] == 0.95


def test_cpe_canonical_unknown_without_other_slug_is_unmapped() -> None:
    res = map_cve(cve(cpe=(cpe("zzz", ee="1"),)), FakeOracle())
    assert res.records == () and res.reason == "no-slug" and res.wp_component


def test_cpe_other_target_sw_ignored() -> None:
    res = map_cve(cve(cpe=(cpe("pelican", target="python", ee="1"),)), FakeOracle({"pelican": "plugin"}))
    assert res.records == () and res.reason == "not-wp-component"


def test_cpe_prerelease_skipped() -> None:
    m = CpeMatch("cpe:2.3:a:v:foo:1.0:beta1:*:*:*:wordpress:*:*", None, None, None, None)
    assert map_cve(cve(cpe=(m,)), FakeOracle({"foo": "plugin"})).records == ()


def test_cpe_exact_version_in_criteria() -> None:
    rec = one(map_cve(cve(cpe=(cpe("foo", ver="1.2.3"),)), FakeOracle({"foo": "plugin"})))
    assert bounds(rec) == ("1.2.3", None, "1.2.3", None)


def test_two_cpe_products_map_separately() -> None:
    c = cve(cpe=(cpe("aaa", ee="1.0"), cpe("bbb", ee="2.0")), refs=(WP_ORG + "aaa/",))
    res = map_cve(c, FakeOracle({"aaa": "plugin", "bbb": "plugin"}))
    assert [(r["slug"], r["version_end_excl"]) for r in res.records] == [("aaa", "1.0"), ("bbb", "2.0")]


def test_package_name_confirmed_vs_premium() -> None:
    a = aff("Seamless Donations", vs("n/a", lte="5.3"), url="https://wordpress.org/plugins/seamless-donations/",
            pkg="seamless-donations")
    ok = one(map_cve(cve(affected=(a,)), FakeOracle({"seamless-donations": "plugin"})))
    assert (ok["slug"], ok["match_confidence"], ok["cpe_vendor"]) == ("seamless-donations", 0.95, "nvd-affected")
    assert ok["version_end_incl"] == "5.3"
    premium = one(map_cve(cve(affected=(a,)), FakeOracle()))
    assert premium["match_confidence"] == 0.9


def test_package_name_validated() -> None:
    a = aff("X", vs("0", lt="2"), url="https://wordpress.org/plugins/x/", pkg="Bad Name!")
    assert map_cve(cve(affected=(a,)), FakeOracle()).records == ()


def test_package_name_needs_wporg_collection_url() -> None:
    a = aff("X", vs("0", lt="2"), url="https://packagist.org/x", pkg="x")
    res = map_cve(cve(affected=(a,)), FakeOracle())
    assert res.records == () and res.reason == "premium-unresolved" and not res.wp_component or res.reason


def test_oracle_overrides_type() -> None:  # CVE-2026-136076: theme listed under /plugins
    a = aff("Astra", vs("0", lt="4.0"), url="https://wordpress.org/plugins/astra/", pkg="astra")
    assert one(map_cve(cve(affected=(a,)), FakeOracle({"astra": "theme"})))["software_type"] == "theme"
    assert one(map_cve(cve(affected=(a,)), FakeOracle({"astra": "both"})))["software_type"] == "plugin"
    t = one(map_cve(cve("before 1.0", ("https://wordpress.org/themes/zed/",)), FakeOracle({"zed": "plugin"})))
    assert t["software_type"] == "plugin"


def test_description_wording_refines_shared_url_type() -> None:
    c = cve("The Foo theme for WordPress before 1.0", ("https://plugins.trac.wordpress.org/browser/foo/x",))
    assert one(map_cve(c, FakeOracle()))["software_type"] == "theme"


def test_name_tier_disabled_by_default() -> None:
    assert mapping.NAME_TIER_ENABLED is False
    c = cve(WORDFENCE)
    assert candidates(c)[1] == frozenset()
    res = map_cve(c, FakeOracle(names={"WPvivid Backup": "wpvivid-backuprestore"}))
    assert res.records == () and res.reason == "premium-unresolved"


def test_name_tier_wordfence_and_confidence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mapping, "NAME_TIER_ENABLED", True)
    c = cve(WORDFENCE)
    assert candidates(c)[1] == frozenset({"WPvivid Backup"})
    rec = one(map_cve(c, FakeOracle({"wpvivid-backuprestore": "plugin"}, {"WPvivid Backup": "wpvivid-backuprestore"})))
    assert (rec["slug"], rec["match_confidence"], rec["cpe_vendor"]) == ("wpvivid-backuprestore", 0.8, "wporg-name")


def test_name_tier_affected_product_and_wpscan(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mapping, "NAME_TIER_ENABLED", True)
    a = aff("Some Plugin", vs("0", lte="1.5"))
    rec = one(map_cve(cve("x", affected=(a,)), FakeOracle(names={"Some Plugin": "some-plugin"})))
    assert rec["slug"] == "some-plugin" and rec["version_end_incl"] == "1.5"
    rec = one(map_cve(cve(WPSCAN), FakeOracle({"activity": "plugin"}, {"Activity": "activity"})))
    assert rec["slug"] == "activity" and rec["version_end_excl"] == "8.0.2"


def test_name_tier_miss_is_premium_unresolved(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mapping, "NAME_TIER_ENABLED", True)
    res = map_cve(cve("The WPBakery plugin for WordPress through 7.0 is bad"), FakeOracle())
    assert res.reason == "premium-unresolved" and res.wp_component


def test_not_wp_component() -> None:
    res = map_cve(cve("Pelican allows XSS through 4.0", ("https://example.com/pelican",)), FakeOracle())
    assert res == MapResult((), "not-wp-component", False)


def test_reasons_are_declared() -> None:
    assert {"no-slug", "no-version", "premium-unresolved", "not-wp-component", "rejected", "bad-version"} == UNMAPPED_REASONS


# ----------------------------------------------------------------- versions

REF = (WP_ORG + "foo/",)


def structured(*versions: VersionSpec, desc: str = "", **kw: str) -> Cve:
    return cve(desc, REF, affected=(aff("Foo", *versions, **kw),))


@pytest.mark.parametrize("spec,expected", [
    (vs("n/a", lte="< 1.6"), (None, None, None, "1.6")),                       # operator in string wins
    (vs("0", lte="<= 3.5.6.1"), (None, None, "3.5.6.1", None)),
    (vs(">= 2.3.7, < 5.8.1"), ("2.3.7", None, None, "5.8.1")),
    (vs("> 2.0", lte="3.0"), (None, "2.0", "3.0", None)),
    (vs("1.2", lt="2.0"), ("1.2", None, None, "2.0")),
    (vs("0", lt="2.8.6"), (None, None, None, "2.8.6")),
    (vs("1.0", lt="*"), ("1.0", None, None, None)),                              # "*" = unbounded
    (vs("2.17.0.3"), (None, None, "2.17.0.3", None)),                            # exact single version
])
def test_structured_ranges(spec: VersionSpec, expected: tuple[str | None, ...]) -> None:
    assert bounds(one(map_cve(structured(spec), FakeOracle()))) == expected


def test_unaffected_entry_gives_end_excl() -> None:
    c = structured(vs("1.0"), vs("2.5", status="unaffected"), vs("1.0", lt="2.5"))
    assert bounds(one(map_cve(c, FakeOracle())))[3] == "2.5"
    c = structured(vs("1.0", lt="*"), vs("3.1", status="unaffected"))
    assert bounds(one(map_cve(c, FakeOracle()))) == ("1.0", None, None, "3.1")


def test_cna_preferred_over_adp() -> None:
    c = cve("", REF, affected=(aff("Foo", vs("n/a"), source="adp:vulncheck"), aff("Foo", vs("0", lt="2.0"))))
    assert bounds(one(map_cve(c, FakeOracle())))[3] == "2.0"


def test_wider_range_wins_structured_vs_description() -> None:
    c = structured(vs("0", lt="1.3.0"), desc="affects Foo through 1.3.0")
    assert bounds(one(map_cve(c, FakeOracle()))) == (None, None, "1.3.0", None)  # inclusive beats exclusive
    c = structured(vs("0", lte="1.3.0"), desc="affects Foo before 1.4")
    assert bounds(one(map_cve(c, FakeOracle()))) == (None, None, None, "1.4")


def test_structured_fixes_ambiguous_description() -> None:  # CVE-2026-147805
    a = aff("Amelia", vs("0", lt="2.4.11"), url="https://wordpress.org/plugins/ameliabooking/", pkg="ameliabooking")
    c = cve("Lite before 2.4.11 and Pro before 9.9", affected=(a,))
    assert bounds(one(map_cve(c, FakeOracle({"ameliabooking": "plugin"})))) == (None, None, None, "2.4.11")


def test_pep440_ordering_in_hull() -> None:
    assert _hull([_R(ei="1.9"), _R(ei="1.10")]).ei == "1.10"
    assert _hull([_R(si="1.10"), _R(si="1.9")]).si == "1.9"
    assert _hull([_R(ei="1.0"), _R(ee="1.0")]).ei == "1.0"
    assert _hull([_R(ee="1.0"), _R(ei="1.0")]).ei == "1.0"
    assert _hull([_R(se="1.0"), _R(si="1.0")]).si == "1.0"
    assert _hull([_R(si="1.0", ee="2.0"), _R(si="3.0")]) == _R(si="1.0")  # unbounded wins


def test_hull_confidence_penalty() -> None:
    c = cve(cpe=(cpe("foo", ee="1.0"), cpe("foo", si="2.0", ee="3.0")))
    rec = one(map_cve(c, FakeOracle({"foo": "plugin"})))
    assert bounds(rec) == (None, None, None, "3.0") and rec["match_confidence"] == 0.95
    assert map_cve(c, FakeOracle()).records == ()


def test_no_bound_not_emitted() -> None:
    res = map_cve(structured(vs("n/a")), FakeOracle())
    assert res.records == () and res.reason == "no-version" and res.wp_component
    assert map_cve(cve(cpe=(cpe("foo"),)), FakeOracle({"foo": "plugin"})).reason == "no-version"


def test_bad_version() -> None:
    res = map_cve(structured(vs("0", lt="not a version")), FakeOracle())
    assert res.records == () and res.reason == "bad-version"
    assert map_cve(cve(cpe=(cpe("foo", ee="x.y"),)), FakeOracle({"foo": "plugin"})).reason == "bad-version"


def test_validate_mirrors_consumer() -> None:
    rec = one(map_cve(cve("before 1.0", REF), FakeOracle()))
    assert _validate(rec)
    assert not _validate({**rec, "slug": ""})
    assert not _validate({**rec, "severity": "NONE"})
    assert not _validate({**rec, "version_end_excl": "zz"})


# --------------------------------------------------------------------- text

def test_text_fields() -> None:
    d = WORDFENCE + "  \n extra   spaces."
    rec = one(map_cve(cve(d, ("https://plugins.trac.wordpress.org/browser/wpvivid/x",),
                          affected=(aff("WPvivid", vs("0", lte="2.2.53")),)), FakeOracle()))
    assert rec["title"] == "WPvivid <= 2.2.53 - Cross-Site Request Forgery"
    assert rec["remediation"] == "Update WPvivid to a version newer than 2.2.53."
    assert not rec["description"].endswith(".") and "  " not in rec["description"] and "\n" not in rec["description"]


def test_title_patchstack_range_and_remediation_excl() -> None:
    d = "Cross Site Scripting (XSS) vulnerability in Foo allows x."
    a = aff("Foo", vs("1.0", lt="2.0"))
    rec = one(map_cve(cve(d, REF, affected=(a,)), FakeOracle()))
    assert rec["title"] == "Foo 1.0 - 2.0 - Cross Site Scripting (XSS)"
    assert rec["remediation"] == "Update Foo to version 2.0 or later."


def test_title_wpscan_class_and_fallback() -> None:
    rec = one(map_cve(cve(WPSCAN, (WP_ORG + "activity/",)), FakeOracle()))
    assert rec["title"] == "Activity < 8.0.2 - does not sanitise a parameter, leading to XSS"
    rec = one(map_cve(cve("affects through 1.0", REF), FakeOracle()))
    assert rec["title"] == "foo <= 1.0" and rec["remediation"].startswith("Update Foo".replace("Foo", "foo"))


def test_generic_remediation_without_end() -> None:
    rec = one(map_cve(structured(vs("1.0", lt="*")), FakeOracle()))
    assert rec["remediation"] == "Update the plugin/theme to the latest version."


def test_title_length_bound_and_no_cve_id() -> None:
    long = "Foo " + "very " * 80 + "bad"
    d = f"{long} CVE-2026-9 vulnerability in Foo allows x"
    rec = one(map_cve(cve(d, REF, id="CVE-2026-55", affected=(aff("Foo CVE-2026-77", vs("0", lt="2")),)), FakeOracle()))
    assert len(rec["title"]) <= 160 and rec["title"].endswith("...")
    assert not re.search(r"CVE-\d", rec["title"])
    assert not rec["title"][:-3].endswith(" ")


def test_description_capped_and_misc_fields() -> None:
    rec = one(map_cve(cve("x" * 3000 + " before 1.0", REF, score=7.5, severity="HIGH"), FakeOracle()))
    assert len(rec["description"]) <= 2000
    c = cve("before 1.0", REF, severity="NONE")
    assert one(map_cve(c, FakeOracle()))["severity"] == "MEDIUM"
    r = one(map_cve(cve("before 1.0", REF + ("https://a/b",), score=7.5, severity="HIGH"), FakeOracle()))
    assert (r["cvss_score"], r["severity"], r["references"], r["published_at"]) == (
        7.5, "HIGH", [WP_ORG + "foo/", "https://a/b"], "2026-12-01")


def test_never_confidence_half_and_rounded() -> None:
    for c, o in [(cve("before 1.0", REF), FakeOracle()), (cve("before 1.0", REF), FakeOracle({"foo": "plugin"})),
                 (cve(cpe=(cpe("foo", ee="1"), cpe("foo", ee="2"))), FakeOracle({"foo": "plugin"}))]:
        conf = one(map_cve(c, o))["match_confidence"]
        assert conf != 0.5 and conf == round(conf, 2)


def test_deterministic() -> None:
    c = cve(cpe=(cpe("bbb", ee="1"), cpe("aaa", ee="1")))
    o = FakeOracle({"aaa": "plugin", "bbb": "plugin"})
    assert map_cve(c, o) == map_cve(c, o)
    assert [r["slug"] for r in map_cve(c, o).records] == ["aaa", "bbb"]


def test_candidates() -> None:
    a = aff("X", vs("0", lt="1"), url="https://wordpress.org/plugins/pkg-slug/", pkg="pkg-slug")
    c = cve(refs=(WP_ORG + "ref-slug/",), affected=(a,), cpe=(cpe("wp_forum"), cpe("x", target="python")))
    assert candidates(c) == (frozenset({"pkg-slug", "ref-slug", "wp-forum"}), frozenset())


# ------------------------------------------------- real NVD fixtures (parse_cve -> map_cve)

def _fixture(name: str) -> Cve:
    import json
    from pathlib import Path

    from plecost_db.nvd import parse_cve

    return parse_cve(json.loads((Path(__file__).parents[1] / "fixtures" / "nvd" / f"{name}.json").read_text()))


@pytest.mark.parametrize("name", ["wordfence", "patchstack", "cpe", "kev"])
def test_real_fixtures_map_or_fail_with_declared_reason(name: str) -> None:
    c = _fixture(name)
    oracle = FakeOracle({s: "plugin" for s in candidates(c)[0]})
    res = map_cve(c, oracle)
    assert res.reason == "" or res.reason in UNMAPPED_REASONS
    for rec in res.records:
        assert _validate(rec) and rec["cve_id"] == c.id and not re.search(r"CVE-\d", rec["title"])
        assert any(b for b in bounds(rec))


def test_real_kev_fixture_sets_flags() -> None:
    c = _fixture("kev")
    assert c.in_kev
    res = map_cve(c, FakeOracle({s: "plugin" for s in candidates(c)[0]}))
    assert all(r["kev"] and r["has_exploit"] for r in res.records)


def test_description_compound_range_from_to_before() -> None:
    assert version_bounds("Foo is a WordPress plugin. From 2.3.7 to before 5.8.1, XSS.") == {
        "version_start_incl": "2.3.7", "version_start_excl": None,
        "version_end_incl": None, "version_end_excl": "5.8.1",
    }


def test_structured_comma_range_keeps_both_bounds_against_description() -> None:
    c = cve("Foo is a WordPress plugin. From 2.3.7 to before 5.8.1, XSS.", (WP_ORG + "foo/",),
            affected=(aff("foo", vs(">= 2.3.7, < 5.8.1")),))
    rec = map_cve(c, FakeOracle({"foo": "plugin"})).records[0]
    assert (rec["version_start_incl"], rec["version_end_excl"], rec["version_end_incl"]) == ("2.3.7", "5.8.1", None)


def test_same_end_version_description_exclusive_beats_structured_inclusive() -> None:
    c = cve("Foo allows XSS. This issue affects Foo: from n/a through < 1.3.0.", (WP_ORG + "foo/",),
            affected=(aff("Foo", vs("0", lte="1.3.0"), pkg="foo"),))
    rec = map_cve(c, FakeOracle({"foo": "plugin"})).records[0]
    assert (rec["version_end_excl"], rec["version_end_incl"]) == ("1.3.0", None)


def test_different_end_versions_still_widest_wins() -> None:
    c = cve("Foo allows XSS. This issue affects Foo: from n/a through < 1.3.0.", (WP_ORG + "foo/",),
            affected=(aff("Foo", vs("0", lte="1.4.0"), pkg="foo"),))
    rec = map_cve(c, FakeOracle({"foo": "plugin"})).records[0]
    assert (rec["version_end_excl"], rec["version_end_incl"]) == (None, "1.4.0")


def test_wordpress_plugin_reference_is_never_not_wp_component() -> None:
    c = cve("Faust.js is a toolkit with a WordPress side.", ("https://github.com/o/r/releases/tag/@faustwp/wordpress-plugin@1.8.12",),
            affected=(aff("faustjs"),))
    res = map_cve(c, FakeOracle())
    assert res.reason == "premium-unresolved" and res.wp_component


def test_wordpress_export_without_plugin_wording_stays_not_wp_component() -> None:
    res = map_cve(cve("Pelican imports a WordPress XML export unsafely."), FakeOracle())
    assert res == MapResult((), "not-wp-component", False)


# --- mapping audit 2026-12-19: CPE product that is a DIFFERENT wordpress.org plugin, Pro/free range mixing ---


def _edition_cpe(product: str, edition: str, *, vendor: str = "v", ee: str | None = None) -> CpeMatch:
    return CpeMatch(f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:{edition}:wordpress:*:*", None, None, None, ee)


def test_cpe_alias_replaces_colliding_slug() -> None:  # CVE-2021-24891: website_builder is Elementor, not website-builder
    c = cve("The Elementor Website Builder WordPress plugin before 3.4.8 has DOM XSS",
            cpe=(cpe("website_builder", vendor="elementor", ee="3.4.8"),))
    res = map_cve(c, FakeOracle({"website-builder": "plugin", "elementor": "plugin"}))
    assert [(r["slug"], r["version_end_excl"]) for r in res.records] == [("elementor", "3.4.8")]
    assert "elementor" in candidates(c)[0]


def test_lone_reference_slug_beats_colliding_cpe_slug() -> None:  # CVE-2020-11514: seo is not seo-by-rank-math
    c = cve("The Rank Math SEO plugin for WordPress before 1.0.41 allows XSS.", (WP_ORG + "seo-by-rank-math/",),
            cpe=(cpe("seo", vendor="unlisted", ee="1.0.41"),))
    res = map_cve(c, FakeOracle({"seo": "plugin", "seo-by-rank-math": "plugin"}))
    assert [(r["slug"], r["version_end_excl"], r["cpe_vendor"]) for r in res.records] == [
        ("seo-by-rank-math", "1.0.41", "nvd-reference")]


def test_reference_slug_unconfirmed_still_wins_over_colliding_cpe() -> None:  # premium plugin: absent on wp.org
    c = cve("Bit Form Pro bitformpro allows ACL bypass.", ("https://patchstack.com/database/plugin/bitformpro/vuln",),
            cpe=(cpe("bit_form", vendor="bitapps", ei="2.6.4"),))
    res = map_cve(c, FakeOracle({"bit-form": "plugin", "bitformpro": "absent"}))
    assert [r["slug"] for r in res.records] == ["bitformpro"]


def test_several_reference_slugs_pick_the_confirmed_one() -> None:  # CVE-2023-41805: astra-sites + premium astra-pro-sites
    c = cve("Starter Templates plugin <= 3.2.4 CSRF.", (WP_ORG + "astra-sites/", WP_ORG + "astra-pro-sites/"),
            cpe=(cpe("starter_templates", vendor="brainstormforce", ei="3.2.4"),))
    res = map_cve(c, FakeOracle({"starter-templates": "plugin", "astra-sites": "plugin", "astra-pro-sites": "absent"}))
    assert [r["slug"] for r in res.records] == ["astra-sites"]


def test_cpe_slug_kept_when_the_reference_agrees_or_several_cpe_targets() -> None:
    c = cve("Foo plugin before 2.0 XSS", (WP_ORG + "foo/",), cpe=(cpe("foo", ee="2.0"),))
    assert [r["slug"] for r in map_cve(c, FakeOracle({"foo": "plugin"})).records] == ["foo"]
    c2 = cve("Foo and Bar plugins before 2.0 XSS", (WP_ORG + "other/",), cpe=(cpe("foo", ee="2.0"), cpe("bar", ee="2.0")))
    res = map_cve(c2, FakeOracle({"foo": "plugin", "bar": "plugin", "other": "plugin"}))
    assert [r["slug"] for r in res.records] == ["bar", "foo"]


def test_pro_edition_cpe_never_gives_the_free_slug_a_range() -> None:  # CVE-2020-11738
    c = cve("The Duplicator plugin before 1.3.28 for WordPress (and Duplicator Pro before 3.8.7.1) allows traversal",
            cpe=(_edition_cpe("duplicator", "lite", ee="1.3.28"), _edition_cpe("duplicator", "pro", ee="3.8.7.1")))
    res = map_cve(c, FakeOracle({"duplicator": "plugin"}))
    assert [(r["slug"], r["version_end_excl"]) for r in res.records] == [("duplicator", "1.3.28")]


def test_pro_only_cpe_is_premium_unresolved() -> None:  # CVE-2023-33309
    c = cve("The Duplicator Pro plugin for WordPress before 4.5.11.1 has XSS", cpe=(_edition_cpe("duplicator", "pro", ee="4.5.11.1"),))
    res = map_cve(c, FakeOracle({"duplicator": "plugin"}))
    assert res.records == () and res.reason == "premium-unresolved" and res.wp_component


def test_pro_product_name_is_not_mapped_to_the_free_slug() -> None:  # CVE-2024-4107: Elementor Pro
    c = cve("The Elementor Website Builder Pro plugin for WordPress is vulnerable to XSS in versions up to 3.21.0",
            cpe=(cpe("website_builder", vendor="elementor", ei="3.21.0"),))
    res = map_cve(c, FakeOracle({"elementor": "plugin", "website-builder": "plugin"}))
    assert res.records == () and res.reason == "premium-unresolved"


def test_pro_slug_keeps_its_own_pro_product() -> None:
    c = cve("Bit Form Pro allows ACL bypass. This issue affects Bit Form Pro: from n/a through 2.6.4.", (WP_ORG + "bitformpro/",),
            affected=(aff("Bit Form Pro", vs("0", lte="2.6.4"), pkg="bitformpro"),))
    assert [r["slug"] for r in map_cve(c, FakeOracle({"bitformpro": "plugin"})).records] == ["bitformpro"]


def test_description_with_one_bound_per_edition_gives_the_free_range() -> None:  # CVE-2023-6114
    c = cve("The Duplicator WordPress plugin before 1.5.7.1, Duplicator Pro WordPress plugin before 4.5.14.2 does not "
            "disallow listing the tmp directory", (WP_ORG + "duplicator/",),
            affected=(aff("Duplicator", vs("4.5.14.2", lt="4.5.14.2")),))
    res = map_cve(c, FakeOracle({"duplicator": "plugin"}))
    assert [(r["slug"], r["version_end_excl"]) for r in res.records] == [("duplicator", "1.5.7.1")]


def test_free_desc_range_needs_a_pro_and_a_free_bound() -> None:
    assert mapping._free_desc_range("Foo before 1.0, Foo Pro before 2.0") == _R(ee="1.0")
    assert mapping._free_desc_range("Foo up to, and including, 1.0 and Foo Premium before 2.0") == _R(ei="1.0")
    assert mapping._free_desc_range("Foo before 1.0") is None
    assert mapping._free_desc_range("Foo Pro before 2.0") is None
    assert mapping._free_desc_range("Foo before 1.0 and Bar before 2.0") is None


def test_trac_changeset_query_and_patchstack_vulnerability_urls_carry_the_slug() -> None:
    changeset = ("https://plugins.trac.wordpress.org/changeset?sfp_email=&sfph_mail=&reponame=&new=3019572"
                 "%40contact-form-7-dynamic-text-extension%2Ftrunk&old=2968460%40contact-form-7-dynamic-text-extension%2Ftrunk")
    assert slug_from_refs([changeset]) == ("contact-form-7-dynamic-text-extension", "plugin")
    assert slug_from_refs([changeset.replace("plugins.", "themes.")]) == ("contact-form-7-dynamic-text-extension", "theme")
    ps = "https://patchstack.com/database/vulnerability/saphali-woocommerce-lite/wordpress-saphali-woocommerce-lite-plugin-1-8-13-csrf"
    assert slug_from_refs([ps]) == ("saphali-woocommerce-lite", "plugin")
    assert slug_from_refs([ps.replace("lite/wordpress-saphali-woocommerce-lite-plugin", "lite/wordpress-astra-theme")]) == (
        "saphali-woocommerce-lite", "theme")


def test_addon_reference_slug_beats_host_plugin_cpe() -> None:  # CVE-2023-25788: Saphali Woocommerce Lite is not woocommerce
    c = cve("CSRF vulnerability in Saphali Saphali Woocommerce Lite plugin <= 1.8.13 versions",
            ("https://patchstack.com/database/vulnerability/saphali-woocommerce-lite/wordpress-saphali-woocommerce-lite-plugin-1-8-13-csrf",),
            cpe=(cpe("woocommerce", vendor="saphali", ei="1.8.13"),))
    res = map_cve(c, FakeOracle({"woocommerce": "plugin", "saphali-woocommerce-lite": "absent"}))
    assert [r["slug"] for r in res.records] == ["saphali-woocommerce-lite"]


def test_cpe_pair_known_not_to_be_that_slug_is_unmapped() -> None:  # wpbakery:page_builder is not SiteOrigin's page-builder
    c = cve("The WPBakery Page Builder plugin for WordPress before 6.0 allows XSS.", cpe=(cpe("page_builder", vendor="wpbakery", ee="6.0"),))
    res = map_cve(c, FakeOracle({"page-builder": "plugin"}))
    assert res.records == () and res.wp_component


# ---------------------------------------------------------------- consumer column lengths and reference schemes

def test_references_are_http_only() -> None:
    refs = (WP_ORG + "foo/", "javascript:alert(1)", "data:text/html,x", "ftp://x/y", "HTTPS://ok.example/a", "http://ok.example/b")
    rec = one(map_cve(cve("The Foo plugin for WordPress before 2.0 has XSS.", refs), FakeOracle()))
    assert rec["references"] == [WP_ORG + "foo/", "HTTPS://ok.example/a", "http://ok.example/b"]


def test_over_long_version_is_unmapped_bad_version() -> None:
    def run(ver: str) -> MapResult:
        return map_cve(cve("The Foo plugin for WordPress has XSS.", (WP_ORG + "foo/",), affected=(aff("Foo", vs("0", lt=ver)),)),
                       FakeOracle())

    res = run("1." + "0" * 49)  # valid PEP 440, 51 characters: PostgreSQL would reject the row
    assert res.records == () and res.reason == "bad-version"
    assert len(run("1." + "0" * 48).records) == 1


def test_over_long_cpe_product_is_never_published() -> None:
    res = map_cve(cve("A plugin has XSS.", (), cpe=(cpe("p" * 300, ee="2.0"),)), FakeOracle({"p" * 300: "plugin"}))
    assert res.records == () and res.reason == "bad-version"  # slug and cpe_product would exceed String(255)


# ---------------------------------------------------------------- CVE-2023-39999 class (malformed core range)


@pytest.mark.parametrize("bad", ["4.1-38", "28.07-17", "1.6.5-6497609"])
def test_hyphen_digit_token_is_never_a_version(bad: str) -> None:
    assert not mapping._parses(bad)  # PEP 440 reads "4.1-38" as 4.1.post38
    assert mapping._valid(mapping._R(ei=bad)) is False


def test_os_cpe_versions_never_become_core_ranges() -> None:
    os_cpe = CpeMatch("cpe:2.3:o:fedoraproject:fedora:38:*:*:*:*:*:*:*", None, None, None, None)
    core = CpeMatch("cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*", "6.0", None, "6.0.5", None)
    refs = ("https://wordpress.org/plugins/wordpress/",)  # bogus ('wordpress', plugin) reference slug
    rec = one(map_cve(cve("WordPress core issue", refs, cpe=(core, os_cpe)), FakeOracle()))
    assert rec["software_type"] == "core" and bounds(rec) == ("6.0", None, "6.0.5", None)
