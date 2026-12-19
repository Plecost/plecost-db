from __future__ import annotations

import pytest

from plecost_db.feeds import (
    FeedError, map_by_description, parse_meta, slug_from_refs, version_bounds,
)

WORDFENCE = (
    "The WPvivid Backup plugin for WordPress is vulnerable to Cross-Site Request Forgery in all "
    "versions up to, and including, 2.2.53. This is due to missing nonce validation."
)
PATCHSTACK = (
    "Missing Authorization vulnerability in GiveWP Seamless Donations allows exploiting "
    "incorrectly configured access control. This issue affects Seamless Donations: from n/a through 5.3."
)


def _cve(desc: str, refs: list[str], metrics: dict | None = None) -> dict:
    return {
        "id": "CVE-2026-1", "published": "2026-12-01T10:00:00.000",
        "lastModified": "2026-12-02T10:00:00.000", "vulnStatus": "Deferred",
        "descriptions": [{"lang": "en", "value": desc}],
        "references": [{"url": u} for u in refs], "metrics": metrics or {},
    }


def test_wordfence_style_record_maps():
    cve = _cve(WORDFENCE, ["https://plugins.trac.wordpress.org/browser/wpvivid-backuprestore/tags/0.9/x.php#L1"],
               {"cvssMetricV31": [
                   {"type": "Secondary", "cvssData": {"baseScore": 6.5, "baseSeverity": "MEDIUM"}}]})
    rec, reason = map_by_description(cve)
    assert reason == ""
    assert rec["slug"] == "wpvivid-backuprestore" and rec["software_type"] == "plugin"
    assert rec["version_end_incl"] == "2.2.53" and rec["version_end_excl"] is None
    assert rec["cvss_score"] == 6.5 and rec["severity"] == "MEDIUM"


def test_patchstack_style_record_maps_theme_from_ref():
    cve = _cve(PATCHSTACK, ["https://patchstack.com/database/wordpress/theme/some-theme/vulnerability/x"])
    rec, _ = map_by_description(cve)
    assert (rec["slug"], rec["software_type"], rec["version_end_incl"]) == ("some-theme", "theme", "5.3")
    assert rec["version_start_incl"] is None


def test_core_record():
    rec, _ = map_by_description(_cve("WordPress before 6.4.2 allows XSS.", []))
    assert (rec["slug"], rec["software_type"], rec["version_end_excl"]) == ("wordpress", "core", "6.4.2")


@pytest.mark.parametrize("desc,key,val", [
    ("affects versions before 1.2.3", "version_end_excl", "1.2.3"),
    ("prior to 2.0", "version_end_excl", "2.0"),
    ("Plugin <= 4.5.6 XSS", "version_end_incl", "4.5.6"),
    ("Plugin < 4.5.6 XSS", "version_end_excl", "4.5.6"),
    ("from 1.0 through 2.0.", "version_end_incl", "2.0"),
])
def test_version_patterns(desc, key, val):
    assert version_bounds(desc)[key] == val


def test_range_with_start():
    assert version_bounds("from 1.0 through 2.0")["version_start_incl"] == "1.0"


def test_ambiguous_or_missing_version_is_unmapped():
    assert version_bounds("before 1.2 and also before 3.4") is None
    rec, reason = map_by_description(_cve("A plugin for WordPress has XSS.", ["https://wordpress.org/plugins/foo/"]))
    assert rec is None and "version" in reason


def test_no_slug_is_unmapped():
    rec, reason = map_by_description(_cve(WORDFENCE, ["https://example.com/x"]))
    assert rec is None and "slug" in reason


def test_slug_refs():
    assert slug_from_refs(["https://wordpress.org/plugins/akismet/#developers"]) == ("akismet", "plugin")
    assert slug_from_refs(["https://themes.trac.wordpress.org/browser/twentytwenty/1.0/x"]) == ("twentytwenty", "theme")
    assert slug_from_refs(["https://plugins.trac.wordpress.org/changeset/3012345/foo-bar/trunk/a.php"]) == ("foo-bar", "plugin")
    assert slug_from_refs(["https://example.com"]) is None


def test_parse_meta_requires_sha():
    assert parse_meta("lastModifiedDate:2026-12-19T06:00:05-05:00\nsha256:ABC\n")["sha256"] == "abc"
    with pytest.raises(FeedError):
        parse_meta("size:1\n")
