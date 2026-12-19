"""WP-D unit tests: the pure pieces of feeds.sync (state, cut, scan)."""
from __future__ import annotations

import gzip
import hashlib
import json
from datetime import datetime
from pathlib import Path

import pytest

from plecost_db import feeds
from plecost_db.model import FeedError


def _g(cve_id: str, lm: str, size: int = 10) -> feeds._Group:
    return feeds._Group(feeds._ts(lm), cve_id, (), False, "", True, size)


def test_ts_is_naive_utc() -> None:
    assert feeds._ts("2026-12-18T10:00:00.000") == datetime(2026, 12, 18, 10)
    assert feeds._ts("2026-12-18T05:00:00-05:00") == datetime(2026, 12, 18, 10)
    with pytest.raises(FeedError):
        feeds._ts("yesterday")


def test_cut_everything_fits() -> None:
    gs = [_g("A", "2026-01-01T00:00:00.001"), _g("B", "2026-01-01T00:00:00.002")]
    assert feeds._cut(gs, 20) == 2


def test_cut_stops_before_the_group_that_exceeds() -> None:
    gs = [_g("A", "2026-01-01T00:00:00.001"), _g("B", "2026-01-01T00:00:00.002"), _g("C", "2026-01-01T00:00:00.003")]
    assert feeds._cut(gs, 25) == 2


def test_cut_never_splits_equal_timestamps() -> None:
    gs = [_g("A", "2026-01-01T00:00:00.001"), _g("B", "2026-01-01T00:00:00.002"), _g("C", "2026-01-01T00:00:00.002")]
    assert feeds._cut(gs, 25) == 1  # B and C share a lastModified: both wait for the next run


def test_cut_first_group_over_budget_fails() -> None:
    with pytest.raises(FeedError, match="exceeds the patch budget"):
        feeds._cut([_g("A", "2026-01-01T00:00:00.001", 99)], 50)
    with pytest.raises(FeedError, match="exceeds the patch budget"):  # a whole equal-timestamp cluster
        feeds._cut([_g("A", "2026-01-01T00:00:00.001", 30), _g("B", "2026-01-01T00:00:00.001", 30)], 50)


def test_load_state_alias_and_flags(tmp_path: Path) -> None:
    f = tmp_path / "sync.json"
    f.write_text(json.dumps({"schema": 2, "last_modified": "2026-12-01T00:00:00.000", "feed_sha256": "ab",
                             "run": {"budget_cut": True}}))
    st = feeds._load_state(f, allow_missing=False)
    assert st.feed_sha256 == "ab" and st.budget_cut and st.last_modified == datetime(2026, 12, 1)


def test_load_state_missing_and_corrupt(tmp_path: Path) -> None:
    f = tmp_path / "sync.json"
    with pytest.raises(FeedError, match="--backfill-since"):
        feeds._load_state(f, allow_missing=False)
    assert feeds._load_state(f, allow_missing=True).last_modified is None
    for bad in ("{not json", "[]", json.dumps({"schema": 2})):
        f.write_text(bad)
        with pytest.raises(FeedError, match="corrupt state"):
            feeds._load_state(f, allow_missing=True)


def _feed(path: Path, cves: list[dict[str, object]]) -> str:
    raw = json.dumps({"vulnerabilities": [{"cve": c} for c in cves]}).encode()
    path.write_bytes(gzip.compress(raw))
    return hashlib.sha256(raw).hexdigest()


def _cve(cid: str, lm: str, status: str = "Analyzed", desc: str = "The Foo plugin for WordPress") -> dict[str, object]:
    return {"id": cid, "lastModified": lm, "vulnStatus": status, "descriptions": [{"lang": "en", "value": desc}]}


def test_scan_filters_threshold_classifies_and_reports_top(tmp_path: Path) -> None:
    sha = _feed(tmp_path / "f.json.gz", [
        _cve("CVE-1", "2026-12-18T10:00:00.000"),
        _cve("CVE-2", "2026-12-18T11:00:00.000", desc="Linux kernel"),
        _cve("CVE-3", "2026-12-18T12:00:00.000", status="Rejected"),
        _cve("CVE-4", "2020-01-01T00:00:00.000"),
    ])
    found, top = feeds._scan(tmp_path / "f.json.gz", sha, datetime(2026, 12, 1))
    assert top == datetime(2026, 12, 18, 12)
    assert set(found) == {"CVE-1", "CVE-2", "CVE-3"}
    assert found["CVE-1"].blob is not None and found["CVE-2"].blob is None and found["CVE-3"].rejected


def test_scan_same_id_twice_newest_wins(tmp_path: Path) -> None:
    sha = _feed(tmp_path / "f.json.gz", [
        _cve("CVE-1", "2026-12-18T10:00:00.000"), _cve("CVE-1", "2026-12-18T11:00:00.000", status="Rejected"),
    ])
    found, _ = feeds._scan(tmp_path / "f.json.gz", sha, datetime(2026, 12, 1))
    assert found["CVE-1"].rejected


def test_scan_wrong_sha_raises_only_at_the_end(tmp_path: Path) -> None:
    _feed(tmp_path / "f.json.gz", [_cve("CVE-1", "2026-12-18T10:00:00.000")])
    with pytest.raises(FeedError, match="sha256 mismatch"):
        feeds._scan(tmp_path / "f.json.gz", "0" * 64, datetime(2026, 12, 1))
