"""Gold regression set (WP-G): hand-labelled raw NVD records vs map_cve. Bar: 100%.

Fixtures live in tests/fixtures/gold/<ID>.json; see tools/extract_gold.py. The oracle in each fixture
mirrors wordpress.org as checked by hand; "names" keys are already normalised.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from plecost_db import mapping
from plecost_db.model import SlugKind
from plecost_db.nvd import parse_cve

GOLD = sorted(Path(__file__).parent.parent.joinpath("fixtures", "gold").glob("CVE-*.json"))
KEYS = ("slug", "software_type", "version_start_incl", "version_start_excl", "version_end_incl", "version_end_excl")


_KINDS: dict[str, SlugKind] = {
    "plugin": "plugin",
    "theme": "theme",
    "both": "both",
    "closed": "closed",
    "absent": "absent",
    "unknown": "unknown",
}


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", name.lower()).strip()


class FakeOracle:
    def __init__(self, data: dict[str, dict[str, str]]) -> None:
        self._slugs = data["slugs"]
        self._names = data["names"]

    def kind(self, slug: str) -> SlugKind:
        return _KINDS[self._slugs.get(slug, "absent")]  # KeyError on a typo in a fixture

    def by_name(self, name: str) -> str | None:
        return self._names.get(_norm(name))


def test_gold_set_is_complete() -> None:
    assert len(GOLD) >= 30


@pytest.mark.parametrize("path", GOLD, ids=lambda p: p.stem)
def test_gold(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mapping, "NAME_TIER_ENABLED", True)  # gold is judged with the name tier on
    fx = json.loads(path.read_text(encoding="utf-8"))
    res = mapping.map_cve(parse_cve(fx["cve"]), FakeOracle(fx["oracle"]))
    got = [{k: r[k] for k in KEYS} for r in res.records]
    exp = fx["expect"]
    assert got == exp["records"], fx["why"]
    assert res.reason == exp["reason"]
    assert res.wp_component is exp["wp_component"]


def test_audit_mapping_tool(tmp_path: Path) -> None:
    """tools/audit_mapping.py on a patch built from the gold set (real map_cve output)."""
    import sys

    sys.path.insert(0, str(Path(__file__).parent.parent.parent / "tools"))
    from audit_mapping import audit

    upsert = []
    for path in GOLD:
        fx = json.loads(path.read_text(encoding="utf-8"))
        upsert += list(mapping.map_cve(parse_cve(fx["cve"]), FakeOracle(fx["oracle"])).records)
    patch = tmp_path / "patch.json"
    patch.write_text(json.dumps({"date": "2026-12-19", "source": "nvd-feed", "upsert": upsert, "delete": []}))
    out = tmp_path / "audit.json"
    audit(patch, tmp_path, 20, 1, out)
    first = out.read_text()
    audit(patch, tmp_path, 20, 1, out)
    assert out.read_text() == first  # seeded: deterministic
    report = json.loads(first)
    assert report["records"] == len(upsert) and report["sample"]
    assert out.with_suffix(".md").read_text().startswith("# Mapping audit")
