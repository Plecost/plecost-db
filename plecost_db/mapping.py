"""Pure CVE -> patch record mapping (WP-B).

Pending specs ported from the deleted legacy updater tests (commit 9e184e9, tests/unit/test_updater_fixes.py).
WP-B must cover each one in tests/unit/test_mapping.py:

  G-005   Re-processing the same (cve_id, slug) with a HIGHER match_confidence updates title, remediation
          and has_exploit; a lower or equal confidence never overwrites a better record.
  G2-018  Dedup per (cve_id, slug): one record per pair; the higher match_confidence wins (ranges are
          merged into the hull, see plan WP-B).
  G2-019  has_exploit/kev come from the feed record itself (Cve.in_kev); there is no network fetch, so
          no failure mode: a CVE without cisaExploitAdd has has_exploit=False and kev=False.
  G2-020  Timestamps from the feed are naive UTC strings: comparisons must never mix naive and aware
          datetimes (no TypeError); datetime.now() is never used here.

Legacy mapping cases (slug_from_refs, version_bounds, map_by_description, parse_meta) live in
tests/unit/test_feeds.py at commit 9e184e9 and are ported by WP-B.
"""
from __future__ import annotations

from typing import Final

from plecost_db.model import Cve, MapResult, SlugOracle

UNMAPPED_REASONS: Final[frozenset[str]] = frozenset(
    {"no-slug", "no-version", "premium-unresolved", "not-wp-component", "rejected", "bad-version"}
)
# Kill switch for the wp.org exact-name tier. Ships disabled; enabled after the audit gate (review 30).
NAME_TIER_ENABLED: Final = False


def candidates(cve: Cve) -> tuple[frozenset[str], frozenset[str]]:
    """(slugs, names) the oracle must resolve before map_cve."""
    raise NotImplementedError


def map_cve(cve: Cve, oracle: SlugOracle) -> MapResult:
    raise NotImplementedError
