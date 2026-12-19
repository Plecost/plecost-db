"""Mapping audit: stratified seeded sample of a patch with wp.org and advisory links (WP-G).

Not a product command (review 30): run as `python tools/audit_mapping.py --patch P --state-dir S --out OUT.json`.
Writes OUT.json and OUT.md next to it. Computed from the patch and state/wporg.json only:
  share per tier, share of slugs confirmed on wp.org, a seeded stratified sample for the independent review.
Not computed here (they need the raw feeds, which a patch does not carry): packageName-vs-reference agreement,
description-vs-structure disagreement rate and the wp_component/noise split of unmapped CVEs; sync logs those.
"""
from __future__ import annotations

import argparse
import json
import random
from collections import Counter
from pathlib import Path

from plecost_db.model import Record
from plecost_db.wporg import WpOrgOracle

# Plan WP-G sample sizes (scaled to `sample`), plus a separate extra name-tier sample.
_STRATA = {"wordfence": 40, "patchstack": 25, "wpscan": 15, "cpe": 10, "name": 10}
_EXTRA_NAME = 20
_AFFECTED_TIERS = {"nvd-affected", "nvd-reference", "wporg-name", "nvd-description"}


def _tier(rec: Record) -> str:
    return rec["cpe_vendor"] if rec["cpe_vendor"] in _AFFECTED_TIERS else "cpe"


def _stratum(rec: Record) -> str:
    if _tier(rec) == "wporg-name":
        return "name"
    if _tier(rec) == "cpe":
        return "cpe"
    refs = " ".join(rec["references"])
    for key in ("wordfence", "patchstack", "wpscan"):
        if key in refs:
            return key
    return "other"


def _links(rec: Record) -> list[str]:
    base = "themes" if rec["software_type"] == "theme" else "plugins"
    wp = [] if rec["software_type"] == "core" else [f"https://wordpress.org/{base}/{rec['slug']}/"]
    adv = [u for u in rec["references"] if any(k in u for k in ("wordfence.com", "patchstack.com", "wpscan.com"))]
    return wp + (adv or rec["references"][:1])


def audit(patch: Path, state_dir: Path, sample: int, seed: int, out: Path) -> None:
    data = json.loads(patch.read_text(encoding="utf-8"))
    records: list[Record] = data["upsert"]
    oracle = WpOrgOracle.load(state_dir / "wporg.json")
    tiers = Counter(_tier(r) for r in records)
    non_core = [r for r in records if r["software_type"] != "core"]
    confirmed = sum(1 for r in non_core if oracle.kind(r["slug"]) in ("plugin", "theme", "both"))
    rng = random.Random(seed)
    by_stratum: dict[str, list[Record]] = {}
    for rec in sorted(records, key=lambda r: (r["cve_id"], r["slug"])):
        by_stratum.setdefault(_stratum(rec), []).append(rec)
    total = sum(_STRATA.values())
    picks: list[tuple[str, Record]] = []
    for name, weight in _STRATA.items():
        pool = by_stratum.get(name, [])
        picks += [(name, r) for r in rng.sample(pool, min(len(pool), round(sample * weight / total)))]
    pool = by_stratum.get("name", [])
    picks += [("name-extra", r) for r in rng.sample(pool, min(len(pool), _EXTRA_NAME))]
    tier_share = {k: round(v / max(len(records), 1), 4) for k, v in sorted(tiers.items())}
    confirmed_share = round(confirmed / max(len(non_core), 1), 4)
    items = [
        {"stratum": s, "cve_id": r["cve_id"], "slug": r["slug"], "software_type": r["software_type"],
         "range": [r["version_start_incl"], r["version_start_excl"], r["version_end_incl"], r["version_end_excl"]],
         "confidence": r["match_confidence"], "links": _links(r)}
        for s, r in picks
    ]
    summary = {"records": len(records), "tier_share": tier_share, "slugs_confirmed_on_wporg_share": confirmed_share,
               "sample": items}
    out.write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    lines = [f"# Mapping audit ({len(records)} records)", "", "## Tier share", ""]
    lines += [f"- {k}: {v:.1%}" for k, v in tier_share.items()]
    lines += ["", f"wp.org confirmed slugs: {confirmed_share:.1%}", "", "## Sample", ""]
    for s, r in picks:
        lines.append(f"- [{s}] {r['cve_id']} {r['slug']} ({r['software_type']})")
        lines += [f"  - {u}" for u in _links(r)]
    out.with_suffix(".md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--patch", type=Path, required=True)
    ap.add_argument("--state-dir", type=Path, default=Path("state"))
    ap.add_argument("--sample", type=int, default=110)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    audit(a.patch, a.state_dir, a.sample, a.seed, a.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
