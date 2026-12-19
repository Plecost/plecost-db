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

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final, NamedTuple

from packaging.version import InvalidVersion, Version

from plecost_db.cpe_aliases import CPE_NOT_THAT_SLUG, CPE_SLUG_ALIASES
from plecost_db.model import Affected, Cve, MapResult, Record, SlugOracle, SoftwareType, VersionSpec

UNMAPPED_REASONS: Final[frozenset[str]] = frozenset(
    {"no-slug", "no-version", "premium-unresolved", "not-wp-component", "rejected", "bad-version"}
)
# Kill switch for the wp.org exact-name tier. Ships disabled; enabled after the audit gate (review 30).
NAME_TIER_ENABLED: Final = False

_SEVERITIES: Final = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})
# Column lengths of the consumer's NormalizedVuln (plecost/database/models.py): PostgreSQL rejects a longer value
# and aborts the whole update_db, so no longer record is ever published.
COLUMN_MAX: Final[dict[str, int]] = {
    "cve_id": 30, "software_type": 20, "slug": 255, "cpe_vendor": 255, "cpe_product": 255,
    "version_start_incl": 50, "version_start_excl": 50, "version_end_incl": 50, "version_end_excl": 50,
    "published_at": 30,
}
_CONFIRMED: Final = frozenset({"plugin", "theme", "both", "closed"})

# --------------------------------------------------------------------------
# Slugs from references / packageName
# --------------------------------------------------------------------------

_SLUG = r"([a-z0-9][a-z0-9_\-]{0,100})"
_SLUG_OK = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_REF_PATTERNS: Final[list[tuple[re.Pattern[str], SoftwareType]]] = [
    (re.compile(r"wordpress\.org/plugins/" + _SLUG + r"(?:[/?#]|$)"), "plugin"),
    (re.compile(r"wordpress\.org/themes/" + _SLUG + r"(?:[/?#]|$)"), "theme"),
    (re.compile(r"plugins\.trac\.wordpress\.org/(?:browser|changeset/[^/]+)/" + _SLUG + r"(?:[/?#]|$)"), "plugin"),
    (re.compile(r"themes\.trac\.wordpress\.org/(?:browser|changeset/[^/]+)/" + _SLUG + r"(?:[/?#]|$)"), "theme"),
    (re.compile(r"plugins\.trac\.wordpress\.org/changeset\?[^#]*?(?:new|old)=\d+%40" + _SLUG + r"(?:%2F|&|#|$)"), "plugin"),
    (re.compile(r"themes\.trac\.wordpress\.org/changeset\?[^#]*?(?:new|old)=\d+%40" + _SLUG + r"(?:%2F|&|#|$)"), "theme"),
    (re.compile(r"plugins\.svn\.wordpress\.org/" + _SLUG + r"/"), "plugin"),
    (re.compile(r"patchstack\.com/database/vulnerability/" + _SLUG + r"/wordpress-[^/?#]*?-theme-", re.I), "theme"),
    (re.compile(r"patchstack\.com/database/vulnerability/" + _SLUG + r"/", re.I), "plugin"),
    (re.compile(r"patchstack\.com/database/(?:wordpress/)?plugin/" + _SLUG + r"/", re.I), "plugin"),
    (re.compile(r"patchstack\.com/database/(?:wordpress/)?theme/" + _SLUG + r"/", re.I), "theme"),
]
_NOT_SLUGS: Final = {"browse", "search", "tags", "trunk", "new", "popular", "featured"}
_COLLECTION_RE: Final = re.compile(r"wordpress\.org/(plugins|themes)", re.I)

# --------------------------------------------------------------------------
# Description parsing
# --------------------------------------------------------------------------

_VER = r"v?(\d+(?:\.\d+)*)"
_RANGE_RE = re.compile(r"(?:from|versions?)\s+(n/a|\d+(?:\.\d+)*)\s+(?:through|to)\s+" + _VER, re.I)
_RANGE_EXCL_RE = re.compile(r"from\s+(\d+(?:\.\d+)*)\s+to\s+(?:before|prior\s+to)\s+" + _VER, re.I)
_END_INCL_RES = [
    re.compile(r"up\s+to,?\s+and\s+including,?\s+" + _VER, re.I),
    re.compile(r"(?:<=|&lt;=|\u2264)\s*" + _VER),
    re.compile(r"\bthrough\s+" + _VER, re.I),
]
_END_EXCL_RES = [
    re.compile(r"up\s+to,?\s+but\s+not\s+including,?\s+" + _VER, re.I),
    re.compile(r"\bbefore\s+" + _VER, re.I),
    re.compile(r"\bprior\s+to\s+" + _VER, re.I),
    re.compile(r"\bearlier\s+than\s+" + _VER, re.I),
    re.compile(r"(?<![<=])(?:<|&lt;)\s*" + _VER),
]
_PLUGIN_RE = re.compile(r"plugin\s+for\s+WordPress|WordPress\s+plugin", re.I)
_THEME_RE = re.compile(r"theme\s+for\s+WordPress|WordPress\s+theme", re.I)
_CORE_RE = re.compile(r"\bWordPress(?:\s+core)?\s+(?:before|prior\s+to|through|up\s+to|<=?|versions?)\b", re.I)
_WF_NAME = re.compile(r"^The (.{2,150}?) (plugin|theme) for WordPress")
_WPS_NAME = re.compile(r"^The (.{2,150}?) WordPress (plugin|theme)")
_WF_CLASS = re.compile(r"is vulnerable to (.+?)(?= in all versions| in versions| via | due to |\.)")
_PS_CLASS = re.compile(r"^(.+?) vulnerability in ")
_WPS_CLASS = re.compile(r"\b(?:before|prior to|through|up to)\s+v?\d[\w.\-]*\s*,?\s*(.*)", re.I | re.S)
_CVE_ID = re.compile(r"CVE-\d{4}-\d+", re.I)
_WP_REF_RE = re.compile(r"wordpress[-_ ]?plugin|wordpress\.org", re.I)
_WP_PLUGIN_WORDS = re.compile(r"(?=.*\bWordPress\b)(?=.*\bplugin\b)", re.I | re.S)


def slug_from_refs(refs: list[str]) -> tuple[str, SoftwareType] | None:
    """First (slug, software_type) found in reference URLs, or None."""
    for url in refs:
        for pattern, sw_type in _REF_PATTERNS:
            m = pattern.search(url)
            if m and m.group(1).lower() not in _NOT_SLUGS and _SLUG_OK.match(m.group(1).lower()):
                return m.group(1).lower(), sw_type
    return None


def version_bounds(desc: str) -> dict[str, str | None] | None:
    """Affected range from an English description, or None if absent/ambiguous."""
    out: dict[str, str | None] = {
        "version_start_incl": None, "version_start_excl": None,
        "version_end_incl": None, "version_end_excl": None,
    }
    m = _RANGE_RE.search(desc)
    if m:
        if m.group(1).lower() != "n/a" and m.group(1) != "0":
            out["version_start_incl"] = m.group(1)
        out["version_end_incl"] = m.group(2)
        return out
    m = _RANGE_EXCL_RE.search(desc)
    if m:
        if m.group(1) != "0":
            out["version_start_incl"] = m.group(1)
        out["version_end_excl"] = m.group(2)
        return out
    incl = {m2.group(1) for r in _END_INCL_RES for m2 in r.finditer(desc)}
    excl = {m2.group(1) for r in _END_EXCL_RES for m2 in r.finditer(desc)}
    if len(incl) + len(excl) != 1:  # none, or several ranges: too risky to guess
        return None
    if incl:
        out["version_end_incl"] = next(iter(incl))
    else:
        out["version_end_excl"] = next(iter(excl))
    return out


# --------------------------------------------------------------------------
# Ranges (PEP 440 ordering via packaging.Version, like the consumer)
# --------------------------------------------------------------------------


class _R(NamedTuple):
    si: str | None = None
    se: str | None = None
    ei: str | None = None
    ee: str | None = None


def column_problem(row: Mapping[str, object]) -> str | None:
    """First field of a record that is not a string within the consumer's column length, else None."""
    for key, cap in COLUMN_MAX.items():
        v = row.get(key)
        if v is not None and (not isinstance(v, str) or len(v) > cap):
            return f"{key} is not a string of at most {cap} characters"
    return None


def _http(url: str) -> bool:
    return url.lower().startswith(("http://", "https://"))


_IMPLICIT_POST: Final = re.compile(r"-\d+$")


def _parses(v: str) -> bool:
    if len(v) > COLUMN_MAX["version_end_excl"]:
        return False
    if _IMPLICIT_POST.search(v):
        return False  # "4.1-38" is PEP 440 for 4.1.post38: a mangled range, never a version
    try:
        Version(v)
    except InvalidVersion:
        return False
    return True


def _valid(r: _R) -> bool:
    return all(b is None or _parses(b) for b in r)


def _lo(r: _R) -> tuple[Version, int, str] | None:
    if r.si:
        return Version(r.si), 0, r.si
    if r.se:
        return Version(r.se), 1, r.se
    return None


def _hi(r: _R) -> tuple[Version, int, str] | None:
    if r.ei:
        return Version(r.ei), 1, r.ei
    if r.ee:
        return Version(r.ee), 0, r.ee
    return None


def _hull(rs: list[_R]) -> _R:
    """Widest range: lowest start, highest end; unbounded wins; inclusive beats exclusive on a tie."""
    los = [_lo(r) for r in rs]
    his = [_hi(r) for r in rs]
    si = se = ei = ee = None
    lo_known = [x for x in los if x is not None]
    if len(lo_known) == len(los):
        v = min(lo_known)
        si, se = (v[2], None) if v[1] == 0 else (None, v[2])
    hi_known = [x for x in his if x is not None]
    if len(hi_known) == len(his):
        v = max(hi_known)
        ei, ee = (v[2], None) if v[1] == 1 else (None, v[2])
    return _R(si, se, ei, ee)


_OP_RE = re.compile(r"(<=|>=|<|>)\s*([^\s,;]+)")
_NO_VERSION: Final = frozenset({"", "0", "n/a", "*", "unspecified", "unknown"})


def _spec_range(v: VersionSpec) -> _R | None:
    """Range of one structured version entry; operators inside strings win over the field name."""
    si = se = ei = ee = None
    ops = _OP_RE.findall(v.version)
    for op, val in ops:
        if op == ">=":
            si = val
        elif op == ">":
            se = val
        elif op == "<=":
            ei = val
        else:
            ee = val
    for field_op, raw in (("<", v.less_than), ("<=", v.less_than_or_equal)):
        if raw is None:
            continue
        m = _OP_RE.search(raw)
        op, val = (m.group(1), m.group(2)) if m else (field_op, raw.strip())
        if val.lower() in _NO_VERSION:  # "*" = unbounded
            continue
        if op == "<=":
            ei = val
        elif op == "<":
            ee = val
    if not ops:
        plain = v.version.strip()
        if plain.lower() not in _NO_VERSION:
            if v.less_than or v.less_than_or_equal:
                si = plain
            elif ei is None and ee is None:
                ei = plain  # exact single version
    r = _R(si, se, ei, ee)
    return None if r == _R() else r


def _affected_ranges(entries: list[Affected]) -> tuple[list[_R], bool]:
    """Structured ranges (status affected) of the entries, preferring the CNA over ADP; flag = saw a bad bound."""
    group = [a for a in entries if not a.source.lower().startswith("adp")] or entries
    out: list[_R] = []
    bad = False
    for a in group:
        fixes = [Version(x.version.strip()) for x in a.versions
                 if x.status == "unaffected" and _parses(x.version.strip())]
        for spec in a.versions:
            if spec.status != "affected":
                continue
            r = _spec_range(spec)
            if r is None:
                continue
            if r.ei is None and r.ee is None and fixes and (r.si is None or _parses(r.si)):
                above = [f for f in fixes if r.si is None or f > Version(r.si)]
                if above:
                    r = r._replace(ee=str(min(above)))  # changes[].at / unaffected entry = first fixed version
            if _valid(r):
                out.append(r)
            else:
                bad = True
    return out, bad


def _desc_range(desc: str) -> _R | None:
    b = version_bounds(desc)
    if b is None:
        return None
    return _R(b["version_start_incl"], b["version_start_excl"], b["version_end_incl"], b["version_end_excl"])


_PRO_WORD = re.compile(r"\b(?:Pro|Premium)\b")
_PRO_NAME = re.compile(r"(?:\b(?:Pro|Premium)|\((?:Pro|Premium)\))\s*(?:(?:WordPress\s+)?(?:plugin|theme|add-?on))?\s*$", re.I)
_PRO_SLUG = re.compile(r"pro$|premium$|(?:^|-)(?:pro|premium)(?:-|$)")


def _free_desc_range(desc: str) -> _R | None:
    """Free product's range when the description gives one end bound per edition ("X before 1.3, X Pro before 3.8")."""
    found: dict[int, tuple[int, bool, str]] = {}  # position of the version -> (match start, inclusive, version)
    for incl, rxs in ((True, _END_INCL_RES), (False, _END_EXCL_RES)):
        for rx in rxs:
            for m in rx.finditer(desc):
                found.setdefault(m.start(1), (m.start(), incl, m.group(1)))
    prev, free, pro = 0, [], 0
    for pos in sorted(found):
        start, incl, ver = found[pos]
        if _PRO_WORD.search(desc[prev:start]):
            pro += 1
        else:
            free.append((incl, ver))
        prev = pos + len(ver)
    if len(free) != 1 or not pro:
        return None
    return _R(ei=free[0][1]) if free[0][0] else _R(ee=free[0][1])


def _pro_only(name: str, slug: str) -> bool:
    """The advisory names a Pro/Premium product and the slug is not itself a pro slug: not the free plugin."""
    return bool(_PRO_NAME.search(name.strip())) and not _PRO_SLUG.search(slug)


# --------------------------------------------------------------------------
# Targets
# --------------------------------------------------------------------------


@dataclass(slots=True)
class _Target:
    slug: str
    sw_type: SoftwareType
    conf: float
    vendor: str
    product: str
    ranges: list[_R] = field(default_factory=list)


def _add(targets: dict[str, _Target], t: _Target) -> None:
    """Dedup per slug: the higher confidence supplies provenance, ranges are merged."""
    if t.slug == "wordpress" and t.sw_type != "core":
        return  # a reference/name tier must never merge its ranges into the core target
    old = targets.get(t.slug)
    if old is None:
        targets[t.slug] = t
        return
    if t.conf > old.conf:
        t.ranges = old.ranges + t.ranges
        targets[t.slug] = t
    else:
        old.ranges += t.ranges


def _parse_cpe(cpe: str) -> tuple[str, str, str, str]:
    """(vendor, product, version, target_sw) of a CPE 2.3 URI, or empty strings."""
    parts = cpe.split(":")
    if len(parts) < 13:
        return "", "", "", ""
    return parts[3], parts[4], parts[5], parts[10]


def _cpe_edition(cpe: str) -> str:
    """sw_edition of a CPE 2.3 URI ("lite", "pro", ...), lowercased, or ""."""
    parts = cpe.split(":")
    return parts[9].lower() if len(parts) >= 13 else ""


_PRO_EDITIONS: Final = frozenset({"pro", "premium", "professional", "enterprise", "business", "commercial", "plus"})
_PRERELEASE_RE = re.compile(r":(?:alpha|beta|rc)\d*:", re.I)
_CPE_WP_TARGETS: Final = frozenset({"wordpress", "wordpress_plugin", "wordpress_theme", "*"})


def _canonical(product: str) -> str:
    return re.sub(r"[_\s]+", "-", product.lower()).strip("-")


def _cpe_slug(vendor: str, product: str) -> str:
    """Slug of a CPE product: the audited alias when NVD's spelling is not the wordpress.org slug."""
    return CPE_SLUG_ALIASES.get((vendor.lower(), product.lower()), _canonical(product))


# CNAs spell the core vendor differently: wordpress, "WordPress Foundation" (Wordfence), "WordPress.org", "Automattic" (Patchstack).
_CORE_VENDORS: Final = frozenset({"wordpress", "wordpress foundation", "wordpress.org", "automattic", "n/a"})


def _is_core_affected(a: Affected) -> bool:
    return a.vendor.strip().lower() in _CORE_VENDORS and a.product.strip().lower() == "wordpress"


def _cpe_range(m_start_incl: str | None, m_start_excl: str | None, m_end_incl: str | None,
               m_end_excl: str | None, version: str) -> _R:
    r = _R(m_start_incl, m_start_excl, m_end_incl, m_end_excl)
    if r == _R() and version not in ("", "*", "-"):
        return _R(si=version, ei=version)  # exact version in the criteria
    return r


def _pkg_slugs(cve: Cve) -> list[tuple[str, SoftwareType]]:
    out: list[tuple[str, SoftwareType]] = []
    for a in cve.affected:
        m = _COLLECTION_RE.search(a.collection_url)
        slug = a.package_name.strip()
        if m and _SLUG_OK.match(slug) and (slug, "plugin") not in out and (slug, "theme") not in out:
            out.append((slug, "theme" if m.group(1).lower() == "themes" else "plugin"))
    return out


def _ref_slugs(cve: Cve) -> list[tuple[str, SoftwareType]]:
    out: list[tuple[str, SoftwareType]] = []
    for url in cve.references:
        found = slug_from_refs([url])
        if found and found not in out:
            out.append(found)
    return out


def _desc_name(desc: str) -> tuple[str, SoftwareType] | None:
    for rx in (_WF_NAME, _WPS_NAME):
        m = rx.match(desc)
        if m:
            return m.group(1).strip(), ("theme" if m.group(2) == "theme" else "plugin")
    return None


def _names(cve: Cve) -> list[str]:
    out = [a.product.strip() for a in cve.affected if a.product.strip() and not _is_core_affected(a)]
    dn = _desc_name(cve.description)
    if dn:
        out.append(dn[0])
    return list(dict.fromkeys(out))


def product_names(cve: Cve) -> list[str]:
    """Names the mapper extracted (what premium-unresolved CVEs are searched by, see recover.py)."""
    return _names(cve)


def candidates(cve: Cve) -> tuple[frozenset[str], frozenset[str]]:
    """(slugs, names) the oracle must resolve before map_cve."""
    slugs = {s for s, _ in _pkg_slugs(cve)} | {s for s, _ in _ref_slugs(cve)}
    for m in cve.cpe_matches:
        vendor, product, _, target = _parse_cpe(m.criteria)
        if product and product != "*" and target.lower() in _CPE_WP_TARGETS and product.lower() != "wordpress":
            c = _cpe_slug(vendor, product)
            if _SLUG_OK.match(c):
                slugs.add(c)
    return frozenset(slugs), frozenset(_names(cve) if NAME_TIER_ENABLED else ())


def _resolve_type(path_type: SoftwareType, desc: str, kind: str) -> SoftwareType:
    """URL path type, refined by description wording, overridden by the wp.org oracle."""
    plugin_w, theme_w = bool(_PLUGIN_RE.search(desc)), bool(_THEME_RE.search(desc))
    t = path_type
    if theme_w and not plugin_w:
        t = "theme"
    elif plugin_w and not theme_w:
        t = "plugin"
    if kind == "theme":
        return "theme"
    if kind == "plugin":
        return "plugin"
    return t


def _slug_conf(kind: str) -> float:
    return 0.95 if kind in _CONFIRMED else 0.9


def _build_targets(cve: Cve, oracle: SlugOracle) -> tuple[dict[str, _Target], bool]:
    """Slug/type resolution, first matching tier wins. Returns (targets, wp_signal)."""
    desc = cve.description
    targets: dict[str, _Target] = {}
    wp_signal = False
    cpe_ranges: list[_R] = []  # ranges of CPE products whose slug had to come from a later tier

    # 1/2. CPE: core and plugin/theme products
    for m in cve.cpe_matches:
        if _PRERELEASE_RE.search(m.criteria) or m.criteria.split(":")[2:3] != ["a"]:
            continue  # OS/hardware CPEs (fedora:37, debian:11) are not WordPress components; their "version" is no range
        vendor, product, version, target_sw = _parse_cpe(m.criteria)
        if not product or product == "*":
            continue
        rng = _cpe_range(m.start_incl, m.start_excl, m.end_incl, m.end_excl, version)
        if vendor.lower() == "wordpress" and product.lower() == "wordpress":
            _add(targets, _Target("wordpress", "core", 1.0, vendor, product, [rng]))
            continue
        if target_sw.lower() not in _CPE_WP_TARGETS:
            continue
        wp_signal = wp_signal or target_sw.lower() != "*"
        if (vendor.lower(), product.lower()) in CPE_NOT_THAT_SLUG:
            continue
        if _cpe_edition(m.criteria) in _PRO_EDITIONS:
            continue  # a Pro/Premium edition is another product: its range never applies to the free slug
        canon = _cpe_slug(vendor, product)
        kind = oracle.kind(canon) if _SLUG_OK.match(canon) else "unknown"
        if kind in _CONFIRMED:
            hint: SoftwareType = "theme" if target_sw.lower() == "wordpress_theme" else "plugin"
            _add(targets, _Target(canon, _resolve_type(hint, desc, kind), 1.0, vendor, product, [rng]))
        else:
            cpe_ranges.append(rng)

    # core from the structured block
    if any(_is_core_affected(a) for a in cve.affected):
        _add(targets, _Target("wordpress", "core", 0.95, "nvd-affected", "wordpress"))

    def non_core() -> bool:
        return any(t.sw_type != "core" for t in targets.values())

    # The advisory's own slug (packageName, else reference URLs) beats a lone CPE product that is a DIFFERENT
    # wordpress.org plugin ("seo" is not seo-by-rank-math, "website_builder" is Elementor): ranges stay the CPE's.
    named = _pkg_slugs(cve) or _ref_slugs(cve)
    plugin_targets = [t for t in targets.values() if t.sw_type != "core"]
    if len(plugin_targets) == 1 and named and plugin_targets[0].slug not in {s for s, _ in named}:
        pick = named if len(named) == 1 else [n for n in named if oracle.kind(n[0]) in _CONFIRMED]
        if len(pick) == 1:
            old_t = targets.pop(plugin_targets[0].slug)
            slug, path_type = pick[0]
            kind = oracle.kind(slug)
            _add(targets, _Target(slug, _resolve_type(path_type, desc, kind), _slug_conf(kind),
                                  "nvd-reference", slug, old_t.ranges))

    # 3. packageName under a wordpress.org collection URL
    pkg = _pkg_slugs(cve)
    wp_signal = wp_signal or bool(pkg) or any(_COLLECTION_RE.search(a.collection_url) for a in cve.affected)
    if not non_core():
        for slug, path_type in pkg:
            kind = oracle.kind(slug)
            _add(targets, _Target(slug, _resolve_type(path_type, desc, kind), _slug_conf(kind),
                                  "nvd-affected", slug, list(cpe_ranges)))
    # 4. reference URL slug
    refs = slug_from_refs(list(cve.references))
    wp_signal = wp_signal or refs is not None
    if not non_core() and refs is not None:
        slug, path_type = refs
        kind = oracle.kind(slug)
        _add(targets, _Target(slug, _resolve_type(path_type, desc, kind), _slug_conf(kind),
                              "nvd-reference", slug, list(cpe_ranges)))
    # 5. exact name on wp.org
    if not non_core() and NAME_TIER_ENABLED:
        dn = _desc_name(desc)
        for name in _names(cve):
            slug_n = oracle.by_name(name)
            if slug_n and _SLUG_OK.match(slug_n):
                kind = oracle.kind(slug_n)
                hint = dn[1] if dn and dn[0] == name else "plugin"
                _add(targets, _Target(slug_n, _resolve_type(hint, desc, kind), 0.8, "wporg-name", slug_n, list(cpe_ranges)))
                break
    # core by description wording, last resort and only without plugin/theme wording
    if not targets and _CORE_RE.search(desc) and not (_PLUGIN_RE.search(desc) or _THEME_RE.search(desc)):
        _add(targets, _Target("wordpress", "core", 0.9, "nvd-description", "wordpress"))
    return targets, wp_signal


# --------------------------------------------------------------------------
# Text
# --------------------------------------------------------------------------


def _range_text(r: _R) -> str:
    lo, hi = r.si or r.se, r.ei or r.ee
    if lo and hi:
        return f"{lo} - {hi}"
    if hi:
        return f"{'<=' if r.ei else '<'} {hi}"
    if lo:
        return f"{'>=' if r.si else '>'} {lo}"
    return ""


def _cap(title: str) -> str:
    if len(title) <= 160:
        return title
    cut = title[:157]
    i = cut.rfind(" ")
    if i > 0:
        cut = cut[:i]
    return cut.rstrip(" ,;-") + "..."


def _vuln_class(desc: str) -> str:
    m = _WF_CLASS.search(desc) or _PS_CLASS.match(desc)
    if m:
        return " ".join(m.group(1).split())
    if _WPS_NAME.match(desc):
        m = _WPS_CLASS.search(desc)
        if m:
            return " ".join(m.group(1).split())[:80].strip(" .,;")
    return ""


def _title(name: str, r: _R, desc: str) -> str:
    head = " ".join(f"{name} {_range_text(r)}".split())
    cls = _vuln_class(desc)
    title = f"{head} - {cls}" if cls else head
    return _cap(" ".join(_CVE_ID.sub("", title).split()))


def _remediation(core: bool, name: str, r: _R) -> str:
    if r.ee:
        return f"Update {name} to version {r.ee} or later."
    if r.ei:
        return f"Update {name} to a version newer than {r.ei}."
    return "Update WordPress to the latest version." if core else "Update the plugin/theme to the latest version."


def _target_name(cve: Cve, t: _Target, entries: list[Affected]) -> str:
    if t.sw_type == "core":
        return "WordPress Core"
    for a in entries:
        if a.product.strip():
            return a.product.strip()
    dn = _desc_name(cve.description)
    return dn[0] if dn else t.slug


def _validate(rec: Record) -> bool:
    """Mirror of the consumer's _validate_patch plus the PEP 440 check of _is_affected."""
    return (
        bool(rec["cve_id"]) and bool(rec["slug"]) and rec["severity"] in _SEVERITIES
        and column_problem(rec) is None
        and _valid(_R(rec["version_start_incl"], rec["version_start_excl"],
                      rec["version_end_incl"], rec["version_end_excl"]))
    )


def map_cve(cve: Cve, oracle: SlugOracle) -> MapResult:
    if cve.status == "Rejected":
        return MapResult((), "rejected", False)
    targets, wp_signal = _build_targets(cve, oracle)
    desc_wording = bool(_PLUGIN_RE.search(cve.description) or _THEME_RE.search(cve.description))
    # WordPress-plugin wording outside the strict "X plugin for WordPress" forms: never "not a WP component"
    wp_word = bool(_WP_PLUGIN_WORDS.search(cve.description) or any(_WP_REF_RE.search(u) for u in cve.references))
    wp_component = bool(targets) or wp_signal or desc_wording or wp_word
    if not targets:
        if not wp_component:
            return MapResult((), "not-wp-component", False)
        return MapResult((), "premium-unresolved" if _names(cve) else "no-slug", True)

    desc = " ".join(cve.description.split())[:2000].rstrip(".")
    severity = cve.severity if cve.severity in _SEVERITIES else "MEDIUM"
    records: list[Record] = []
    saw_bad = pro_dropped = False
    others = [a for a in cve.affected if not _is_core_affected(a)]
    for slug in sorted(targets):
        t = targets[slug]
        if t.sw_type == "core":
            entries = [a for a in cve.affected if _is_core_affected(a)]
        else:
            entries = [a for a in others if a.package_name == slug or _canonical(a.product) == slug]
            if not entries and sum(1 for x in targets.values() if x.sw_type != "core") == 1:
                entries = others
        name = _target_name(cve, t, entries)
        if t.sw_type != "core" and _pro_only(name, slug):
            pro_dropped = True
            continue
        ranges = [r for r in t.ranges if _valid(r) and r != _R()]
        saw_bad = saw_bad or any(not _valid(r) for r in t.ranges)
        if not ranges:
            struct, bad = _affected_ranges(entries)
            saw_bad = saw_bad or bad
            ranges = struct
            d = _desc_range(cve.description) if len(targets) == 1 else None
            free = _free_desc_range(cve.description) if d is None and len(targets) == 1 else None
            if free is not None and _valid(free):
                ranges = [free]  # structured data lumps the editions together: the free bound is in the text
            if d is not None and _valid(d):
                # Same end version, only inclusivity differs: the description's "before/<" wording is a fixed
                # version, so the exclusive end wins (else the fixed release is reported vulnerable).
                ranges = [r._replace(ei=None, ee=d.ee) if d.ee and r.ei == d.ee and r.ee is None else r
                          for r in ranges]
                ranges = ranges + [d]  # otherwise structured vs description: the wider one wins in the hull
        ranges = list(dict.fromkeys(ranges))
        if not ranges:
            continue
        final = _hull(ranges)
        conf = round(t.conf - 0.05 if len(ranges) > 1 else t.conf, 2)
        rec: Record = {
            "cve_id": cve.id, "software_type": t.sw_type, "slug": slug,
            "cpe_vendor": t.vendor, "cpe_product": t.product, "match_confidence": conf,
            "version_start_incl": final.si, "version_start_excl": final.se,
            "version_end_incl": final.ei, "version_end_excl": final.ee,
            "cvss_score": cve.cvss_score, "severity": severity,
            "title": _title(name, final, cve.description), "description": desc,
            "remediation": _remediation(t.sw_type == "core", name, final),
            "references": [u for u in cve.references if _http(u)], "has_exploit": cve.in_kev, "kev": cve.in_kev,
            "published_at": cve.published[:10], "exploit_refs": list(cve.exploit_refs),
        }
        if _validate(rec):
            records.append(rec)
        else:
            saw_bad = True  # surfaces as the unmapped reason "bad-version" (counted by the feed summary)
    if not records:
        if pro_dropped:
            return MapResult((), "premium-unresolved", True)
        return MapResult((), "bad-version" if saw_bad else "no-version", True)
    return MapResult(tuple(records), "", True)
