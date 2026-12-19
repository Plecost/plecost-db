"""Shared data contracts of the CVE pipeline (see tools/plans/cve-pipeline-plan.md section 2)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol, TypedDict

SoftwareType = Literal["core", "plugin", "theme"]
SlugKind = Literal["plugin", "theme", "both", "closed", "absent", "unknown"]


class FeedError(Exception):
    """Source, download, checksum, parse or state error: the job must fail."""


class ReleaseError(Exception):
    """Release build, signing or verification error: nothing may be published."""


@dataclass(frozen=True, slots=True)
class FeedMeta:
    sha256: str
    last_modified: datetime  # tz-aware UTC


@dataclass(frozen=True, slots=True)
class VersionSpec:
    version: str                    # raw: "0", "n/a", "1.2", "< 1.8.12", ">= 2.3.7, < 5.8.1"
    less_than: str | None
    less_than_or_equal: str | None
    status: str                     # "affected" | "unaffected" | other


@dataclass(frozen=True, slots=True)
class Affected:
    source: str
    vendor: str
    product: str
    collection_url: str             # "" if absent
    package_name: str               # "" if absent
    default_status: str
    versions: tuple[VersionSpec, ...]


@dataclass(frozen=True, slots=True)
class CpeMatch:
    criteria: str
    start_incl: str | None
    start_excl: str | None
    end_incl: str | None
    end_excl: str | None            # only vulnerable=true matches are kept


@dataclass(frozen=True, slots=True)
class Cve:
    id: str
    source: str                     # sourceIdentifier
    published: str                  # NVD string, UTC, no tz
    last_modified: str
    status: str                     # vulnStatus
    description: str                # first lang=="en", "" if none
    references: tuple[str, ...]
    cvss_score: float | None
    severity: str                   # CRITICAL|HIGH|MEDIUM|LOW (NONE->LOW, missing->MEDIUM)
    affected: tuple[Affected, ...]
    cpe_matches: tuple[CpeMatch, ...]
    in_kev: bool                    # "cisaExploitAdd" present
    exploit_refs: tuple[str, ...] = ()  # references tagged "Exploit": http(s), deduplicated, max 5


class Record(TypedDict):            # == plecost PatchRecord, every key always present
    cve_id: str
    software_type: SoftwareType
    slug: str
    cpe_vendor: str
    cpe_product: str
    match_confidence: float
    version_start_incl: str | None
    version_start_excl: str | None
    version_end_incl: str | None
    version_end_excl: str | None
    cvss_score: float | None
    severity: str
    title: str
    description: str
    remediation: str
    references: list[str]
    has_exploit: bool
    kev: bool
    published_at: str               # YYYY-MM-DD
    exploit_refs: list[str]         # has_exploit stays KEV-only (decision D1)


@dataclass(frozen=True, slots=True)
class MapResult:
    records: tuple[Record, ...]     # empty => unmapped
    reason: str                     # "" when mapped; else one of mapping.UNMAPPED_REASONS
    wp_component: bool


class SlugOracle(Protocol):
    def kind(self, slug: str) -> SlugKind: ...
    def by_name(self, name: str) -> str | None: ...   # exact normalised-name match, else None


@dataclass(frozen=True, slots=True)
class SyncSummary:
    mode: str                       # "modified" | "backfill"
    last_modified: str              # new high-water mark written to state
    counts: dict[str, int]
    budget_cut: bool
    patch_bytes: int


@dataclass(frozen=True, slots=True)
class BuildResult:
    published_today: bool           # True => a patch for today is already in the previous index: nothing written
    patch_bytes: int
    full_bytes: int
    full_records: int
    index_sha256: str
