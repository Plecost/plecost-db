"""Release build, ed25519 index signing and verification (WP-E).

build_release folds today's patch into the previous published full.json and writes the artifacts
(patch, full.json, index.json, checksums, next state) into out_dir. Nothing here talks to a DB.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import re
from collections.abc import Mapping
from datetime import date as date_cls
from datetime import datetime, timezone
from pathlib import Path
from typing import Final

import httpx
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from packaging.version import InvalidVersion, Version
from tenacity import Retrying, retry_if_exception_type, stop_after_attempt, wait_exponential

from plecost_db import wpvuln
from plecost_db.mapping import column_problem
from plecost_db.model import BuildResult, FeedError, ReleaseError

logger = logging.getLogger(__name__)

MiB: Final = 1024 * 1024
SIGNATURE_DOMAIN: Final = b"plecost-index-v1\n"
SIG_FORMAT: Final = "plecost-index-sig/1"
MAX_SIG_FILE_BYTES: Final = 4096
MAX_SIGNATURES: Final = 8
# Download caps for the previous release (index, sig, full) and the reused patch.
CAP_INDEX: Final = 5 * MiB
CAP_SIG: Final = 1 * MiB
CAP_FULL: Final = 150 * MiB
CAP_PATCH: Final = 50 * MiB
# Publication gates (deployed 4.9 clients reject patch > 50 MiB, full > 150 MiB).
MAX_PATCH_BYTES: Final = 45 * MiB
MAX_FULL_BYTES: Final = 140 * MiB
MAX_INDEX_BYTES: Final = 4 * MiB

# Committed by the publish job BEFORE it uploads today's patch: {"date", "sha256"}. Only bytes that match it may be
# reused from the (writable by anyone with release access) release; everything else is regenerated.
PENDING_PATCH: Final = "pending_patch.json"
_DATE_RE: Final = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SHA_RE: Final = re.compile(r"^[0-9a-f]{64}$")
_SEVERITIES: Final = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})
_BOUNDS: Final = ("version_start_incl", "version_start_excl", "version_end_incl", "version_end_excl")

Row = dict[str, object]


class _Transient(Exception):
    """5xx / 429 / network failure: worth retrying."""


# Tests replace this to avoid sleeping.
_RETRY_WAIT = wait_exponential(multiplier=1, max=8)


# --------------------------------------------------------------------------- helpers

def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _compact(obj: object) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _json_object(data: bytes, what: str) -> dict[str, object]:
    try:
        doc: object = json.loads(data)
    except ValueError as exc:
        raise ReleaseError(f"{what} is not valid JSON") from exc
    if not isinstance(doc, dict):
        raise ReleaseError(f"{what} is not a JSON object")
    return doc


def _get(client: httpx.Client, url: str, cap: int, optional: bool = False) -> bytes | None:
    """GET with a byte cap and tenacity retries. 404 -> None when optional, else ReleaseError."""

    def once() -> bytes | None:
        try:
            with client.stream("GET", url) as resp:
                if resp.status_code == 404 and optional:
                    return None
                if resp.status_code == 429 or resp.status_code >= 500:
                    raise _Transient(f"{url}: HTTP {resp.status_code}")
                if resp.status_code != 200:
                    raise ReleaseError(f"{url}: HTTP {resp.status_code}")
                buf = bytearray()
                for chunk in resp.iter_bytes():
                    buf += chunk
                    if len(buf) > cap:
                        raise ReleaseError(f"{url}: larger than {cap} bytes")
                return bytes(buf)
        except httpx.TransportError as exc:
            raise _Transient(f"{url}: {exc}") from exc

    try:
        for attempt in Retrying(
            stop=stop_after_attempt(3), wait=_RETRY_WAIT, retry=retry_if_exception_type(_Transient), reraise=True
        ):
            with attempt:
                return once()
    except _Transient as exc:
        raise ReleaseError(str(exc)) from exc
    raise AssertionError("unreachable")  # pragma: no cover


def load_keys(keys_dir: Path) -> dict[str, bytes]:
    """key_id -> raw public key from keys/index-signing-*.pub (base64 of 32 raw bytes)."""
    keys: dict[str, bytes] = {}
    for f in sorted(keys_dir.glob("index-signing-*.pub")):
        try:
            raw = base64.b64decode(f.read_text().strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ReleaseError(f"{f.name}: not valid base64") from exc
        if len(raw) != 32:
            raise ReleaseError(f"{f.name}: public key must be 32 raw bytes")
        keys[_sha(raw)[:16]] = raw
    return keys


def _verify_signature(index: bytes, sig: bytes, keys: Mapping[str, bytes]) -> None:
    """Strict check of index.json.sig (plan section 2.5): any one valid signature of a known key passes."""
    if len(sig) > MAX_SIG_FILE_BYTES:
        raise ReleaseError("index.json.sig is too large")
    doc = _json_object(sig, "index.json.sig")
    entries = doc.get("signatures")
    if doc.get("format") != SIG_FORMAT or not isinstance(entries, list) or not 1 <= len(entries) <= MAX_SIGNATURES:
        raise ReleaseError("index.json.sig has an unexpected format")
    message = SIGNATURE_DOMAIN + index
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("alg") != "ed25519":
            raise ReleaseError("index.json.sig has a malformed signature entry")
        kid, sig_b64 = entry.get("key_id"), entry.get("sig")
        if not isinstance(kid, str) or not isinstance(sig_b64, str):
            raise ReleaseError("index.json.sig has a malformed signature entry")
        try:
            raw_sig = base64.b64decode(sig_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ReleaseError("index.json.sig: signature is not valid base64") from exc
        if len(raw_sig) != 64:
            raise ReleaseError("index.json.sig: signature must be exactly 64 bytes")
        key = keys.get(kid)
        if key is None:
            continue
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(raw_sig, message)
        except InvalidSignature:
            continue
        return
    raise ReleaseError("index.json signature does not verify against any trusted key")


def _version_ok(value: object) -> bool:
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    try:
        Version(value)
    except InvalidVersion:
        return False
    return True


def _problem(row: Row) -> str | None:
    """Mirror of the consumer's _validate_patch (required keys, slug, severity) plus parseable bounds and lengths."""
    for key in ("cve_id", "software_type", "slug"):
        if key not in row:
            return f"missing {key}"
    if not row["slug"]:
        return "empty slug"
    sev = row.get("severity")
    if sev is not None and sev not in _SEVERITIES:
        return f"invalid severity {sev!r}"
    for key in _BOUNDS:
        if not _version_ok(row.get(key)):
            return f"unparseable {key} {row.get(key)!r}"
    return column_problem(row)  # the consumer's column lengths: PostgreSQL aborts update_db on a longer value


def _rows(patch: dict[str, object], what: str) -> list[Row]:
    raw = patch.get("upsert", [])
    if not isinstance(raw, list) or not all(isinstance(r, dict) for r in raw):
        raise ReleaseError(f"{what}: 'upsert' must be a list of objects")
    return [r for r in raw if isinstance(r, dict)]


def _deletes(patch: dict[str, object], what: str) -> list[str]:
    raw = patch.get("delete", [])
    if not isinstance(raw, list) or not all(isinstance(r, str) for r in raw):
        raise ReleaseError(f"{what}: 'delete' must be a list of strings")
    return [r for r in raw if isinstance(r, str)]


def _fold(table: dict[tuple[str, str], Row], patch: dict[str, object], what: str, strict: bool) -> None:
    """Apply one patch to the materialised table, mirroring the consumer: upsert replaces its
    (cve_id, slug); delete removes every row of that cve_id unless the same patch upserts it.
    strict=False silently drops rows the consumer would reject (legacy dead weight)."""
    upserts = _rows(patch, what)
    upserted_ids = {str(r.get("cve_id")) for r in upserts}
    for cve_id in _deletes(patch, what):
        if cve_id in upserted_ids:
            continue
        for key in [k for k in table if k[0] == cve_id]:
            del table[key]
    dropped = 0
    for row in upserts:
        problem = _problem(row)
        if problem:
            if strict:
                raise ReleaseError(f"{what}: invalid record {row.get('cve_id')}: {problem}")
            dropped += 1
            continue
        table[(str(row["cve_id"]), str(row["slug"]))] = row
    if dropped:
        logger.warning("%s: dropped %d invalid legacy records", what, dropped)


def _materialise(table: dict[tuple[str, str], Row]) -> list[Row]:
    """Final rows: sorted, without rows no scan can report (no bounds) and without confidence 0.5
    (deleted by consumers). Identical result for fresh and incremental clients."""
    return [
        table[k]
        for k in sorted(table)
        if table[k].get("match_confidence") != 0.5 and any(table[k].get(b) for b in _BOUNDS)
    ]


def _as_list(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _recorded_patch_sha(state_dir: Path, today: str) -> str | None:
    """sha256 that the publish job committed (state/pending_patch.json) before uploading today's patch.
    Anything missing or malformed is None: unknown remote bytes are never trusted."""
    f = state_dir / PENDING_PATCH
    if not f.is_file():
        return None
    try:
        doc = _json_object(f.read_bytes(), PENDING_PATCH)
    except ReleaseError:
        return None
    sha = doc.get("sha256")
    return sha if doc.get("date") == today and isinstance(sha, str) and _SHA_RE.match(sha) else None


def _state(state_dir: Path) -> dict[str, object]:
    f = state_dir / "sync.json"
    if not f.is_file():
        raise ReleaseError(f"{f} not found")
    return _json_object(f.read_bytes(), str(f))


# --------------------------------------------------------------------------- build

def _previous_release(
    client: httpx.Client, previous_base: str, state: dict[str, object], keys: Mapping[str, bytes]
) -> tuple[dict[str, object], dict[str, object]]:
    """(previous index, previous full), both verified. A missing release is the empty bootstrap."""
    base = previous_base.rstrip("/")
    index_bytes = _get(client, f"{base}/index.json", CAP_INDEX, optional=True)
    if index_bytes is None:
        if state.get("release_schema") is not None:
            raise ReleaseError("previous index.json is missing but a signed release was already published")
        return {"patches": []}, {"upsert": [], "delete": []}
    index = _json_object(index_bytes, "previous index.json")
    schema = index.get("schema")
    if schema == 2:
        sig = _get(client, f"{base}/index.json.sig", CAP_SIG, optional=True)
        if sig is None:
            raise ReleaseError("previous index.json.sig is missing")
        _verify_signature(index_bytes, sig, keys)
        full_info = index.get("full")
        expected = full_info.get("sha256") if isinstance(full_info, dict) else None
    elif schema is None:
        if state.get("release_schema") is not None:
            raise ReleaseError("previous index is unsigned legacy but release_schema is set (downgrade?)")
        ck = _get(client, f"{base}/full.checksum", 1 * MiB)
        expected = ck.decode().split()[0] if ck else None
    else:
        raise ReleaseError(f"previous index has unsupported schema {schema!r}")
    if not isinstance(expected, str) or not _SHA_RE.match(expected):
        raise ReleaseError("previous full sha256 is missing or malformed")
    full_bytes = _get(client, f"{base}/full.json", CAP_FULL)
    if full_bytes is None or _sha(full_bytes) != expected:
        raise ReleaseError("previous full.json does not match its published sha256")
    return index, _json_object(full_bytes, "previous full.json")


def _patch_date(patch: dict[str, object]) -> str:
    d = patch.get("date")
    if not isinstance(d, str) or not _DATE_RE.match(d):
        raise ReleaseError("patch has no valid 'date'")
    try:
        date_cls.fromisoformat(d)
    except ValueError as exc:
        raise ReleaseError("patch has no valid 'date'") from exc
    return d


def build_release(
    patch: Path,
    state_dir: Path,
    out_dir: Path,
    base_url: str,
    keys_dir: Path,
    previous_base: str,
    mark_signed: bool,
    now: datetime | None = None,
    extra: Path | None = None,
    allow_bulk_add: bool = False,
) -> BuildResult:
    local_bytes = patch.read_bytes()
    today = _patch_date(_json_object(local_bytes, str(patch)))
    state = _state(state_dir)
    base = base_url.rstrip("/")
    patch_name = f"patch-{today}.json"

    with httpx.Client(follow_redirects=True, timeout=60) as client:
        index, prev_full = _previous_release(client, previous_base, state, load_keys(keys_dir))
        prev_entries = index.get("patches")
        if not isinstance(prev_entries, list):
            raise ReleaseError("previous index has no 'patches' list")
        entries = [e for e in prev_entries if isinstance(e, dict)]
        if index.get("schema") is None:
            # First signed release over the legacy unsigned one: a legacy patch of today never blocks it,
            # its entry is replaced (and the asset clobbered on upload) by the signed patch.
            entries = [e for e in entries if e.get("date") != today]
        elif any(e.get("date") == today for e in entries):
            return BuildResult(True, 0, 0, 0, "")
        # Upload 1 ok but upload 2 failed earlier: a patch-TODAY asset exists unlisted. Reuse its bytes (never
        # re-sync) ONLY when they hash to the sha the publish job committed before uploading them: an unlisted
        # asset can be planted by anyone with release write access, and signing it would sign their data.
        reused = _get(client, f"{previous_base.rstrip('/')}/{patch_name}", CAP_PATCH, optional=True)
    if reused is not None and _sha(reused) != _recorded_patch_sha(state_dir, today):
        logger.warning("unlisted %s does not match the recorded sha256: ignored, using the freshly built patch", patch_name)
        reused = None
    patch_bytes = reused if reused is not None else local_bytes
    if reused is not None:
        logger.warning("reusing the already uploaded %s", patch_name)
    patch_doc = _json_object(patch_bytes, patch_name)
    if _patch_date(patch_doc) != today:
        raise ReleaseError(f"{patch_name}: date does not match its name")

    table: dict[tuple[str, str], Row] = {}
    _fold(table, prev_full, "previous full.json", strict=False)  # legacy concatenation is one big patch
    if extra is not None and reused is None:  # a reused patch is already final: never merged twice
        try:
            patch_doc, counts = wpvuln.merge(
                table, patch_doc, _json_object(extra.read_bytes(), str(extra)),
                [i for i in _as_list(state.get("rejected")) if isinstance(i, str)], allow_bulk_add,
            )
        except FeedError as exc:
            raise ReleaseError(str(exc)) from exc
        logger.warning("wpvulnerability merge: %s", counts)
        patch_bytes = _compact(patch_doc)  # hashed below, so index.json covers the merged bytes
    _fold(table, patch_doc, patch_name, strict=True)
    rows = _materialise(table)
    full_bytes = _compact({"source": "nvd-feed", "date": today, "upsert": rows, "delete": []})

    entries.append({"date": today, "url": f"{base}/{patch_name}", "sha256": _sha(patch_bytes)})
    run = state.get("run")
    mode = run.get("mode") if isinstance(run, dict) else None
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    index_doc = {
        "schema": 2,
        "generated_at": stamp,
        "sync_state": {"last_modified": state.get("last_modified"), "mode": mode or "modified"},
        "full": {"url": f"{base}/full.json", "sha256": _sha(full_bytes), "date": today, "records": len(rows)},
        "patches": sorted({str(e["date"]): e for e in entries}.values(), key=lambda e: str(e["date"])),
    }
    index_bytes = _compact(index_doc)

    for name, data, limit in (
        (patch_name, patch_bytes, MAX_PATCH_BYTES),
        ("full.json", full_bytes, MAX_FULL_BYTES),
        ("index.json", index_bytes, MAX_INDEX_BYTES),
    ):
        if len(data) > limit:
            raise ReleaseError(f"{name} is {len(data)} bytes, over the {limit} byte gate")

    next_state = dict(state)
    if mark_signed:
        next_state["release_schema"] = 2
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / patch_name).write_bytes(patch_bytes)
    (out_dir / "full.json").write_bytes(full_bytes)
    (out_dir / "index.json").write_bytes(index_bytes)
    (out_dir / "full.checksum").write_text(_sha(full_bytes) + "\n")
    (out_dir / "index.checksum").write_text(_sha(index_bytes) + "\n")
    # Next state: the current state file, never advanced beyond what sync-feed already wrote there. When the
    # patch was reused (no sync run) last_modified cannot be derived from the patch, so it is kept as is.
    # The workflow copies it into state/ only after both uploads succeeded.
    (out_dir / "sync.json").write_bytes(_compact(next_state) + b"\n")
    return BuildResult(False, len(patch_bytes), len(full_bytes), len(rows), _sha(index_bytes))


# --------------------------------------------------------------------------- sign / verify

def sign_index(index: Path, key_pem: bytes) -> Path:
    try:
        key = serialization.load_pem_private_key(key_pem, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise ReleaseError("signing key is not a valid unencrypted PEM") from None  # never echo key material
    if not isinstance(key, Ed25519PrivateKey):
        raise ReleaseError("signing key is not an ed25519 key")
    raw_pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    sig = key.sign(SIGNATURE_DOMAIN + index.read_bytes())
    doc = {
        "format": SIG_FORMAT,
        "signatures": [
            {"alg": "ed25519", "key_id": _sha(raw_pub)[:16], "sig": base64.b64encode(sig).decode("ascii")}
        ],
    }
    out = index.with_name("index.json.sig")
    out.write_bytes(_compact(doc))
    return out


def _checked_rows(path: Path, expect_sha: str, what: str) -> dict[str, object]:
    data = path.read_bytes()
    if _sha(data) != expect_sha:
        raise ReleaseError(f"{what}: sha256 does not match the index")
    doc = _json_object(data, what)
    for row in _rows(doc, what):
        problem = _problem(row)
        if problem:
            raise ReleaseError(f"{what}: invalid record {row.get('cve_id')}: {problem}")
    return doc


def verify_release(out_dir: Path, keys: Mapping[str, bytes]) -> None:
    index_bytes = (out_dir / "index.json").read_bytes()
    sig_file = out_dir / "index.json.sig"
    if not sig_file.is_file():
        raise ReleaseError("index.json.sig is missing")
    _verify_signature(index_bytes, sig_file.read_bytes(), keys)
    if (out_dir / "index.checksum").read_text().split()[:1] != [_sha(index_bytes)]:
        raise ReleaseError("index.checksum does not match index.json")
    index = _json_object(index_bytes, "index.json")
    full = index.get("full")
    if index.get("schema") != 2 or not isinstance(full, dict):
        raise ReleaseError("index.json is not a schema 2 index")
    full_sha = str(full.get("sha256"))
    if (out_dir / "full.checksum").read_text().split()[:1] != [full_sha]:
        raise ReleaseError("full.checksum does not match the index")
    full_doc = _checked_rows(out_dir / "full.json", full_sha, "full.json")
    if full_doc.get("date") != full.get("date") or len(_rows(full_doc, "full.json")) != full.get("records"):
        raise ReleaseError("full.json date/records do not match the index")
    patches = index.get("patches")
    if not isinstance(patches, list) or not patches:
        raise ReleaseError("index.json lists no patches")
    newest = max(str(p.get("date")) for p in patches if isinstance(p, dict))
    if newest != full.get("date"):
        raise ReleaseError("the newest patch date differs from full.date")
    for entry in patches:  # only today's patch is built here; older ones live in the published release
        if not isinstance(entry, dict):
            raise ReleaseError("index.json has a malformed patch entry")
        f = out_dir / f"patch-{entry.get('date')}.json"
        if not f.is_file():
            if entry.get("date") == newest:
                raise ReleaseError(f"{f.name} is missing")
            continue
        doc = _checked_rows(f, str(entry.get("sha256")), f.name)
        if doc.get("date") != entry.get("date"):
            raise ReleaseError(f"{f.name}: date does not match the index entry")
