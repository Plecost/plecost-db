"""Shared helpers for the release tests: test key from the shared vector, fixture records, respx serving."""
from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import httpx
import respx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from plecost_db import release
from plecost_db.model import BuildResult

BASE = "https://github.com/Plecost/plecost-db/releases/download/db-patches"
VECTOR = json.loads((Path(__file__).parent / "fixtures" / "signing_vector.json").read_text())
TEST_KEY_ID: str = VECTOR["key_id"]
TEST_PUB_B64: str = VECTOR["public_key_b64"]
PRIVATE = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(VECTOR["seed_hex"]))
PEM = PRIVATE.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
)
NOW = datetime(2026, 12, 20, 3, 17, 41, tzinfo=timezone.utc)


def rec(cve: str, slug: str = "akismet", end_excl: str | None = "2.0", **extra: object) -> dict[str, object]:
    row: dict[str, object] = {
        "cve_id": cve, "software_type": "plugin", "slug": slug, "cpe_vendor": "nvd-affected",
        "cpe_product": slug, "match_confidence": 0.95, "version_start_incl": None,
        "version_start_excl": None, "version_end_incl": None, "version_end_excl": end_excl,
        "cvss_score": 7.5, "severity": "HIGH", "title": f"{slug} - XSS", "description": "d",
        "remediation": "r", "references": [], "has_exploit": False, "kev": False,
        "published_at": "2026-12-01",
    }
    row.update(extra)
    return row


def write_patch(path: Path, date: str, upsert: list[dict[str, object]], delete: list[str] | None = None) -> Path:
    path.write_bytes(
        json.dumps({"date": date, "source": "nvd-feed", "upsert": upsert, "delete": delete or []},
                   separators=(",", ":")).encode()
    )
    return path


def write_keys(keys_dir: Path) -> Path:
    keys_dir.mkdir(exist_ok=True)
    (keys_dir / f"index-signing-{TEST_KEY_ID}.pub").write_text(TEST_PUB_B64 + "\n")
    return keys_dir


def write_state(state_dir: Path, **extra: object) -> Path:
    state_dir.mkdir(exist_ok=True)
    doc = {"schema": 2, "last_modified": "2026-12-19T11:58:02.113", "modified_feed_sha256": None, **extra}
    (state_dir / "sync.json").write_text(json.dumps(doc))
    return state_dir


def write_pending(state_dir: Path, date: str, patch_bytes: bytes) -> None:
    """What the publish job commits before uploading the patch (state/pending_patch.json)."""
    state_dir.mkdir(exist_ok=True)
    (state_dir / "pending_patch.json").write_text(
        json.dumps({"date": date, "sha256": hashlib.sha256(patch_bytes).hexdigest()}))


def build(patch: Path, root: Path, previous_base: str = BASE, mark_signed: bool = False,
          sign: bool = True) -> BuildResult:
    """build_release into root/out (signed with the test key unless sign=False)."""
    out = root / "out"
    result = release.build_release(patch, write_state(root / "state") if not (root / "state").exists()
                                   else root / "state", out, BASE, write_keys(root / "keys"),
                                   previous_base, mark_signed, NOW)
    if sign and not result.published_today:
        release.sign_index(out / "index.json", PEM)
    return result


def serve(router: respx.MockRouter, out: Path, base: str = BASE) -> None:
    """Serve every artifact of a built release at its public URL."""
    for f in out.iterdir():
        if f.is_file():
            router.get(f"{base}/{f.name}").mock(return_value=httpx.Response(200, content=f.read_bytes()))


def pub_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()
