"""Release build, ed25519 index signing and verification (WP-E)."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from plecost_db.model import BuildResult


def build_release(
    patch: Path,
    state_dir: Path,
    out_dir: Path,
    base_url: str,
    keys_dir: Path,
    previous_base: str,
    mark_signed: bool,
) -> BuildResult:
    raise NotImplementedError


def sign_index(index: Path, key_pem: bytes) -> Path:
    raise NotImplementedError


def verify_release(out_dir: Path, keys: Mapping[str, bytes]) -> None:
    raise NotImplementedError
