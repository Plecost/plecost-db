"""Mapping audit: stratified seeded sample of a patch with wp.org and advisory links (WP-G).

Not a product command (review 30): run as `python tools/audit_mapping.py ...`.
"""
from __future__ import annotations

from pathlib import Path


def audit(patch: Path, state_dir: Path, sample: int, seed: int, out: Path) -> None:
    raise NotImplementedError
