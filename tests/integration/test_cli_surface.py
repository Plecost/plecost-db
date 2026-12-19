from pathlib import Path

import pytest
from typer.testing import CliRunner

from plecost_db.cli import app

runner = CliRunner()


def test_help_lists_final_commands() -> None:
    out = runner.invoke(app, ["--help"]).output
    for cmd in ("sync-feed", "build-release", "sign-index", "verify-release"):
        assert cmd in out
    assert "build-db" not in out and "sync-db" not in out and "audit" not in out


def test_sign_index_fails_without_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PLECOST_DB_SIGNING_KEY", "")
    index = tmp_path / "index.json"
    index.write_text("{}")
    assert runner.invoke(app, ["sign-index", "--index", str(index)]).exit_code == 1


def test_sync_feed_rejects_bad_since(tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["sync-feed", "--output-patch", str(tmp_path / "p.json"), "--backfill-since", "$(rm -rf x)"]
    )
    assert result.exit_code == 2
