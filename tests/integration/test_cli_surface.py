import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from plecost_db.cli import app

runner = CliRunner(env={"NO_COLOR": "1", "COLUMNS": "200", "TERM": "dumb"})  # CI terminals inject ANSI and wrap help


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


def test_help_lists_wpvulnerability_commands_and_extra() -> None:
    assert "sync-wpvuln" in runner.invoke(app, ["--help"]).output
    assert "promote-wpvuln" in runner.invoke(app, ["--help"]).output
    assert "--extra" in runner.invoke(app, ["build-release", "--help"]).output
    assert "--allow-bulk-add" in runner.invoke(app, ["build-release", "--help"]).output
    assert "epss" not in runner.invoke(app, ["--help"]).output.lower()


@respx.mock
def test_sync_then_promote_wpvuln_through_the_cli(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    (state / "wporg.json").write_text(
        json.dumps({"schema": 1, "slugs": {"contact-form-7": ["plugin", "2026-12-01"]}, "names": {}}))
    doc = json.loads((Path(__file__).parent.parent / "fixtures" / "wpvuln" / "plugin_contact-form-7.json").read_text())
    respx.get("https://api.test/plugin/contact-form-7/").mock(return_value=httpx.Response(200, json=doc))
    cand = tmp_path / "wpv.json"
    r = runner.invoke(app, ["sync-wpvuln", "--state-dir", str(state), "--output", str(cand), "--api", "https://api.test"])
    assert r.exit_code == 0, r.output
    assert json.loads(cand.read_text())["swept"] == [["plugin", "contact-form-7"]]
    assert not (state / "wpvuln.json").exists()  # sync alone never advances the state
    r = runner.invoke(app, ["promote-wpvuln", "--state-dir", str(state), "--candidate", str(cand)])
    assert r.exit_code == 0, r.output
    assert "plugin:contact-form-7" in json.loads((state / "wpvuln.json").read_text())["slugs"]


def test_sync_wpvuln_fails_on_corrupt_state(tmp_path: Path) -> None:
    (tmp_path / "wpvuln.json").write_text("{nope")
    r = runner.invoke(app, ["sync-wpvuln", "--state-dir", str(tmp_path), "--output", str(tmp_path / "o.json")])
    assert r.exit_code == 1


@respx.mock
def test_sync_wpvuln_full_sweeps_slugs_fetched_yesterday_and_help_lists_it(tmp_path: Path) -> None:
    assert "--full" in runner.invoke(app, ["sync-wpvuln", "--help"]).output
    state = tmp_path / "state"
    state.mkdir()
    (state / "wporg.json").write_text(
        json.dumps({"schema": 1, "slugs": {"contact-form-7": ["plugin", "2026-12-01"]}, "names": {}}))
    yesterday = (datetime.now(timezone.utc).date() - timedelta(days=1)).isoformat()
    (state / "wpvuln.json").write_text(json.dumps({"schema": 1, "slugs": {"plugin:contact-form-7": yesterday}}))
    doc = json.loads((Path(__file__).parent.parent / "fixtures" / "wpvuln" / "plugin_contact-form-7.json").read_text())
    route = respx.get("https://api.test/plugin/contact-form-7/").mock(return_value=httpx.Response(200, json=doc))
    cand = tmp_path / "wpv.json"
    args = ["sync-wpvuln", "--state-dir", str(state), "--output", str(cand), "--api", "https://api.test"]
    assert runner.invoke(app, args).exit_code == 0 and route.call_count == 0  # inside the 7-day window: nothing due
    r = runner.invoke(app, [*args, "--full"])
    assert r.exit_code == 0, r.output
    assert route.call_count == 1 and json.loads(cand.read_text())["swept"] == [["plugin", "contact-form-7"]]
