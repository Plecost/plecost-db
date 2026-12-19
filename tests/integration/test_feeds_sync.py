from __future__ import annotations

import gzip
import hashlib
import json
from datetime import datetime, timezone

import httpx
import pytest
import respx
from typer.testing import CliRunner

from plecost.database.engine import make_engine, make_session_factory
from plecost.database.models import Base, PluginsWordlist
from plecost_db.cli import app
from plecost_db.feeds import FeedError, sync_feeds

BASE = "http://feeds.test/cve/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NOW = datetime.now(timezone.utc)


def _vuln(cve_id, desc, refs, last_mod, status="Deferred", configurations=None):
    cve = {
        "id": cve_id, "published": "2026-12-01T10:00:00.000", "lastModified": last_mod,
        "vulnStatus": status, "descriptions": [{"lang": "en", "value": desc}],
        "references": [{"url": u} for u in refs], "metrics": {},
    }
    if configurations:
        cve["configurations"] = configurations
    return {"cve": cve}


CPE_CONF = [{"nodes": [{"cpeMatch": [{
    "vulnerable": True, "criteria": "cpe:2.3:a:vendor:akismet:*:*:*:*:*:wordpress:*:*",
    "versionEndExcluding": "5.0"}]}]}]

VULNS = [
    _vuln("CVE-2026-0001", "The Foo plugin for WordPress is vulnerable in all versions up to, and including, 1.4.",
          ["https://wordpress.org/plugins/foo/"], "2026-12-18T10:00:00.000"),
    _vuln("CVE-2026-0002", "Akismet issue", ["https://wordpress.org/plugins/akismet/"],
          "2026-12-18T11:00:00.000", status="Analyzed", configurations=CPE_CONF),
    _vuln("CVE-2026-0003", "The Bar plugin for WordPress has XSS, no version given.",
          ["https://wordpress.org/plugins/bar/"], "2026-12-18T12:00:00.000"),
    _vuln("CVE-2026-0004", "Linux kernel bug", [], "2026-12-18T13:00:00.000"),
    _vuln("CVE-2026-0005", "The Old plugin for WordPress up to, and including, 1.0.",
          ["https://wordpress.org/plugins/old/"], "2020-01-01T00:00:00.000"),
]


def _serve(name, vulns, sha_override=None, status=200):
    raw = json.dumps({"vulnerabilities": vulns}).encode()
    sha = sha_override or hashlib.sha256(raw).hexdigest()
    meta = f"lastModifiedDate:{NOW.isoformat()}\nsha256:{sha}\n"
    respx.get(f"{BASE}/{name}.meta").mock(return_value=httpx.Response(200, text=meta))
    respx.get(f"{BASE}/{name}.json.gz").mock(return_value=httpx.Response(status, content=gzip.compress(raw)))
    return sha


@pytest.fixture
async def env(tmp_path):
    respx.get(KEV).mock(return_value=httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}))
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'db.sqlite'}"
    engine = make_engine(db_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with make_session_factory(engine)() as session:
        session.add(PluginsWordlist(slug="akismet"))
        await session.commit()
    await engine.dispose()
    return {
        "db_url": db_url,
        "state": tmp_path / "state" / "sync.json",
        "patch": tmp_path / "patch.json",
        "workdir": tmp_path / "work",
    }


async def _run(env, **kw):
    return await sync_feeds(env["db_url"], env["state"], env["patch"], env["workdir"], BASE, **kw)


@respx.mock
async def test_incremental_end_to_end_two_runs(env):
    env["state"].parent.mkdir()
    env["state"].write_text(json.dumps({"last_modified": "2026-12-15T00:00:00.000"}))
    sha = _serve("nvdcve-2.0-modified", VULNS)

    summary = await _run(env)
    patch = json.loads(env["patch"].read_text())
    by_id = {r["cve_id"]: r for r in patch["upsert"]}
    assert set(by_id) == {"CVE-2026-0001", "CVE-2026-0002"}  # 0003 unmapped, 0004 not WP, 0005 old
    assert by_id["CVE-2026-0001"]["version_end_incl"] == "1.4" and by_id["CVE-2026-0001"]["has_exploit"] is True
    assert by_id["CVE-2026-0002"]["version_end_excl"] == "5.0"  # CPE path still works
    assert summary["unmapped_ids"] == ["CVE-2026-0003"]
    state = json.loads(env["state"].read_text())
    assert state["last_modified"] == "2026-12-18T13:00:00.000" and state["feed_sha256"] == sha

    # second run, same feed sha: nothing new, no download, empty patch is legitimate
    respx.get(f"{BASE}/nvdcve-2.0-modified.json.gz").mock(return_value=httpx.Response(500))
    await _run(env)
    assert json.loads(env["patch"].read_text())["upsert"] == []
    assert json.loads(env["state"].read_text())["last_modified"] == "2026-12-18T13:00:00.000"


@respx.mock
async def test_second_run_only_processes_newer_records(env):
    env["state"].parent.mkdir()
    env["state"].write_text(json.dumps({"last_modified": "2026-12-15T00:00:00.000"}))
    _serve("nvdcve-2.0-modified", VULNS)
    await _run(env)
    newer = VULNS + [_vuln("CVE-2026-0006", "The Baz plugin for WordPress before 2.0.",
                           ["https://wordpress.org/plugins/baz/"], "2026-12-19T01:00:00.000")]
    _serve("nvdcve-2.0-modified", newer)
    await _run(env)
    assert [r["cve_id"] for r in json.loads(env["patch"].read_text())["upsert"]] == ["CVE-2026-0006"]


@respx.mock
async def test_sha_mismatch_fails_and_keeps_state(env):
    env["state"].parent.mkdir()
    original = json.dumps({"last_modified": "2026-12-15T00:00:00.000"})
    env["state"].write_text(original)
    _serve("nvdcve-2.0-modified", VULNS, sha_override="0" * 64)
    with pytest.raises(FeedError, match="sha256"):
        await _run(env)
    assert env["state"].read_text() == original and not env["patch"].exists()


@respx.mock
async def test_download_error_fails(env):
    env["state"].parent.mkdir()
    env["state"].write_text(json.dumps({"last_modified": "2026-12-15T00:00:00.000"}))
    _serve("nvdcve-2.0-modified", VULNS, status=503)
    with pytest.raises(FeedError, match="cannot download"):
        await _run(env)


@respx.mock
async def test_missing_state_and_gap_fail(env):
    _serve("nvdcve-2.0-modified", VULNS)
    with pytest.raises(FeedError, match="backfill"):
        await _run(env)
    env["state"].parent.mkdir()
    env["state"].write_text(json.dumps({"last_modified": "2026-01-01T00:00:00.000"}))
    with pytest.raises(FeedError, match="gap"):
        await _run(env)


@respx.mock
async def test_backfill_window_uses_yearly_feeds(env):
    year = NOW.year
    _serve(f"nvdcve-2.0-{year}", VULNS)
    await _run(env, backfill_since="2026-12-18T10:30:00")
    ids = {r["cve_id"] for r in json.loads(env["patch"].read_text())["upsert"]}
    assert ids == {"CVE-2026-0002"}  # 0001 lastModified 10:00 is before the window; 0003 unmapped
    assert json.loads(env["state"].read_text())["last_modified"] == "2026-12-18T13:00:00.000"


@respx.mock
def test_cli_exit_code_on_failure(env):
    _serve("nvdcve-2.0-modified", VULNS, status=500)
    env["state"].parent.mkdir()
    env["state"].write_text(json.dumps({"last_modified": "2026-12-15T00:00:00.000"}))
    res = CliRunner().invoke(app, [
        "sync-feed", "--db-url", env["db_url"], "--state-file", str(env["state"]),
        "--output-patch", str(env["patch"]), "--feed-base", BASE,
    ])
    assert res.exit_code == 1
