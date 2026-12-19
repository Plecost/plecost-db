"""Producer -> consumer: a release built by plecost-db's CLI is applied by the real plecost update_db.

The release is served by respx at the real GitHub URLs. plecost must be installed (CI installs it): a missing
plecost FAILS the module, it is never skipped. Env-gated extras: PLECOST_E2E_RELEASE_DIR (real artifacts),
PLECOST_E2E_LEGACY=1 (plecost==4.8.0 from PyPI in a throwaway venv, needs network and uv).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from plecost.database import downloader, signing  # ImportError here = plecost not installed = red
from plecost.database.update import update_db
from plecost.exceptions import DatabaseUpdateError
from plecost_db.cli import app
from tests.release_support import BASE, PEM, TEST_KEY_ID, TEST_PUB_B64, rec, serve, write_keys, write_patch, write_state

KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ROWS_SQL = (
    "select cve_id, slug, version_end_excl from normalized_vulns "
    "where version_end_excl is not null or version_start_incl is not null order by 1, 2"
)
FINAL = [("CVE-1", "a", "3.0"), ("CVE-3", "c", "2.0"), ("CVE-4", "d", "2.0")]
DAY1 = [rec("CVE-1", "a", end_excl="1.0"), rec("CVE-2", "b"), rec("CVE-3", "c")]
DAY2 = [rec("CVE-1", "a", end_excl="3.0"), rec("CVE-4", "d")]


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def make_release(tmp: Path, name: str, date: str, upsert: list[dict[str, object]], delete: list[str],
                 previous: Path | None, extra: list[dict[str, object]] | None = None) -> Path:
    """build-release, sign-index and verify-release through the Typer CLI; returns the out dir."""
    root = tmp / name
    root.mkdir()
    patch = write_patch(root / "p.json", date, upsert, delete)
    write_state(root / "state")
    write_keys(root / "keys")
    out = root / "out"
    extra_args: list[str] = []
    if extra is not None:
        cand = root / "wpvuln.json"
        cand.write_text(json.dumps({"date": date, "source": "wpvulnerability", "upsert": extra,
                                    "swept": sorted({("plugin", str(r["slug"])) for r in extra})}))
        extra_args = ["--extra", str(cand)]
    runner = CliRunner()
    with respx.mock(assert_all_called=False) as router:
        if previous is None:
            router.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
        else:
            serve(router, previous)
        router.get(url__regex=r".*/patch-[0-9-]+\.json$").mock(return_value=httpx.Response(404))
        r = runner.invoke(app, ["build-release", "--patch", str(patch), "--state-dir", str(root / "state"),
                                "--out-dir", str(out), "--base-url", BASE, "--keys-dir", str(root / "keys"),
                                "--mark-signed", *extra_args])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["sign-index", "--index", str(out / "index.json")], env={"PLECOST_DB_SIGNING_KEY": PEM.decode()})
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["verify-release", "--out-dir", str(out)], env={"PLECOST_DB_VERIFY_KEY": TEST_PUB_B64})
    assert r.exit_code == 0, r.output
    assert json.loads((out / "sync.json").read_text())["release_schema"] == 2
    return out


@pytest.fixture(scope="module")
def releases(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    tmp = tmp_path_factory.mktemp("rel")
    d1 = make_release(tmp, "d1", "2026-12-18", DAY1, [], None)
    d2 = make_release(tmp, "d2", "2026-12-19", DAY2, ["CVE-2"], d1)
    return {"d1": d1, "d2": d2}


@pytest.fixture(autouse=True)
def _trust_test_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(signing, "TRUSTED_INDEX_KEYS", {TEST_KEY_ID: signing.base64.b64decode(TEST_PUB_B64)})
    monkeypatch.setattr(downloader, "REFETCH_DELAY", 0.0)


def _mock(router: respx.MockRouter, out: Path, drop: tuple[str, ...] = ()) -> None:
    for f in out.iterdir():
        if f.is_file() and f.name not in drop and f.name != "sync.json":
            router.get(f"{BASE}/{f.name}").mock(return_value=httpx.Response(200, content=f.read_bytes()))
    router.get(downloader.WP_VERSION_CHECK_URL).mock(
        return_value=httpx.Response(200, json={"offers": [{"version": "7.2"}]}))
    router.get(KEV).mock(return_value=httpx.Response(200, json={"vulnerabilities": []}))
    router.route(url__regex=r".*").mock(return_value=httpx.Response(404))


def _rows(db: Path) -> list[tuple[str, str, str]]:
    with sqlite3.connect(db) as con:
        return [tuple(r) for r in con.execute(ROWS_SQL).fetchall()]  # type: ignore[misc]


def _url(db: Path) -> str:
    return f"sqlite+aiosqlite:///{db}"


async def test_fresh_install_loads_full_and_skips_patches_already_in_it(
    releases: dict[str, Path], tmp_path: Path
) -> None:
    with respx.mock(assert_all_called=False) as router:
        _mock(router, releases["d2"])
        res = await update_db(_url(tmp_path / "f.db"))
        patch_calls = [c for c in router.calls if "/patch-" in str(c.request.url)]
    assert res.full_loaded and res.patches_applied == 0 and patch_calls == []
    assert res.last_patch_date == "2026-12-19"
    assert _rows(tmp_path / "f.db") == FINAL


async def test_incremental_applies_only_the_new_patch_and_matches_fresh(
    releases: dict[str, Path], tmp_path: Path
) -> None:
    db = tmp_path / "i.db"
    with respx.mock(assert_all_called=False) as router:
        _mock(router, releases["d1"])
        first = await update_db(_url(db))
    assert first.last_patch_date == "2026-12-18" and first.patches_applied == 0
    with respx.mock(assert_all_called=False) as router:
        _mock(router, releases["d2"])
        second = await update_db(_url(db))
        fetched = [str(c.request.url) for c in router.calls if "/patch-" in str(c.request.url)]
    assert not second.full_loaded and second.patches_applied == 1
    assert fetched == [f"{BASE}/patch-2026-12-19.json"]  # day 1 is not re-applied
    assert second.last_patch_date == "2026-12-19"
    assert _rows(db) == FINAL


async def test_tampered_index_is_refused(releases: dict[str, Path], tmp_path: Path) -> None:
    out = tmp_path / "t"
    shutil.copytree(releases["d2"], out)
    evil = (out / "index.json").read_bytes().replace(b"2026-12-19", b"2026-12-29", 1)
    (out / "index.json").write_bytes(evil)
    (out / "index.checksum").write_text(_sha(evil) + "\n")  # only the signature can catch it
    with respx.mock(assert_all_called=False) as router:
        _mock(router, out)
        with pytest.raises(DatabaseUpdateError):
            await update_db(_url(tmp_path / "t.db"))


async def test_missing_signature_fails_unless_unsigned_allowed(releases: dict[str, Path], tmp_path: Path) -> None:
    with respx.mock(assert_all_called=False) as router:
        _mock(router, releases["d2"], drop=("index.json.sig",))
        with pytest.raises(DatabaseUpdateError):
            await update_db(_url(tmp_path / "s1.db"))
        await update_db(_url(tmp_path / "s2.db"), allow_unsigned=True)
    assert _rows(tmp_path / "s2.db") == FINAL


@pytest.mark.skipif(not os.environ.get("PLECOST_E2E_RELEASE_DIR"), reason="PLECOST_E2E_RELEASE_DIR not set")
async def test_real_release_artifacts(tmp_path: Path) -> None:
    out = Path(os.environ["PLECOST_E2E_RELEASE_DIR"])
    index = json.loads((out / "index.json").read_text())
    with respx.mock(assert_all_called=False) as router:
        _mock(router, out)
        res = await update_db(_url(tmp_path / "r.db"))
    assert res.full_loaded and res.last_patch_date == index["full"]["date"]
    assert len(_rows(tmp_path / "r.db")) <= index["full"]["records"]


# ---- WPVulnerability rows + exploit_refs through the real consumer --------------------------

WPV_ID = "WPV-0123456789abcdef0123"
EXPLOIT = ["https://www.exploit-db.com/exploits/1"]
WPV_EXTRA = [
    rec("CVE-1", "a", cpe_vendor="wpvulnerability", match_confidence=0.9, exploit_refs=[]),  # NVD wins
    rec("CVE-8", "w", end_excl="4.0", cpe_vendor="wpvulnerability", match_confidence=0.9, exploit_refs=[]),
    rec(WPV_ID, "w", end_excl="5.0", cpe_vendor="wpvulnerability", match_confidence=0.9, exploit_refs=[]),
]
DAY2_EXPLOIT = [rec("CVE-1", "a", end_excl="3.0"), rec("CVE-4", "d", exploit_refs=EXPLOIT)]
WPV_FINAL = [*FINAL, ("CVE-8", "w", "4.0"), (WPV_ID, "w", "5.0")]


@pytest.fixture(scope="module")
def wpv_release(tmp_path_factory: pytest.TempPathFactory) -> Path:
    tmp = tmp_path_factory.mktemp("wpvrel")
    d1 = make_release(tmp, "d1", "2026-12-18", DAY1, [], None)
    return make_release(tmp, "d2", "2026-12-19", DAY2_EXPLOIT, ["CVE-2"], d1, extra=WPV_EXTRA)


async def test_current_plecost_applies_wpvulnerability_rows_and_exploit_refs(
    wpv_release: Path, tmp_path: Path
) -> None:
    db = tmp_path / "w.db"
    with respx.mock(assert_all_called=False) as router:
        _mock(router, wpv_release)
        await update_db(_url(db))
    assert _rows(db) == WPV_FINAL
    with sqlite3.connect(db) as con:
        got = dict(con.execute("select cve_id, exploit_refs_json from normalized_vulns").fetchall())
        vendor = con.execute("select cpe_vendor from normalized_vulns where cve_id='CVE-1'").fetchone()[0]
    assert json.loads(got["CVE-4"]) == EXPLOIT and json.loads(got[WPV_ID]) == []
    assert vendor == "nvd-affected"


# ---- plecost 4.8.0 (what users run today) ----------------------------------------------------

def _legacy_release(tmp: Path) -> Path:
    """A release as the old pipeline published it: concatenated full without date, unsigned index, one patch."""
    d = tmp / "legacy"
    d.mkdir()
    full = json.dumps({"upsert": DAY1 + [rec("CVE-5", "e"), rec("CVE-1", "a", end_excl="1.0"), rec("CVE-9", "nobounds", end_excl=None)],
                       "delete": []}).encode()
    (d / "full.json").write_bytes(full)
    (d / "full.checksum").write_text(_sha(full) + "\n")
    patch = write_patch(d / "patch-2026-12-17.json", "2026-12-17", [rec("CVE-5", "e")]).read_bytes()
    index = json.dumps({"generated_at": "2026-12-17T03:00:00+00:00", "patches": [
        {"date": "2026-12-17", "url": f"{BASE}/patch-2026-12-17.json", "sha256": _sha(patch)}]}).encode()
    (d / "index.json").write_bytes(index)
    (d / "index.checksum").write_text(_sha(index) + "\n")
    return d


@pytest.fixture
def legacy_venv() -> Iterator[Path]:
    if not os.environ.get("PLECOST_E2E_LEGACY"):
        pytest.skip("PLECOST_E2E_LEGACY not set (needs network and uv)")
    with tempfile.TemporaryDirectory(prefix="plecost48-") as d:  # deleted on exit
        venv = Path(d) / "venv"
        subprocess.run(["uv", "venv", "--python", "3.12", "-q", str(venv)], check=True)
        subprocess.run(["uv", "pip", "install", "-q", "--python", str(venv / "bin" / "python"),
                        "plecost==4.8.0", "respx"], check=True)
        yield venv / "bin" / "python"


def _legacy_rows(python: Path, artifacts: Path, db: Path) -> list[list[str]]:
    script = Path(__file__).resolve().parents[1] / "legacy_client_script.py"
    run = subprocess.run([str(python), "-I", str(script), str(artifacts), str(db)],
                         capture_output=True, text=True, check=False, cwd=db.parent)
    assert run.returncode == 0, run.stdout + run.stderr
    line = next(ln for ln in run.stdout.splitlines() if ln.startswith("ROWS="))
    return json.loads(line[5:])  # type: ignore[no-any-return]


def test_plecost_4_8_0_fresh_and_incremental_from_legacy_full(tmp_path: Path, legacy_venv: Path) -> None:
    legacy = _legacy_release(tmp_path)
    new = make_release(tmp_path, "new", "2026-12-19", DAY2, ["CVE-2"], legacy)
    expected = [list(r) for r in FINAL] + [["CVE-5", "e", "2.0"]]
    expected.sort()
    # incremental: DB built from the legacy full + legacy patch, then updated to the signed release
    inc = tmp_path / "inc.db"
    _legacy_rows(legacy_venv, legacy, inc)
    assert _legacy_rows(legacy_venv, new, inc) == expected
    # fresh install straight on the new release
    assert _legacy_rows(legacy_venv, new, tmp_path / "fresh.db") == expected


def test_plecost_4_8_0_accepts_wpvulnerability_rows_and_exploit_refs(tmp_path: Path, legacy_venv: Path) -> None:
    legacy = _legacy_release(tmp_path)
    new = make_release(tmp_path, "newx", "2026-12-19", DAY2_EXPLOIT, ["CVE-2"], legacy, extra=WPV_EXTRA)
    expected = sorted([list(r) for r in WPV_FINAL] + [["CVE-5", "e", "2.0"]])
    assert _legacy_rows(legacy_venv, new, tmp_path / "x.db") == expected
