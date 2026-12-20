from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import httpx
import pytest
import respx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from tenacity import wait_none
from typer.testing import CliRunner

from plecost_db import release
from plecost_db.cli import app
from plecost_db.model import ReleaseError
from tests import release_support as rs
from tests.release_support import BASE, NOW, PEM, PRIVATE, TEST_KEY_ID, VECTOR, rec, serve, write_keys, write_patch, write_pending, write_state

KEYS = {TEST_KEY_ID: base64.b64decode(VECTOR["public_key_b64"])}


@pytest.fixture(autouse=True)
def _fast_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(release, "_RETRY_WAIT", wait_none())


def build(patch: Path, root: Path, **kw: bool | str):  # noqa: ANN202
    """Like release_support.build, plus: no unlisted patch-TODAY asset exists unless the test mocked one."""
    respx.get(url__regex=r".*/patch-[0-9-]+\.json$").mock(return_value=httpx.Response(404))
    return rs.build(patch, root, **kw)  # type: ignore[arg-type]


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _json(p: Path) -> dict[str, object]:
    return json.loads(p.read_bytes())  # type: ignore[no-any-return]


def _day(tmp: Path, name: str, date: str, upsert: list[dict[str, object]], delete: list[str] | None = None,
         previous: Path | None = None, router: respx.MockRouter | None = None, **kw: object):  # noqa: ANN202
    root = tmp / name
    root.mkdir()
    patch = write_patch(root / "p.json", date, upsert, delete)
    if previous is not None and router is not None:
        serve(router, previous)
    return build(patch, root, **kw), root / "out"  # type: ignore[arg-type]


@respx.mock
def test_bootstrap_then_chain_materialises(tmp_path: Path) -> None:
    router = respx.mock
    router.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    res1, out1 = _day(tmp_path, "d1", "2026-12-18", [rec("CVE-1", "a"), rec("CVE-2", "b"), rec("CVE-3", "c")])
    assert not res1.published_today and res1.full_records == 3
    router.clear()
    serve(router, out1)
    # day 2: replace CVE-1/a, delete CVE-2, upsert wins over delete for CVE-3 (same patch), new CVE-4
    res2, out2 = _day(tmp_path, "d2", "2026-12-19",
                      [rec("CVE-1", "a", end_excl="3.0"), rec("CVE-3", "c2"), rec("CVE-4", "d")],
                      delete=["CVE-2", "CVE-3"])
    full = _json(out2 / "full.json")
    rows = full["upsert"]
    assert isinstance(rows, list)
    got = [(r["cve_id"], r["slug"], r["version_end_excl"]) for r in rows]
    # CVE-3 is in upsert and delete of the same patch: delete skipped for that id, old row (c) stays,
    # exactly like the consumer (it only soft-deletes ids that are not upserted)
    assert got == [("CVE-1", "a", "3.0"), ("CVE-3", "c", "2.0"), ("CVE-3", "c2", "2.0"), ("CVE-4", "d", "2.0")]
    assert full["date"] == "2026-12-19" and full["delete"] == []
    index = _json(out2 / "index.json")
    assert [p["date"] for p in index["patches"]] == ["2026-12-18", "2026-12-19"]  # type: ignore[index, union-attr]
    assert index["generated_at"] == "2026-12-20T03:17:41Z" and index["schema"] == 2
    assert (out2 / "index.checksum").read_text() == _sha((out2 / "index.json").read_bytes()) + "\n"
    assert (out2 / "full.checksum").read_text() == _sha((out2 / "full.json").read_bytes()) + "\n"
    release.verify_release(out2, KEYS)
    assert res2.index_sha256 == _sha((out2 / "index.json").read_bytes())


@respx.mock
def test_rejected_cve_does_not_return(tmp_path: Path) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    _, out1 = _day(tmp_path, "d1", "2026-12-18", [rec("CVE-1", "a")])
    respx.clear()
    serve(respx.mock, out1)
    _, out2 = _day(tmp_path, "d2", "2026-12-19", [], delete=["CVE-1"])
    assert _json(out2 / "full.json")["upsert"] == []


@respx.mock
def test_published_today_is_a_noop(tmp_path: Path) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    _, out1 = _day(tmp_path, "d1", "2026-12-18", [rec("CVE-1")])
    respx.clear()
    serve(respx.mock, out1)
    res, out2 = _day(tmp_path, "d2", "2026-12-18", [rec("CVE-9")])
    assert res.published_today
    assert not out2.exists()


@respx.mock
def test_byte_identical_for_identical_input(tmp_path: Path) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    _, a = _day(tmp_path, "a", "2026-12-18", [rec("CVE-2", "b"), rec("CVE-1", "a")])
    _, b = _day(tmp_path, "b", "2026-12-18", [rec("CVE-2", "b"), rec("CVE-1", "a")])
    for name in ("full.json", "index.json", "index.json.sig", "index.checksum"):
        assert (a / name).read_bytes() == (b / name).read_bytes()


def _serve_legacy(router: respx.MockRouter, full: dict[str, object]) -> None:
    full_b = json.dumps(full).encode()
    idx = json.dumps({"generated_at": "2026-05-01T00:00:00+00:00",
                      "patches": [{"date": "2026-05-01", "url": f"{BASE}/patch-2026-05-01.json", "sha256": "0" * 64}]})
    router.get(f"{BASE}/index.json").mock(return_value=httpx.Response(200, text=idx))
    router.get(f"{BASE}/full.checksum").mock(return_value=httpx.Response(200, text=_sha(full_b) + "\n"))
    router.get(f"{BASE}/full.json").mock(return_value=httpx.Response(200, content=full_b))


LEGACY_FULL: dict[str, object] = {"upsert": [
    rec("CVE-1", "a", end_excl="1.0"),
    rec("CVE-1", "a", end_excl="1.5"),                   # duplicate: last wins
    rec("CVE-2", "nobounds", end_excl=None),             # no bounds: dropped
    rec("CVE-3", "half", match_confidence=0.5),          # confidence 0.5: dropped
    rec("CVE-4", "badsev", severity="WEIRD"),            # consumer would reject: dropped
    rec("CVE-5", "badver", end_excl="n/a"),              # unparseable bound: dropped
    rec("CVE-6", "kept"),            # upsert wins over delete inside one patch (consumer semantics)
], "delete": ["CVE-6", "CVE-99"]}


@respx.mock
def test_legacy_bootstrap_folds_concatenated_full(tmp_path: Path) -> None:
    _serve_legacy(respx.mock, LEGACY_FULL)
    res, out = _day(tmp_path, "d", "2026-12-19", [rec("CVE-7", "new")])
    rows = _json(out / "full.json")["upsert"]
    assert isinstance(rows, list)
    assert [(r["cve_id"], r["version_end_excl"]) for r in rows] == [("CVE-1", "1.5"), ("CVE-6", "2.0"), ("CVE-7", "2.0")]
    index = _json(out / "index.json")
    assert [p["date"] for p in index["patches"]] == ["2026-05-01", "2026-12-19"]  # type: ignore[index, union-attr]
    assert res.full_records == 3


@respx.mock
def test_legacy_patch_of_today_does_not_block_the_first_signed_release(tmp_path: Path) -> None:
    full_b = json.dumps(LEGACY_FULL).encode()
    idx = json.dumps({"generated_at": "2026-12-19T00:00:00+00:00",
                      "patches": [{"date": d, "url": f"{BASE}/patch-{d}.json", "sha256": "0" * 64}
                                  for d in ("2026-12-18", "2026-12-19")]})
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(200, text=idx))
    respx.get(f"{BASE}/full.checksum").mock(return_value=httpx.Response(200, text=_sha(full_b) + "\n"))
    respx.get(f"{BASE}/full.json").mock(return_value=httpx.Response(200, content=full_b))
    respx.get(f"{BASE}/patch-2026-12-19.json").mock(return_value=httpx.Response(200, text='{"legacy": true}'))
    res, out = _day(tmp_path, "d", "2026-12-19", [rec("CVE-7", "new")])
    assert not res.published_today
    patches = _json(out / "index.json")["patches"]
    assert isinstance(patches, list)
    assert [p["date"] for p in patches] == ["2026-12-18", "2026-12-19"]
    assert patches[-1]["sha256"] == _sha((out / "patch-2026-12-19.json").read_bytes())


@respx.mock
def test_legacy_index_refused_once_release_schema_is_set(tmp_path: Path) -> None:
    _serve_legacy(respx.mock, LEGACY_FULL)
    root = tmp_path / "d"
    root.mkdir()
    write_state(root / "state", release_schema=2)
    with pytest.raises(ReleaseError, match="legacy"):
        build(write_patch(root / "p.json", "2026-12-19", [rec("CVE-7")]), root)


@respx.mock
def test_missing_previous_index_after_signed_release_fails(tmp_path: Path) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    root = tmp_path / "d"
    root.mkdir()
    write_state(root / "state", release_schema=2)
    with pytest.raises(ReleaseError, match="missing"):
        build(write_patch(root / "p.json", "2026-12-19", [rec("CVE-7")]), root)


def _signed_previous(tmp_path: Path, router: respx.MockRouter) -> Path:
    router.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    _, out = _day(tmp_path, "d1", "2026-12-18", [rec("CVE-1")])
    router.clear()
    return out


def _next_day(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "d2"
    root.mkdir()
    return root, write_patch(root / "p.json", "2026-12-19", [rec("CVE-2")])


@respx.mock
def test_tampered_previous_full_fails(tmp_path: Path) -> None:
    out = _signed_previous(tmp_path, respx.mock)
    serve(respx.mock, out)
    respx.get(f"{BASE}/full.json").mock(return_value=httpx.Response(200, content=b'{"upsert":[],"delete":[]}'))
    root, patch = _next_day(tmp_path)
    with pytest.raises(ReleaseError, match="full.json"):
        build(patch, root)


@respx.mock
def test_previous_signature_failures(tmp_path: Path) -> None:
    out = _signed_previous(tmp_path, respx.mock)
    serve(respx.mock, out)
    root, patch = _next_day(tmp_path)
    respx.get(f"{BASE}/index.json.sig").mock(return_value=httpx.Response(404))
    with pytest.raises(ReleaseError, match="sig is missing"):
        build(patch, root)
    # signed by a key the repo does not trust
    other = Ed25519PrivateKey.generate()
    idx = (out / "index.json").read_bytes()
    bad = json.loads((out / "index.json.sig").read_bytes())
    bad["signatures"][0]["sig"] = base64.b64encode(other.sign(release.SIGNATURE_DOMAIN + idx)).decode()
    respx.get(f"{BASE}/index.json.sig").mock(return_value=httpx.Response(200, content=json.dumps(bad).encode()))
    with pytest.raises(ReleaseError, match="does not verify"):
        build(patch, root)


@respx.mock
def test_unlisted_patch_today_is_reused_never_replaced(tmp_path: Path) -> None:
    out = _signed_previous(tmp_path, respx.mock)
    serve(respx.mock, out)
    uploaded = write_patch(tmp_path / "uploaded.json", "2026-12-19", [rec("CVE-OLD", "from-first-run")])
    respx.get(f"{BASE}/patch-2026-12-19.json").mock(return_value=httpx.Response(200, content=uploaded.read_bytes()))
    root, patch = _next_day(tmp_path)  # a re-sync would produce CVE-2: it must NOT be used
    write_pending(write_state(root / "state"), "2026-12-19", uploaded.read_bytes())  # publish recorded it first
    build(patch, root)
    o = root / "out"
    assert (o / "patch-2026-12-19.json").read_bytes() == uploaded.read_bytes()
    entry = _json(o / "index.json")["patches"][-1]  # type: ignore[index]
    assert entry["sha256"] == _sha(uploaded.read_bytes())  # type: ignore[index]
    ids = [r["cve_id"] for r in _json(o / "full.json")["upsert"]]  # type: ignore[union-attr]
    assert ids == ["CVE-1", "CVE-OLD"]
    release.verify_release(o, KEYS)


def _foreign_patch_regenerates(tmp_path: Path, record: bool) -> None:
    out = _signed_previous(tmp_path, respx.mock)
    serve(respx.mock, out)
    planted = write_patch(tmp_path / "planted.json", "2026-12-19", [rec("CVE-FAKE", "evil")], delete=["CVE-1"])
    respx.get(f"{BASE}/patch-2026-12-19.json").mock(return_value=httpx.Response(200, content=planted.read_bytes()))
    root, patch = _next_day(tmp_path)
    if record:  # a record exists, but for other bytes than the planted ones
        write_pending(write_state(root / "state"), "2026-12-19", patch.read_bytes())
    build(patch, root)
    o = root / "out"
    assert (o / "patch-2026-12-19.json").read_bytes() == patch.read_bytes()  # our bytes, not the planted ones
    assert _json(o / "index.json")["patches"][-1]["sha256"] == _sha(patch.read_bytes())  # type: ignore[index]
    assert [r["cve_id"] for r in _json(o / "full.json")["upsert"]] == ["CVE-1", "CVE-2"]  # type: ignore[union-attr]
    release.verify_release(o, KEYS)


@respx.mock
def test_foreign_unlisted_patch_today_is_never_signed(tmp_path: Path) -> None:
    _foreign_patch_regenerates(tmp_path, record=True)


@respx.mock
def test_unlisted_patch_today_without_a_record_is_regenerated(tmp_path: Path) -> None:
    _foreign_patch_regenerates(tmp_path, record=False)


@respx.mock
def test_record_for_another_date_or_malformed_is_no_record(tmp_path: Path) -> None:
    uploaded = write_patch(tmp_path / "up.json", "2026-12-19", [rec("CVE-OLD", "x")])
    state = write_state(tmp_path / "state")
    write_pending(state, "2026-12-18", uploaded.read_bytes())
    assert release._recorded_patch_sha(state, "2026-12-19") is None
    (state / "pending_patch.json").write_text("not json")
    assert release._recorded_patch_sha(state, "2026-12-19") is None
    (state / "pending_patch.json").write_text(json.dumps({"date": "2026-12-19", "sha256": "xyz"}))
    assert release._recorded_patch_sha(state, "2026-12-19") is None


@pytest.mark.parametrize("field,value", [
    ("cve_id", "CVE-" + "1" * 30), ("slug", "s" * 256), ("cpe_vendor", "v" * 256), ("cpe_product", "p" * 256),
    ("software_type", "t" * 21), ("version_end_excl", "1." + "0" * 49), ("version_start_incl", "1." + "0" * 49),
    ("published_at", "2" * 31), ("cve_id", 5),
])
def test_consumer_column_lengths_are_enforced(field: str, value: object) -> None:
    assert release._problem(rec("CVE-1", **{field: value})) is not None  # type: ignore[arg-type]
    assert release._problem(rec("CVE-1")) is None


@respx.mock
def test_over_long_record_fails_todays_build_and_is_dropped_from_legacy(tmp_path: Path) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    root = tmp_path / "long"
    root.mkdir()
    with pytest.raises(ReleaseError, match="at most 50 characters"):
        build(write_patch(root / "p.json", "2026-12-19", [rec("CVE-1", end_excl="1." + "0" * 49)]), root)
    table: dict[tuple[str, str], dict[str, object]] = {}
    release._fold(table, {"upsert": [rec("CVE-1", end_excl="1." + "0" * 49), rec("CVE-2")]}, "legacy", strict=False)
    assert list(table) == [("CVE-2", "akismet")]


@respx.mock
def test_invalid_records_in_todays_patch_fail(tmp_path: Path) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    bad_rows = [rec("CVE-1", end_excl="not a version"), rec("CVE-1", severity="WEIRD"), rec("CVE-1", slug=""),
                {"cve_id": "CVE-1", "slug": "x"}]
    for i, row in enumerate(bad_rows):
        root = tmp_path / f"b{i}"
        root.mkdir()
        with pytest.raises(ReleaseError, match="invalid record"):
            build(write_patch(root / "p.json", "2026-12-19", [row]), root)


@respx.mock
def test_size_gates_run_before_writing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    for name in ("MAX_PATCH_BYTES", "MAX_FULL_BYTES", "MAX_INDEX_BYTES"):
        monkeypatch.setattr(release, name, 10)
        root = tmp_path / name
        root.mkdir()
        with pytest.raises(ReleaseError, match="gate"):
            build(write_patch(root / "p.json", "2026-12-19", [rec("CVE-1")]), root)
        assert not (root / "out").exists()
        monkeypatch.undo()
        monkeypatch.setattr(release, "_RETRY_WAIT", wait_none())


@respx.mock
def test_mark_signed_only_in_next_state(tmp_path: Path) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    _, a = _day(tmp_path, "a", "2026-12-19", [rec("CVE-1")])
    _, b = _day(tmp_path, "b", "2026-12-19", [rec("CVE-1")], mark_signed=True)
    assert "release_schema" not in _json(a / "sync.json")
    assert _json(b / "sync.json")["release_schema"] == 2


@respx.mock
def test_transient_errors_are_retried_then_fail(tmp_path: Path) -> None:
    route = respx.get(f"{BASE}/index.json").mock(
        side_effect=[httpx.Response(503), httpx.ConnectError("boom"), httpx.Response(404)]
    )
    _day(tmp_path, "ok", "2026-12-19", [rec("CVE-1")])
    assert route.call_count == 3
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(500))
    root = tmp_path / "bad"
    root.mkdir()
    with pytest.raises(ReleaseError, match="HTTP 500"):
        build(write_patch(root / "p.json", "2026-12-19", [rec("CVE-1")]), root)


@respx.mock
def test_download_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(release, "CAP_INDEX", 5)
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(200, content=b"x" * 50))
    root = tmp_path / "c"
    root.mkdir()
    with pytest.raises(ReleaseError, match="larger than"):
        build(write_patch(root / "p.json", "2026-12-19", [rec("CVE-1")]), root)


# ---- signing -------------------------------------------------------------------------------

def test_sign_matches_shared_vector(tmp_path: Path) -> None:
    idx = tmp_path / "index.json"
    idx.write_bytes(VECTOR["index"].encode())
    sig = release.sign_index(idx, PEM)
    assert sig.name == "index.json.sig"
    assert json.loads(sig.read_bytes()) == VECTOR["sig_file"]
    release._verify_signature(idx.read_bytes(), sig.read_bytes(), KEYS)


def _signed_file(tmp_path: Path) -> tuple[bytes, bytes]:
    idx = tmp_path / "index.json"
    idx.write_bytes(b'{"schema":2}')
    return idx.read_bytes(), release.sign_index(idx, PEM).read_bytes()


def test_signature_failures(tmp_path: Path) -> None:
    idx, sig = _signed_file(tmp_path)
    with pytest.raises(ReleaseError, match="does not verify"):
        release._verify_signature(idx + b" ", sig, KEYS)  # modified byte in the index
    flipped = json.loads(sig)
    s = bytearray(base64.b64decode(flipped["signatures"][0]["sig"]))
    s[0] ^= 1
    flipped["signatures"][0]["sig"] = base64.b64encode(bytes(s)).decode()
    with pytest.raises(ReleaseError, match="does not verify"):
        release._verify_signature(idx, json.dumps(flipped).encode(), KEYS)
    with pytest.raises(ReleaseError, match="does not verify"):
        release._verify_signature(idx, sig, {"0" * 16: KEYS[TEST_KEY_ID]})  # unknown key id
    other = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    with pytest.raises(ReleaseError, match="does not verify"):
        release._verify_signature(idx, sig, {TEST_KEY_ID: other})  # wrong key under the right id
    for junk in (b"not json", b"[]", b'{"format":"x","signatures":[]}', b"x" * 5000,
                 json.dumps({"format": release.SIG_FORMAT, "signatures": [
                     {"alg": "ed25519", "key_id": TEST_KEY_ID, "sig": "AAAA"}]}).encode()):
        with pytest.raises(ReleaseError):
            release._verify_signature(idx, junk, KEYS)


def test_one_valid_signature_among_several_passes(tmp_path: Path) -> None:
    idx, sig = _signed_file(tmp_path)
    doc = json.loads(sig)
    other = Ed25519PrivateKey.generate()
    junk = {"alg": "ed25519", "key_id": "f" * 16,
            "sig": base64.b64encode(other.sign(b"x")).decode()}
    doc["signatures"] = [junk, doc["signatures"][0]]
    release._verify_signature(idx, json.dumps(doc).encode(), KEYS)


def test_sign_rejects_bad_keys_without_leaking(tmp_path: Path) -> None:
    idx = tmp_path / "index.json"
    idx.write_bytes(b"{}")
    rsa_pem = generate_private_key(65537, 2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    with pytest.raises(ReleaseError, match="ed25519"):
        release.sign_index(idx, rsa_pem)
    secret = b"-----BEGIN PRIVATE KEY-----\nSECRETSECRET\n-----END PRIVATE KEY-----\n"
    with pytest.raises(ReleaseError) as info:
        release.sign_index(idx, secret)
    assert "SECRET" not in str(info.value) and info.value.__cause__ is None


# ---- verify_release ------------------------------------------------------------------------

@respx.mock
def test_verify_release_detects_tampering(tmp_path: Path) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    _, out = _day(tmp_path, "d", "2026-12-19", [rec("CVE-1")])
    release.verify_release(out, KEYS)
    for name, match in (("full.json", "sha256"), ("patch-2026-12-19.json", "sha256"), ("index.json", "verify"),
                        ("index.checksum", "checksum"), ("full.checksum", "checksum")):
        original = (out / name).read_bytes()
        (out / name).write_bytes(original.replace(b"CVE-1", b"CVE-9") if name.endswith(".json") else b"0" * 64 + b"\n")
        if name == "index.json":
            (out / name).write_bytes(original + b" ")
        with pytest.raises(ReleaseError, match=match):
            release.verify_release(out, KEYS)
        (out / name).write_bytes(original)
    (out / "index.json.sig").unlink()
    with pytest.raises(ReleaseError, match="sig is missing"):
        release.verify_release(out, KEYS)


@respx.mock
def test_verify_release_requires_todays_patch_and_parseable_bounds(tmp_path: Path) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    _, out = _day(tmp_path, "d", "2026-12-19", [rec("CVE-1")])
    (out / "patch-2026-12-19.json").unlink()
    with pytest.raises(ReleaseError, match="missing"):
        release.verify_release(out, KEYS)


# ---- CLI through Typer ---------------------------------------------------------------------

@respx.mock
def test_cli_build_sign_verify(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    respx.get(f"{BASE}/patch-2026-12-19.json").mock(return_value=httpx.Response(404))
    state = write_state(tmp_path / "state")
    keys = write_keys(tmp_path / "keys")
    patch = write_patch(tmp_path / "p.json", "2026-12-19", [rec("CVE-1")])
    out = tmp_path / "out"
    gh = tmp_path / "gh_output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(gh))
    runner = CliRunner()
    r = runner.invoke(app, ["build-release", "--patch", str(patch), "--state-dir", str(state), "--out-dir", str(out),
                            "--base-url", BASE, "--keys-dir", str(keys)])
    assert r.exit_code == 0, r.output
    assert gh.read_text() == "published_today=false\n"
    monkeypatch.delenv("PLECOST_DB_SIGNING_KEY", raising=False)
    assert runner.invoke(app, ["sign-index", "--index", str(out / "index.json")]).exit_code == 1
    monkeypatch.setenv("PLECOST_DB_SIGNING_KEY", PEM.decode())
    assert runner.invoke(app, ["sign-index", "--index", str(out / "index.json")]).exit_code == 0
    r = runner.invoke(app, ["verify-release", "--out-dir", str(out), "--keys-dir", str(keys)])
    assert r.exit_code == 0, r.output
    (out / "full.json").write_bytes(b"{}")
    assert runner.invoke(app, ["verify-release", "--out-dir", str(out), "--keys-dir", str(keys)]).exit_code == 1


@respx.mock
def test_cli_build_ignores_a_planted_patch_and_reuses_the_recorded_one(tmp_path: Path) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    planted = write_patch(tmp_path / "planted.json", "2026-12-19", [rec("CVE-FAKE", "evil")]).read_bytes()
    route = respx.get(f"{BASE}/patch-2026-12-19.json").mock(return_value=httpx.Response(200, content=planted))
    state = write_state(tmp_path / "state")
    keys = write_keys(tmp_path / "keys")
    patch = write_patch(tmp_path / "p.json", "2026-12-19", [rec("CVE-1")])
    args = ["build-release", "--patch", str(patch), "--state-dir", str(state), "--base-url", BASE, "--keys-dir", str(keys)]
    r = CliRunner().invoke(app, [*args, "--out-dir", str(tmp_path / "out1")])  # no record: planted bytes ignored
    assert r.exit_code == 0, r.output
    assert (tmp_path / "out1" / "patch-2026-12-19.json").read_bytes() == patch.read_bytes() and route.called
    write_pending(state, "2026-12-19", planted)  # the same bytes were recorded by publish: now they are ours
    r = CliRunner().invoke(app, [*args, "--out-dir", str(tmp_path / "out2")])
    assert r.exit_code == 0, r.output
    assert (tmp_path / "out2" / "patch-2026-12-19.json").read_bytes() == planted


def test_private_key_helpers_agree() -> None:
    assert PRIVATE.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == KEYS[TEST_KEY_ID]
    assert NOW.tzinfo is not None


@respx.mock
def test_reused_patch_next_state_keeps_current_last_modified(tmp_path: Path) -> None:
    """Workflow skipped sync-feed (patch downloaded from the unlisted asset): state is a copy of the repo state."""
    out = _signed_previous(tmp_path, respx.mock)
    serve(respx.mock, out)
    uploaded = write_patch(tmp_path / "uploaded.json", "2026-12-19", [rec("CVE-OLD", "x")])
    respx.get(f"{BASE}/patch-2026-12-19.json").mock(return_value=httpx.Response(200, content=uploaded.read_bytes()))
    root = tmp_path / "re"
    root.mkdir()
    write_state(root / "state", last_modified="2026-12-18T01:02:03.000")
    write_pending(root / "state", "2026-12-19", uploaded.read_bytes())
    rs.build(uploaded, root, mark_signed=True)
    nxt = _json(root / "out" / "sync.json")
    assert nxt["last_modified"] == "2026-12-18T01:02:03.000" and nxt["release_schema"] == 2
    assert _json(root / "state" / "sync.json")["last_modified"] == "2026-12-18T01:02:03.000"  # input untouched


# ---- WPVulnerability extras (--extra through wpvuln.merge) ------------------------------------

def _wpv(cve: str, slug: str, **extra: object) -> dict[str, object]:
    return rec(cve, slug, cpe_vendor="wpvulnerability", match_confidence=0.9, exploit_refs=[], **extra)


def _extra(path: Path, rows: list[dict[str, object]]) -> Path:
    swept = sorted({("plugin", str(r["slug"])) for r in rows})
    path.write_text(json.dumps({"date": "2026-12-19", "source": "wpvulnerability",
                                "swept": [list(k) for k in swept], "upsert": rows}))
    return path


def _build_extra(patch: Path, root: Path, extra: Path | None) -> None:
    release.build_release(patch, write_state(root / "state"), root / "out", BASE, write_keys(root / "keys"),
                          BASE, False, NOW, extra=extra)
    release.sign_index(root / "out" / "index.json", PEM)


@respx.mock
def test_extra_rows_are_merged_and_nvd_wins(tmp_path: Path) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    respx.get(url__regex=r".*/patch-[0-9-]+\.json$").mock(return_value=httpx.Response(404))
    root = tmp_path / "x"
    root.mkdir()
    patch = write_patch(root / "p.json", "2026-12-19", [rec("CVE-1", "a")])
    extra = _extra(root / "wpv.json", [_wpv("CVE-1", "b"), _wpv("CVE-7", "b"), _wpv("WPV-abc", "b")])
    _build_extra(patch, root, extra)
    out = root / "out"
    full = {(r["cve_id"], r["slug"]): r for r in _json(out / "full.json")["upsert"]}  # type: ignore[union-attr]
    assert set(full) == {("CVE-1", "a"), ("CVE-7", "b"), ("WPV-abc", "b")}  # CVE-1 stays NVD's, not WPV's
    assert full[("CVE-1", "a")]["cpe_vendor"] == "nvd-affected"
    # the index hashes the merged patch bytes, and verify keeps checking them
    entry = _json(out / "index.json")["patches"][-1]  # type: ignore[index]
    assert entry["sha256"] == _sha((out / "patch-2026-12-19.json").read_bytes())  # type: ignore[index]
    assert len(_json(out / "patch-2026-12-19.json")["upsert"]) == 3  # type: ignore[arg-type]
    release.verify_release(out, KEYS)


@respx.mock
def test_extra_row_with_nvd_rejected_cve_is_dropped_via_state(tmp_path: Path) -> None:
    # gold-style: CVE-2021-4342 is Rejected in NVD (state/sync.json lists it) but WPVulnerability still carries it
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    respx.get(url__regex=r".*/patch-[0-9-]+\.json$").mock(return_value=httpx.Response(404))
    root = tmp_path / "rej"
    root.mkdir()
    patch = write_patch(root / "p.json", "2026-12-19", [rec("CVE-1", "a")])
    extra = _extra(root / "wpv.json", [_wpv("CVE-2021-4342", "b"), _wpv("CVE-2021-4343", "b")])
    release.build_release(patch, write_state(root / "state", rejected=["CVE-2021-4342"]), root / "out", BASE,
                          write_keys(root / "keys"), BASE, False, NOW, extra=extra)
    release.sign_index(root / "out" / "index.json", PEM)
    full = {r["cve_id"] for r in _json(root / "out" / "full.json")["upsert"]}  # type: ignore[union-attr]
    assert full == {"CVE-1", "CVE-2021-4343"}
    release.verify_release(root / "out", KEYS)


@respx.mock
def test_extra_that_merge_refuses_fails_the_build(tmp_path: Path) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    respx.get(url__regex=r".*/patch-[0-9-]+\.json$").mock(return_value=httpx.Response(404))
    root = tmp_path / "bad"
    root.mkdir()
    patch = write_patch(root / "p.json", "2026-12-19", [rec("CVE-1", "a")])
    bad = root / "wpv.json"
    bad.write_text(json.dumps({"swept": [], "upsert": "nope"}))
    with pytest.raises(ReleaseError):
        _build_extra(patch, root, bad)


@respx.mock
def test_reused_patch_ignores_extras(tmp_path: Path) -> None:
    out = _signed_previous(tmp_path, respx.mock)
    serve(respx.mock, out)
    uploaded = write_patch(tmp_path / "uploaded.json", "2026-12-19", [rec("CVE-OLD", "x")])
    respx.get(f"{BASE}/patch-2026-12-19.json").mock(return_value=httpx.Response(200, content=uploaded.read_bytes()))
    root, patch = _next_day(tmp_path)
    write_pending(write_state(root / "state"), "2026-12-19", uploaded.read_bytes())
    extra = _extra(root / "wpv.json", [_wpv("CVE-9", "z")])
    _build_extra(patch, root, extra)
    o = root / "out"
    assert (o / "patch-2026-12-19.json").read_bytes() == uploaded.read_bytes()
    ids = [r["cve_id"] for r in _json(o / "full.json")["upsert"]]  # type: ignore[union-attr]
    assert ids == ["CVE-1", "CVE-OLD"]


@respx.mock
def test_extra_bulk_additions_refused_unless_allowed(tmp_path: Path) -> None:
    respx.get(f"{BASE}/index.json").mock(return_value=httpx.Response(404))
    respx.get(url__regex=r".*/patch-[0-9-]+\.json$").mock(return_value=httpx.Response(404))
    root = tmp_path / "bulk"
    root.mkdir()
    patch = write_patch(root / "p.json", "2026-12-19", [rec("CVE-1", "a")])
    rows = [_wpv(f"CVE-2020-{1000 + i}", "b", kev=True, has_exploit=True) for i in range(60)]
    extra = _extra(root / "wpv.json", rows)  # 60 new rows for 1 swept slug: over the limit
    with pytest.raises(ReleaseError, match="allow-bulk-add"):
        _build_extra(patch, root, extra)
    release.build_release(patch, write_state(root / "state"), root / "out", BASE, write_keys(root / "keys"),
                          BASE, False, NOW, extra=extra, allow_bulk_add=True)
    full = _json(root / "out" / "full.json")["upsert"]  # type: ignore[index]
    wpv = [r for r in full if r["cpe_vendor"] == "wpvulnerability"]  # type: ignore[union-attr]
    assert len(wpv) == 60 and all(r["kev"] is False and r["has_exploit"] is False for r in wpv)
