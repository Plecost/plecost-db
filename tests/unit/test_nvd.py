from __future__ import annotations

import gzip
import hashlib
import json
import random
from pathlib import Path

import httpx
import pytest
import respx
from tenacity import wait_none

from plecost_db import nvd
from plecost_db.model import FeedError

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "nvd"
BASE = "https://feeds.test/json/cve/2.0"


def fixture(name: str) -> dict[str, object]:
    obj = json.loads((FIX / f"{name}.json").read_text())
    assert isinstance(obj, dict)
    return obj


def cve_obj(i: int, description: str = "plain") -> dict[str, object]:
    return {
        "id": f"CVE-2026-{i:05d}",
        "lastModified": "2026-06-17T10:10:55.270",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": description}],
    }


def write_feed(path: Path, cves: list[dict[str, object]], header: str = '"format" : "NVD_CVE", "version" : "2.0",') -> str:
    body = ",\n".join(json.dumps({"cve": c}, ensure_ascii=False) for c in cves)
    raw = ('{\n' + header + ' "vulnerabilities" : [ ' + body + " ]\n}\n").encode()
    path.write_bytes(gzip.compress(raw))
    return hashlib.sha256(raw).hexdigest()


# --- parse_cve -------------------------------------------------------------------------------

def test_parse_wordfence_record() -> None:
    c = nvd.parse_cve(fixture("wordfence"))
    assert c.id == "CVE-2026-0604" and c.status
    assert c.affected[0].versions[0].less_than_or_equal == "2.7"
    assert c.affected[0].versions[0].version == "0"
    assert c.cvss_score is not None and c.severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
    assert not c.in_kev and nvd.is_wordpress(c)


def test_parse_patchstack_record_folds_unaffected_change_only_without_bounds() -> None:
    c = nvd.parse_cve(fixture("patchstack"))
    a = c.affected[0]
    assert (a.collection_url, a.package_name) == ("https://wordpress.org/plugins", "forms-for-campaign-monitor")
    v = a.versions[0]
    assert (v.version, v.less_than_or_equal, v.less_than) == ("n/a", "2.9.1", None)

    raw = json.loads(json.dumps(fixture("patchstack")).replace('"lessThanOrEqual": "2.9.1",', ""))
    assert nvd.parse_cve(raw).affected[0].versions[0].less_than == "2.9.2"


def test_parse_cpe_and_kev_record() -> None:
    c = nvd.parse_cve(fixture("cpe"))
    assert c.in_kev
    assert [v.less_than for v in c.affected[0].versions] == ["6.8.6", "6.9.5", "7.0.2"]
    assert all("wordpress" in m.criteria for m in c.cpe_matches) and c.cpe_matches
    k = nvd.parse_cve(fixture("kev"))
    assert k.in_kev and not nvd.is_wordpress(k)


def test_exploit_refs_tag_scheme_dedup_cap() -> None:
    obj = cve_obj(1)
    ex = [f"https://x.test/{i}" for i in range(7)]
    obj["references"] = [
        {"url": ex[0], "tags": ["Exploit", "Third Party Advisory"]},
        {"url": ex[0], "tags": ["Exploit"]},
        {"url": "ftp://x.test/e", "tags": ["Exploit"]},
        {"url": "https://x.test/patch", "tags": ["Patch"]},
        {"url": "https://x.test/untagged"},
        {"url": "https://x.test/badtags", "tags": "Exploit"},
        *({"url": u, "tags": ["Exploit"]} for u in ex[1:]),
    ]
    assert nvd.parse_cve(obj).exploit_refs == tuple(ex[:5])
    assert nvd.parse_cve(cve_obj(2)).exploit_refs == ()


@pytest.mark.parametrize("missing", ["id", "lastModified", "vulnStatus"])
def test_parse_missing_required_raises(missing: str) -> None:
    obj = cve_obj(1)
    del obj[missing]
    with pytest.raises(FeedError):
        nvd.parse_cve(obj)


def test_parse_not_an_object_raises() -> None:
    with pytest.raises(FeedError):
        nvd.parse_cve([1])


def test_parse_wrong_typed_optionals_are_absent() -> None:
    obj = cve_obj(1)
    obj.update(
        {
            "sourceIdentifier": 5, "published": None, "references": "nope", "affected": {"x": 1},
            "configurations": 7, "metrics": [], "cisaExploitAdd": 3, "descriptions": [{"lang": "es", "value": "x"}, 4],
        }
    )
    c = nvd.parse_cve(obj)
    assert (c.source, c.published, c.references, c.affected, c.cpe_matches, c.description) == ("", "", (), (), (), "")
    assert c.cvss_score is None and c.severity == "MEDIUM" and not c.in_kev


def metric(kind: str, score: float, sev: str, type_: str = "Primary") -> list[dict[str, object]]:
    return [{"type": type_, "cvssData": {"baseScore": score, "baseSeverity": sev}}]


def test_cvss_preference_and_severity_normalisation() -> None:
    obj = cve_obj(1)
    v40, v30 = metric("v4", 9.9, "CRITICAL"), metric("v3", 5.0, "MEDIUM")
    v31 = [
        {"type": "Secondary", "cvssData": {"baseScore": 1.0, "baseSeverity": "LOW"}},
        {"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}},
    ]
    obj["metrics"] = {"cvssMetricV40": v40, "cvssMetricV30": v30, "cvssMetricV31": v31}
    assert (nvd.parse_cve(obj).cvss_score, nvd.parse_cve(obj).severity) == (7.5, "HIGH")
    obj["metrics"] = {"cvssMetricV40": v40, "cvssMetricV30": v30}
    assert nvd.parse_cve(obj).cvss_score == 5.0
    obj["metrics"] = {"cvssMetricV31": metric("v3", 0.0, "NONE")}
    assert nvd.parse_cve(obj).severity == "LOW"
    obj["metrics"] = {"cvssMetricV31": metric("v3", 4.0, "weird")}
    assert nvd.parse_cve(obj).severity == "MEDIUM"


def test_only_vulnerable_cpe_matches_are_kept_including_nested_children() -> None:
    obj = cve_obj(1)
    obj["configurations"] = [
        {"nodes": [{"cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:x:y"}],
                    "children": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:x:y",
                                                "versionStartIncluding": "1", "versionEndExcluding": "2"}]}]}]}
    ]
    (m,) = nvd.parse_cve(obj).cpe_matches
    assert (m.criteria, m.start_incl, m.end_excl, m.start_excl, m.end_incl) == ("cpe:2.3:a:x:y", "1", "2", None, None)


def test_is_wordpress_each_source() -> None:
    base = nvd.parse_cve(cve_obj(1))
    assert not nvd.is_wordpress(base)
    for patch in (
        {"descriptions": [{"lang": "en", "value": "A WordPress thing"}]},
        {"references": [{"url": "https://wordpress.org/plugins/x"}]},
        {"affected": [{"affectedData": [{"product": "WordPress"}]}]},
        {"affected": [{"affectedData": [{"vendor": "wordpress"}]}]},
        {"affected": [{"affectedData": [{"collectionURL": "https://wordpress.org/plugins"}]}]},
        {"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:wordpress:wordpress"}]}]}]},
    ):
        assert nvd.is_wordpress(nvd.parse_cve({**cve_obj(1), **patch})), patch


# --- iter_feed -------------------------------------------------------------------------------

def test_roundtrip_property_over_chunk_sizes_and_multibyte_boundaries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rng = random.Random(7)
    alphabet = "ab é€😀 \"\\{}[],"
    cves = [cve_obj(i, "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))) for i in range(30)]
    feed = tmp_path / "f.json.gz"
    sha = write_feed(feed, cves)
    expected = [str(c["id"]) for c in cves]
    for chunk in (1, 2, 3, 5, 7, 64, 1 << 20):  # 1-3 bytes split every multi-byte char
        monkeypatch.setattr(nvd, "_CHUNK", chunk)
        got = list(nvd.iter_feed(feed, sha))
        assert [c.id for c in got] == expected
        assert [c.description for c in got] == [json.loads(json.dumps(c))["descriptions"][0]["value"] for c in cves]


def test_trimming_buffer_keeps_results(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cves = [cve_obj(i, "x" * 50) for i in range(200)]
    feed = tmp_path / "f.json.gz"
    sha = write_feed(feed, cves)
    monkeypatch.setattr(nvd, "_CHUNK", 100)
    monkeypatch.setattr(nvd, "_TRIM_AT", 150)
    assert len(list(nvd.iter_feed(feed, sha))) == 200


def test_header_with_extra_keys_and_empty_list(tmp_path: Path) -> None:
    feed = tmp_path / "f.json.gz"
    sha = write_feed(feed, [cve_obj(1)], header='"resultsPerPage": 1, "extra": {"a": [1, 2]}, "timestamp": "2026-12-19T03:00:07",')
    assert [c.id for c in nvd.iter_feed(feed, sha)] == ["CVE-2026-00001"]
    sha = write_feed(feed, [])
    assert list(nvd.iter_feed(feed, sha)) == []


def test_bad_header_raises(tmp_path: Path) -> None:
    feed = tmp_path / "f.json.gz"
    sha = write_feed(feed, [cve_obj(1)], header="not json,")
    with pytest.raises(FeedError, match="header"):
        list(nvd.iter_feed(feed, sha))


def test_wrong_sha_raised_only_after_full_iteration(tmp_path: Path) -> None:
    feed = tmp_path / "f.json.gz"
    write_feed(feed, [cve_obj(1), cve_obj(2)])
    it = nvd.iter_feed(feed, "0" * 64)
    assert next(it).id == "CVE-2026-00001"
    assert next(it).id == "CVE-2026-00002"
    with pytest.raises(FeedError, match="sha256 mismatch"):
        next(it)


def test_sha_comparison_is_case_insensitive(tmp_path: Path) -> None:
    feed = tmp_path / "f.json.gz"
    sha = write_feed(feed, [cve_obj(1)])
    assert len(list(nvd.iter_feed(feed, sha.upper()))) == 1


def test_truncated_gzip_raises(tmp_path: Path) -> None:
    feed = tmp_path / "f.json.gz"
    sha = write_feed(feed, [cve_obj(i, "y" * 200) for i in range(50)])
    feed.write_bytes(feed.read_bytes()[:-40])
    with pytest.raises(FeedError):
        list(nvd.iter_feed(feed, sha))


def test_not_gzip_raises(tmp_path: Path) -> None:
    feed = tmp_path / "f.json.gz"
    feed.write_bytes(b"<html>rate limited</html>")
    with pytest.raises(FeedError):
        list(nvd.iter_feed(feed, "0" * 64))


@pytest.mark.parametrize("cut", [-1, -3, -8])
def test_truncated_json_inside_valid_gzip_raises(tmp_path: Path, cut: int) -> None:
    raw = ('{"a": 1, "vulnerabilities": [' + json.dumps({"cve": cve_obj(1)}) + "," + json.dumps({"cve": cve_obj(2)})).encode()
    feed = tmp_path / "f.json.gz"
    feed.write_bytes(gzip.compress(raw[: len(raw) + cut + 1]))
    with pytest.raises(FeedError, match="truncat"):
        list(nvd.iter_feed(feed, hashlib.sha256(raw).hexdigest()))


def test_garbage_after_array_and_bad_separator_raise(tmp_path: Path) -> None:
    feed = tmp_path / "f.json.gz"
    elem = json.dumps({"cve": cve_obj(1)})
    for raw in (f'{{"vulnerabilities": [{elem}]}} trailing'.encode(), f'{{"vulnerabilities": [{elem} {elem}]}}'.encode()):
        feed.write_bytes(gzip.compress(raw))
        with pytest.raises(FeedError):
            list(nvd.iter_feed(feed, hashlib.sha256(raw).hexdigest()))


def test_invalid_utf8_raises(tmp_path: Path) -> None:
    raw = b'{"vulnerabilities": [{"cve": {"id": "\xff"}}]}'
    feed = tmp_path / "f.json.gz"
    feed.write_bytes(gzip.compress(raw))
    with pytest.raises(FeedError):
        list(nvd.iter_feed(feed, hashlib.sha256(raw).hexdigest()))


def test_element_without_cve_object_raises(tmp_path: Path) -> None:
    raw = b'{"vulnerabilities": [{"nope": 1}]}'
    feed = tmp_path / "f.json.gz"
    feed.write_bytes(gzip.compress(raw))
    with pytest.raises(FeedError, match="cve"):
        list(nvd.iter_feed(feed, hashlib.sha256(raw).hexdigest()))


def test_oversized_incomplete_element_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    big = cve_obj(1, "z" * 5000)
    feed = tmp_path / "f.json.gz"
    sha = write_feed(feed, [big])
    monkeypatch.setattr(nvd, "_CHUNK", 256)
    monkeypatch.setattr(nvd, "_MAX_ELEMENT", 1000)
    with pytest.raises(FeedError, match="64 MiB"):
        list(nvd.iter_feed(feed, sha))


def test_no_array_raises(tmp_path: Path) -> None:
    raw = b'{"format": "NVD_CVE"}'
    feed = tmp_path / "f.json.gz"
    feed.write_bytes(gzip.compress(raw))
    with pytest.raises(FeedError, match="no vulnerabilities"):
        list(nvd.iter_feed(feed, hashlib.sha256(raw).hexdigest()))


# --- network ---------------------------------------------------------------------------------

META = "lastModifiedDate:2026-12-19T03:00:51-05:00\nsize:1\nzipSize:2\ngzSize:3\nsha256:" + "AB" * 32 + "\n"


@pytest.fixture(autouse=True)
def fast_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    for fn in (nvd._get_text, nvd._stream_to):
        monkeypatch.setattr(getattr(fn, "retry"), "wait", wait_none())


@respx.mock
async def test_fetch_meta_parses_utc_and_lowercases_sha() -> None:
    respx.get(f"{BASE}/nvdcve-2.0-modified.meta").mock(return_value=httpx.Response(200, text=META))
    async with httpx.AsyncClient() as client:
        meta = await nvd.fetch_meta(client, BASE + "/", "nvdcve-2.0-modified")
    assert meta.sha256 == "ab" * 32
    assert meta.last_modified.isoformat() == "2026-12-19T08:00:51+00:00"


@respx.mock
async def test_fetch_meta_retries_5xx_429_and_timeouts_then_succeeds() -> None:
    route = respx.get(f"{BASE}/x.meta").mock(
        side_effect=[httpx.Response(503), httpx.Response(429), httpx.ReadTimeout("t"), httpx.Response(200, text=META)]
    )
    async with httpx.AsyncClient() as client:
        meta = await nvd.fetch_meta(client, BASE, "x")
    assert route.call_count == 4 and meta.sha256 == "ab" * 32


@respx.mock
async def test_fetch_meta_gives_up_after_nine_retries() -> None:
    route = respx.get(f"{BASE}/x.meta").mock(return_value=httpx.Response(500))
    async with httpx.AsyncClient() as client:
        with pytest.raises(FeedError):
            await nvd.fetch_meta(client, BASE, "x")
    assert route.call_count == 10


@respx.mock
async def test_fetch_meta_404_is_not_retried() -> None:
    route = respx.get(f"{BASE}/x.meta").mock(return_value=httpx.Response(404))
    async with httpx.AsyncClient() as client:
        with pytest.raises(FeedError):
            await nvd.fetch_meta(client, BASE, "x")
    assert route.call_count == 1


@pytest.mark.parametrize(
    "text",
    ["", "sha256:" + "ab" * 32, "lastModifiedDate:2026-12-19T03:00:51\nsha256:" + "ab" * 32,
     "lastModifiedDate:nope\nsha256:" + "ab" * 32, "lastModifiedDate:2026-12-19T03:00:51-05:00\nsha256:zz"],
)
@respx.mock
async def test_fetch_meta_malformed_raises(text: str) -> None:
    respx.get(f"{BASE}/x.meta").mock(return_value=httpx.Response(200, text=text))
    async with httpx.AsyncClient() as client:
        with pytest.raises(FeedError, match="malformed"):
            await nvd.fetch_meta(client, BASE, "x")


@respx.mock
async def test_download_retries_and_overwrites_partial_file(tmp_path: Path) -> None:
    dest = tmp_path / "f.json.gz"
    route = respx.get(f"{BASE}/f.json.gz").mock(side_effect=[httpx.Response(502), httpx.Response(200, content=b"abc")])
    async with httpx.AsyncClient() as client:
        await nvd.download(client, BASE, "f", dest)
    assert route.call_count == 2 and dest.read_bytes() == b"abc"


@respx.mock
async def test_download_failure_leaves_no_file(tmp_path: Path) -> None:
    dest = tmp_path / "f.json.gz"
    respx.get(f"{BASE}/f.json.gz").mock(return_value=httpx.Response(403))
    async with httpx.AsyncClient() as client:
        with pytest.raises(FeedError):
            await nvd.download(client, BASE, "f", dest)
    assert not dest.exists()


@respx.mock
async def test_integration_meta_download_iterate_with_real_wiring(tmp_path: Path) -> None:
    src = tmp_path / "src.json.gz"
    sha = write_feed(src, [nvd_c for nvd_c in (fixture("wordfence"), fixture("patchstack"), fixture("cpe"), fixture("kev"))])
    meta = f"lastModifiedDate:2026-12-19T03:00:51-05:00\nsha256:{sha.upper()}\n"
    respx.get(f"{BASE}/nvdcve-2.0-2026.meta").mock(return_value=httpx.Response(200, text=meta))
    respx.get(f"{BASE}/nvdcve-2.0-2026.json.gz").mock(return_value=httpx.Response(200, content=src.read_bytes()))
    dest = tmp_path / "dl" / "feed.json.gz"
    dest.parent.mkdir()
    async with httpx.AsyncClient() as client:
        m = await nvd.fetch_meta(client, BASE, "nvdcve-2.0-2026")
        await nvd.download(client, BASE, "nvdcve-2.0-2026", dest)
    got = list(nvd.iter_feed(dest, m.sha256))
    assert [c.id for c in got] == ["CVE-2026-0604", "CVE-2026-0674", "CVE-2026-60137", "CVE-2026-20805"]
    assert [nvd.is_wordpress(c) for c in got] == [True, True, True, False]


def test_long_tail_after_array_fails_without_reading_it_all(tmp_path: Path) -> None:
    elem = json.dumps({"cve": cve_obj(1)})
    raw = f'{{"vulnerabilities": [{elem}]}}'.encode() + b"x" * (nvd._MAX_TAIL + 10)
    feed = tmp_path / "f.json.gz"
    feed.write_bytes(gzip.compress(raw))
    with pytest.raises(FeedError, match="garbage"):
        list(nvd.iter_feed(feed, hashlib.sha256(raw).hexdigest()))


@respx.mock
async def test_download_over_cap_fails_and_leaves_no_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(nvd, "_MAX_DOWNLOAD", 100)
    dest = tmp_path / "f.json.gz"
    respx.get(f"{BASE}/f.json.gz").mock(return_value=httpx.Response(200, content=b"x" * 101))
    async with httpx.AsyncClient() as client:
        with pytest.raises(FeedError, match="larger than"):
            await nvd.download(client, BASE, "f", dest)
    assert not dest.exists()
