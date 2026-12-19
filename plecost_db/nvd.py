"""Streaming NVD JSON 2.0 feed reader (WP-A).

Timestamps: the feed header `timestamp` is local Eastern time without an offset and is never used.
Only the `.meta` `lastModifiedDate` (offset-aware, converted to UTC) and the per-record `lastModified`
(UTC, no offset) are trusted.
"""
from __future__ import annotations

import codecs
import gzip
import hashlib
import json
import re
import zlib
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import httpx
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential

from plecost_db.model import Affected, Cve, CpeMatch, FeedError, FeedMeta, VersionSpec

_CHUNK = 1 << 20                 # 1 MiB reads
_TRIM_AT = 4 << 20               # drop consumed text once this much is behind us
_MAX_ELEMENT = 64 << 20          # one incomplete element may not buffer more than this
_MAX_TAIL = 1024                 # bytes allowed after the vulnerabilities array (the closing "}" and whitespace)
_MAX_DOWNLOAD = 256 << 20        # compressed bytes per feed; the largest real one (2026, 2026-12-19) is 57 MB, 4x margin
_ATTEMPTS = 10                   # 1 try + 9 retries
_SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})
_ARRAY_START = re.compile(r'"vulnerabilities"\s*:\s*\[')
_JSON = json.JSONDecoder()


def _transient(exc: BaseException) -> bool:
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        return code == 429 or code >= 500
    return isinstance(exc, httpx.TransportError)  # includes timeouts


_retry_http = retry(
    retry=retry_if_exception(_transient),
    stop=stop_after_attempt(_ATTEMPTS),
    wait=wait_exponential(multiplier=1, max=60),
    reraise=True,
)


@_retry_http
async def _get_text(client: httpx.AsyncClient, url: str) -> str:
    resp = await client.get(url)
    resp.raise_for_status()
    return resp.text


@_retry_http
async def _stream_to(client: httpx.AsyncClient, url: str, dest: Path) -> None:
    async with client.stream("GET", url) as resp:
        resp.raise_for_status()
        with dest.open("wb") as fh:  # truncates a partial file left by a failed attempt
            written = 0
            async for chunk in resp.aiter_bytes(_CHUNK):
                written += len(chunk)
                if written > _MAX_DOWNLOAD:
                    raise FeedError(f"{url}: download larger than {_MAX_DOWNLOAD >> 20} MiB")
                fh.write(chunk)


def _url(base: str, name: str, ext: str) -> str:
    return f"{base.rstrip('/')}/{name}.{ext}"


async def fetch_meta(client: httpx.AsyncClient, base: str, name: str) -> FeedMeta:
    url = _url(base, name, "meta")
    try:
        text = await _get_text(client, url)
    except httpx.HTTPError as exc:
        raise FeedError(f"cannot fetch {url}: {exc!r}") from exc
    fields = dict(line.split(":", 1) for line in text.splitlines() if ":" in line)
    try:
        modified = datetime.fromisoformat(fields["lastModifiedDate"].strip())
        sha = fields["sha256"].strip().lower()
    except (KeyError, ValueError) as exc:
        raise FeedError(f"malformed meta {url}: {text[:200]!r}") from exc
    if modified.tzinfo is None or not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise FeedError(f"malformed meta {url}: {text[:200]!r}")
    return FeedMeta(sha256=sha, last_modified=modified.astimezone(UTC))


async def download(client: httpx.AsyncClient, base: str, name: str, dest: Path) -> None:
    url = _url(base, name, "json.gz")
    try:
        await _stream_to(client, url, dest)
    except httpx.HTTPError as exc:
        dest.unlink(missing_ok=True)
        raise FeedError(f"cannot download {url}: {exc!r}") from exc
    except FeedError:  # over the size cap
        dest.unlink(missing_ok=True)
        raise


def iter_feed(path: Path, expected_sha256: str) -> Iterator[Cve]:
    """Yield every CVE of a gzip feed without loading it; verify the sha256 of the decompressed bytes
    only after the last element, so the caller must commit nothing until the iterator is exhausted."""
    sha = hashlib.sha256()
    decoder = codecs.getincrementaldecoder("utf-8")()
    buf = ""
    pos = 0
    eof = False
    try:
        with gzip.open(path, "rb") as fh:

            def fill() -> bool:
                nonlocal buf, pos, eof
                if eof:
                    return False
                raw = fh.read(_CHUNK)
                sha.update(raw)
                text = decoder.decode(raw, final=not raw)
                if not raw:
                    eof = True
                if pos > _TRIM_AT:
                    buf, pos = buf[pos:], 0
                buf += text
                return bool(raw)

            # Header: everything before the array must be valid JSON once closed.
            while (m := _ARRAY_START.search(buf)) is None:
                if len(buf) > _MAX_ELEMENT or not fill():
                    raise FeedError(f"{path.name}: no vulnerabilities array")
            try:
                json.loads(buf[: m.start()] + '"vulnerabilities":null}')
            except json.JSONDecodeError as exc:
                raise FeedError(f"{path.name}: bad header: {exc}") from exc
            pos = m.end()

            first = True
            while True:
                # separator / terminator
                while True:
                    while pos < len(buf) and buf[pos] in " \t\r\n":
                        pos += 1
                    if pos < len(buf) or not fill():
                        break
                if pos >= len(buf):
                    raise FeedError(f"{path.name}: truncated before end of array")
                if buf[pos] == "]":
                    pos += 1
                    break
                if not first:
                    if buf[pos] != ",":
                        raise FeedError(f"{path.name}: expected ',' or ']' at element boundary")
                    pos += 1
                    while True:
                        while pos < len(buf) and buf[pos] in " \t\r\n":
                            pos += 1
                        if pos < len(buf) or not fill():
                            break
                first = False
                # element: retry the decode as more text arrives
                while True:
                    try:
                        element, end = _JSON.raw_decode(buf, pos)
                        break
                    except json.JSONDecodeError as exc:
                        if len(buf) - pos > _MAX_ELEMENT:
                            raise FeedError(f"{path.name}: element larger than 64 MiB") from exc
                        if not fill():
                            raise FeedError(f"{path.name}: truncated JSON: {exc}") from exc
                pos = end
                if not isinstance(element, dict) or not isinstance(element.get("cve"), dict):
                    raise FeedError(f"{path.name}: element without a 'cve' object")
                cve = parse_cve(element["cve"])
                del element
                yield cve

            while True:  # hash and validate the tail, bounded: anything past the closing "}" is garbage
                if len(buf) - pos > _MAX_TAIL:
                    raise FeedError(f"{path.name}: garbage after the vulnerabilities array")
                if not fill():
                    break
            if buf[pos:].strip() != "}":
                raise FeedError(f"{path.name}: garbage after the vulnerabilities array")
    except (EOFError, OSError, zlib.error, UnicodeDecodeError) as exc:
        raise FeedError(f"{path.name}: unreadable gzip/utf-8: {exc!r}") from exc
    if sha.hexdigest() != expected_sha256.lower():
        raise FeedError("sha256 mismatch")


def _str(obj: object, key: str) -> str:
    val = obj.get(key) if isinstance(obj, dict) else None
    return val if isinstance(val, str) else ""


def _opt(obj: dict[str, object], key: str) -> str | None:
    val = obj.get(key)
    return val if isinstance(val, str) and val else None


def _dicts(obj: object, key: str) -> list[dict[str, object]]:
    val = obj.get(key) if isinstance(obj, dict) else None
    return [x for x in val if isinstance(x, dict)] if isinstance(val, list) else []


def _version(spec: dict[str, object]) -> VersionSpec:
    less_than = _opt(spec, "lessThan")
    less_than_or_equal = _opt(spec, "lessThanOrEqual")
    if less_than is None and less_than_or_equal is None:
        # VersionSpec has no `changes`; an "unaffected at X" change is the exclusive upper bound.
        for change in _dicts(spec, "changes"):
            if _str(change, "status") == "unaffected" and _opt(change, "at"):
                less_than = _opt(change, "at")
                break
    return VersionSpec(
        version=_str(spec, "version"),
        less_than=less_than,
        less_than_or_equal=less_than_or_equal,
        status=_str(spec, "status"),
    )


def _affected(cve: dict[str, object]) -> tuple[Affected, ...]:
    out: list[Affected] = []
    for block in _dicts(cve, "affected"):
        for data in _dicts(block, "affectedData"):
            out.append(
                Affected(
                    source=_str(block, "source"),
                    vendor=_str(data, "vendor"),
                    product=_str(data, "product"),
                    collection_url=_str(data, "collectionURL"),
                    package_name=_str(data, "packageName"),
                    default_status=_str(data, "defaultStatus"),
                    versions=tuple(_version(v) for v in _dicts(data, "versions")),
                )
            )
    return tuple(out)


def _cpe_matches(cve: dict[str, object]) -> tuple[CpeMatch, ...]:
    out: list[CpeMatch] = []

    def walk(node: dict[str, object]) -> None:
        for m in _dicts(node, "cpeMatch"):
            if m.get("vulnerable") is True and _str(m, "criteria"):
                out.append(
                    CpeMatch(
                        criteria=_str(m, "criteria"),
                        start_incl=_opt(m, "versionStartIncluding"),
                        start_excl=_opt(m, "versionStartExcluding"),
                        end_incl=_opt(m, "versionEndIncluding"),
                        end_excl=_opt(m, "versionEndExcluding"),
                    )
                )
        for child in _dicts(node, "children"):
            walk(child)

    for conf in _dicts(cve, "configurations"):
        for node in _dicts(conf, "nodes"):
            walk(node)
    return tuple(out)


def _cvss(cve: dict[str, object]) -> tuple[float | None, str]:
    metrics = cve.get("metrics")
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        entries = _dicts(metrics, key)
        entries.sort(key=lambda e: _str(e, "type") != "Primary")  # stable: Primary first
        for entry in entries:
            data = entry.get("cvssData")
            score = data.get("baseScore") if isinstance(data, dict) else None
            if isinstance(data, dict) and isinstance(score, int | float) and not isinstance(score, bool):
                sev = _str(data, "baseSeverity").upper()
                return float(score), "LOW" if sev == "NONE" else sev if sev in _SEVERITIES else "MEDIUM"
    return None, "MEDIUM"


def _exploit_refs(obj: object) -> tuple[str, ...]:
    """http(s) reference URLs tagged "Exploit", deduplicated in feed order, at most 5."""
    urls: list[str] = []
    for r in _dicts(obj, "references"):
        tags = r.get("tags")
        url = _str(r, "url")
        if (isinstance(tags, list) and "Exploit" in tags and url.startswith(("http://", "https://"))
                and url not in urls):
            urls.append(url)
    return tuple(urls[:5])


def parse_cve(obj: object) -> Cve:
    """Parse the inner NVD `cve` object. Missing id/lastModified/vulnStatus raise FeedError."""
    if not isinstance(obj, dict):
        raise FeedError("CVE record is not an object")
    cve_id, modified, status = _str(obj, "id"), _str(obj, "lastModified"), _str(obj, "vulnStatus")
    if not (cve_id and modified and status):
        raise FeedError(f"CVE record missing id/lastModified/vulnStatus: {cve_id or '?'}")
    description = next((_str(d, "value") for d in _dicts(obj, "descriptions") if d.get("lang") == "en"), "")
    score, severity = _cvss(obj)
    return Cve(
        id=cve_id,
        source=_str(obj, "sourceIdentifier"),
        published=_str(obj, "published"),
        last_modified=modified,
        status=status,
        description=description,
        references=tuple(u for r in _dicts(obj, "references") if (u := _str(r, "url"))),
        cvss_score=score,
        severity=severity,
        affected=_affected(obj),
        cpe_matches=_cpe_matches(obj),
        in_kev=bool(_str(obj, "cisaExploitAdd")),
        exploit_refs=_exploit_refs(obj),
    )


def is_wordpress(cve: Cve) -> bool:
    needle = "wordpress"
    texts = [cve.description, *cve.references, *(m.criteria for m in cve.cpe_matches)]
    for a in cve.affected:
        texts += [a.product, a.vendor, a.collection_url]
    return any(needle in t.lower() for t in texts)
