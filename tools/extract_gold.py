"""Extract raw NVD records into gold fixtures (WP-G).

    python tools/extract_gold.py --feed nvdcve-2.0-2026.json.gz [--feed ...] [--out DIR] CVE-ID...

Writes DIR/<ID>.json with the raw NVD object under "cve". A new fixture gets an empty oracle and a
placeholder expectation to be labelled BY HAND (wordpress.org + advisory); an existing fixture only has
its "cve" refreshed, so hand-labelled "oracle", "expect" and "why" are never overwritten.
Streams with the stdlib decoder (no whole-feed json.load); stops once every id is found.
"""
from __future__ import annotations

import argparse
import codecs
import gzip
import json
import sys
from collections.abc import Iterator
from pathlib import Path

CHUNK = 1 << 20
MARKER = '"vulnerabilities"'


def iter_raw(path: Path) -> Iterator[dict[str, object]]:
    """Yield each element of "vulnerabilities" as a raw dict."""
    dec = json.JSONDecoder()
    utf8 = codecs.getincrementaldecoder("utf-8")()
    buf = ""
    pos = -1  # -1: header not consumed yet
    with gzip.open(path, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            buf += utf8.decode(chunk, final=not chunk)
            if pos < 0:
                at = buf.find(MARKER)
                if at < 0:
                    if not chunk:
                        return
                    continue
                br = buf.find("[", at)
                if br < 0:
                    continue
                buf, pos = buf[br + 1 :], 0
            while True:
                while pos < len(buf) and buf[pos] in " \t\r\n,":
                    pos += 1
                if pos >= len(buf) or buf[pos] == "]":
                    break
                try:
                    obj, end = dec.raw_decode(buf, pos)
                except json.JSONDecodeError:
                    break  # element split across chunks
                if isinstance(obj, dict):
                    yield obj
                pos = end
            buf, pos = buf[pos:], 0
            if not chunk:
                return


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--feed", action="append", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=Path("tests/fixtures/gold"))
    ap.add_argument("ids", nargs="+")
    args = ap.parse_args()
    todo = set(args.ids)
    args.out.mkdir(parents=True, exist_ok=True)
    for feed in args.feed:
        for item in iter_raw(feed):
            cve = item.get("cve")
            if not isinstance(cve, dict) or cve.get("id") not in todo:
                continue
            cid = str(cve["id"])
            dest = args.out / f"{cid}.json"
            if dest.exists():
                fx = json.loads(dest.read_text(encoding="utf-8"))
            else:
                fx = {
                    "cve": None,
                    "oracle": {"slugs": {}, "names": {}},
                    "expect": {"records": [], "reason": "TODO", "wp_component": True},
                    "why": "TODO",
                }
            fx["cve"] = cve
            dest.write_text(json.dumps(fx, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
            todo.discard(cid)
            print(f"wrote {dest}")
        if not todo:
            break
    for cid in sorted(todo):
        print(f"NOT FOUND: {cid}", file=sys.stderr)
    return 1 if todo else 0


if __name__ == "__main__":
    raise SystemExit(main())
