"""Deterministic arm: accept a wp.org candidate only if WPVulnerability lists that exact CVE for it.
Usage: det_arm.py <dir with inputs.jsonl>  -> writes det.jsonl"""
import asyncio
import json
import sys

import httpx

cache: dict[tuple[str, str], set[str]] = {}


async def has(c: httpx.AsyncClient, sem: asyncio.Semaphore, kind: str, slug: str, cve: str) -> bool:
    key = (kind, slug)
    if key not in cache:
        async with sem:
            try:
                r = await c.get(f"https://www.wpvulnerability.net/{kind}/{slug}/")
                data = r.json().get("data") or {}
                cache[key] = {s.get("id") for v in data.get("vulnerability") or [] for s in v.get("source") or []}
            except (httpx.HTTPError, ValueError):
                cache[key] = set()
    return cve in cache[key]


async def main(d: str) -> None:
    rows = [json.loads(line) for line in open(f"{d}/inputs.jsonl")]
    sem = asyncio.Semaphore(4)
    out = []
    async with httpx.AsyncClient(timeout=20, headers={"User-Agent": "plecost-db-research"}) as c:
        for r in rows:
            hits = [cand["slug"] for cand in r.get("candidates") or []
                    if await has(c, sem, "theme" if cand.get("type") == "theme" else "plugin", cand["slug"], r["cve_id"])]
            out.append({"cve_id": r["cve_id"], "slug": hits[0] if len(hits) == 1 else "none", "hits": hits})
    with open(f"{d}/det.jsonl", "w") as f:
        for o in out:
            f.write(json.dumps(o) + "\n")
    print(sum(o["slug"] != "none" for o in out), "resolved")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
