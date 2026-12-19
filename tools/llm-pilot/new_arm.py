"""Replay of the pilot through the production path (recover.recover, live wordpress.org and WPVulnerability).
Usage: new_arm.py <dir with inputs.jsonl> <out.jsonl>  -> {"cve_id", "slug"} per input; grade with grade.py."""
import asyncio
import json
import sys
import tempfile
from datetime import date
from pathlib import Path

import httpx

from plecost_db import recover, wpvuln


async def main(d: str, out: str) -> None:
    rows = [json.loads(line) for line in open(f"{d}/inputs.jsonl")]
    with tempfile.TemporaryDirectory() as tmp:
        state = Path(tmp)
        unresolved = {r["cve_id"]: r["search_terms"] for r in rows if r.get("search_terms")}
        (state / "sync.json").write_text(json.dumps({"unresolved": unresolved}), encoding="utf-8")
        async with httpx.AsyncClient(timeout=30, follow_redirects=False) as client:
            got = await recover.recover(client, state, wpvuln.API, date.today(), asyncio.Semaphore(wpvuln.CONCURRENCY))
    slugs = {cve: slug for cve, (_, slug) in got.tried.items()}
    with open(out, "w") as f:
        for r in rows:
            f.write(json.dumps({"cve_id": r["cve_id"], "slug": slugs.get(r["cve_id"]) or "none"}) + "\n")
    print(len(unresolved), "tried,", len(got.tried), "answered,", sum(bool(s) for s in slugs.values()), "resolved")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2]))
