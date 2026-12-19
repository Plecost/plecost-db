"""Runs plecost 4.8.0's own update-db against a directory of release artifacts (executed with `python -I` in a
throwaway venv, never imported). argv: ARTIFACT_DIR SQLITE_PATH. Prints ROWS=<json>."""
import asyncio
import json
import sqlite3
import sys
from pathlib import Path

import httpx
import respx

from plecost.cli import _update_db_async

BASE = "https://github.com/Plecost/plecost-db/releases/download/db-patches"
artifacts, db = Path(sys.argv[1]), Path(sys.argv[2])
with respx.mock(assert_all_called=False) as router:
    for f in artifacts.iterdir():
        if f.is_file():
            router.get(f"{BASE}/{f.name}").mock(return_value=httpx.Response(200, content=f.read_bytes()))
    router.route(url__regex=r".*").mock(return_value=httpx.Response(404))
    asyncio.run(_update_db_async(db, None, False))
con = sqlite3.connect(db)
rows = con.execute(
    "select cve_id, slug, version_end_excl from normalized_vulns "
    "where version_end_excl is not null or version_start_incl is not null order by 1, 2"
).fetchall()
print("ROWS=" + json.dumps(rows))
