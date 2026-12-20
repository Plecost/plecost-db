"""plecost-db command line: each command calls exactly one module function."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import typer
from rich.console import Console

from plecost_db.model import FeedError, ReleaseError
from plecost_db.wpvuln import API as wpvuln_api

app = typer.Typer(name="plecost-db", help="CVE patch feed generator for Plecost.", no_args_is_help=True)
console = Console()


def _parse_since(value: str | None) -> datetime | None:
    """ISO date or datetime, UTC when no offset is given. Rejects anything else (the value comes from CI input)."""
    if value is None or value == "":
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        console.print(f"[red]invalid --backfill-since (ISO date expected): {value!r}[/red]")
        raise typer.Exit(2)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _load_keys(keys_dir: Path) -> dict[str, bytes]:
    """key_id -> raw public key. PLECOST_DB_VERIFY_KEY (base64 raw key) replaces the directory when set."""
    env = os.environ.get("PLECOST_DB_VERIFY_KEY", "").strip()
    texts = [env] if env else [p.read_text().strip() for p in sorted(keys_dir.glob("index-signing-*.pub"))]
    keys: dict[str, bytes] = {}
    for text in texts:
        raw = base64.b64decode(text, validate=True)
        if len(raw) != 32:
            raise ReleaseError("public key must be 32 raw bytes")
        keys[hashlib.sha256(raw).hexdigest()[:16]] = raw
    return keys


@app.command("sync-feed")
def sync_feed(
    state_dir: Path = typer.Option(Path("state"), "--state-dir", help="Committed state directory"),
    output_patch: Path = typer.Option(..., "--output-patch", help="Where to write the daily JSON patch"),
    backfill_since: str | None = typer.Option(
        None, "--backfill-since", help="ISO date: read every yearly NVD feed from that date"
    ),
    feed_base: str = typer.Option("https://nvd.nist.gov/feeds/json/cve/2.0", "--feed-base", hidden=True),
) -> None:
    """Sync from the NVD JSON 2.0 data feeds. Fails on any error."""
    from plecost_db import feeds

    logging.basicConfig(level=logging.WARNING, format="%(message)s")
    since = _parse_since(backfill_since)
    with tempfile.TemporaryDirectory() as tmp:
        try:
            summary = asyncio.run(
                feeds.sync(state_dir, output_patch, Path(tmp), feed_base, since, datetime.now(timezone.utc))
            )
        except FeedError as e:
            console.print(f"[red]sync-feed failed: {e}[/red]")
            raise typer.Exit(1)
    console.print(
        f"mode={summary.mode} last_modified={summary.last_modified} budget_cut={summary.budget_cut} "
        f"patch_bytes={summary.patch_bytes} counts={summary.counts}"
    )


@app.command("sync-wpvuln")
def sync_wpvuln(
    state_dir: Path = typer.Option(Path("state"), "--state-dir", help="State directory (wporg.json, wpvuln.json)"),
    output: Path = typer.Option(..., "--output", help="Where to write the candidate file"),
    api: str = typer.Option(wpvuln_api, "--api", hidden=True),
    full: bool = typer.Option(
        False, "--full", help="Bootstrap: sweep the whole universe and drain the recovery queue, ignoring the daily slice and caps"
    ),
) -> None:
    """Sweep today's slice of WPVulnerability into a candidate file; the state is only promoted after the uploads."""
    from plecost_db import wpvuln

    try:
        summary = asyncio.run(wpvuln.sync(state_dir, output, datetime.now(timezone.utc).date(), api, full))
    except FeedError as e:
        console.print(f"[red]sync-wpvuln failed: {e}[/red]")
        raise typer.Exit(1)
    console.print(summary)


@app.command("promote-wpvuln")
def promote_wpvuln(
    state_dir: Path = typer.Option(Path("state"), "--state-dir"),
    candidate: Path = typer.Option(..., "--candidate", help="Candidate file whose swept slugs were published"),
) -> None:
    """Record the swept slugs of an uploaded candidate as fetched (publish job, after both uploads)."""
    from plecost_db import wpvuln

    try:
        wpvuln.promote(state_dir, candidate)
    except FeedError as e:
        console.print(f"[red]promote-wpvuln failed: {e}[/red]")
        raise typer.Exit(1)
    console.print("wpvuln state promoted")


@app.command("build-release")
def build_release(
    patch: Path = typer.Option(..., "--patch", help="Today's patch from sync-feed"),
    state_dir: Path = typer.Option(Path("state"), "--state-dir"),
    out_dir: Path = typer.Option(..., "--out-dir", help="Where to write the release artifacts"),
    base_url: str = typer.Option(..., "--base-url", help="Public URL prefix of the release assets"),
    keys_dir: Path = typer.Option(Path("keys"), "--keys-dir", help="Trusted public keys"),
    previous_base: str | None = typer.Option(None, "--previous-base", help="Where the previous release lives (default: base-url)"),
    mark_signed: bool = typer.Option(False, "--mark-signed", help="Record release_schema 2 in the next state"),
    extra: Path | None = typer.Option(None, "--extra", help="WPVulnerability candidate from sync-wpvuln to merge"),
    allow_bulk_add: bool = typer.Option(
        False, "--allow-bulk-add", help="Lift the cap on new WPVulnerability rows (first bootstrap only)"
    ),
) -> None:
    """Build full.json, index.json and checksums from the previous release plus today's patch."""
    from plecost_db import release

    try:
        result = release.build_release(
            patch, state_dir, out_dir, base_url, keys_dir, previous_base or base_url, mark_signed,
            extra=extra, allow_bulk_add=allow_bulk_add,
        )
    except ReleaseError as e:
        console.print(f"[red]build-release failed: {e}[/red]")
        raise typer.Exit(1)
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as fh:
            fh.write(f"published_today={'true' if result.published_today else 'false'}\n")
    console.print(result)


@app.command("sign-index")
def sign_index(index: Path = typer.Option(..., "--index", help="index.json to sign")) -> None:
    """Write index.json.sig. The PKCS8 PEM comes from the PLECOST_DB_SIGNING_KEY environment variable."""
    from plecost_db import release

    pem = os.environ.get("PLECOST_DB_SIGNING_KEY", "")
    if not pem.strip():
        console.print("[red]PLECOST_DB_SIGNING_KEY is empty[/red]")
        raise typer.Exit(1)
    try:
        sig = release.sign_index(index, pem.encode())
    except ReleaseError as e:
        console.print(f"[red]sign-index failed: {e}[/red]")
        raise typer.Exit(1)
    console.print(f"wrote {sig}")


@app.command("verify-release")
def verify_release(
    out_dir: Path = typer.Option(..., "--out-dir"),
    keys_dir: Path = typer.Option(Path("keys"), "--keys-dir"),
) -> None:
    """Verify signature, checksums and shas of a built release (env PLECOST_DB_VERIFY_KEY replaces the keys dir)."""
    from plecost_db import release

    try:
        release.verify_release(out_dir, _load_keys(keys_dir))
    except ReleaseError as e:
        console.print(f"[red]verify-release failed: {e}[/red]")
        raise typer.Exit(1)
    console.print("[green]release verified[/green]")


if __name__ == "__main__":
    app()
