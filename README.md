# plecost-db

CVE patch feed builder for [Plecost](https://github.com/Plecost/plecost), the WordPress security scanner.

This repository generates the daily CVE feed that Plecost consumes. End users do not need it: they get the data through `plecost update-db`.

## Commands

| Command | Description |
|---------|-------------|
| `plecost-db sync-feed` | Read the NVD JSON 2.0 data feeds and write today's JSON patch |
| `plecost-db sync-wpvuln` | Sweep today's slice of WPVulnerability into a candidate file (never touches the state) |
| `plecost-db promote-wpvuln` | Record the swept slugs of an uploaded candidate in `state/wpvuln.json` |
| `plecost-db build-release` | Fold the patch (plus the optional `--extra` WPVulnerability candidate) into the previous release: `full.json`, `index.json`, checksums |
| `plecost-db sign-index` | Write `index.json.sig` (ed25519) from `PLECOST_DB_SIGNING_KEY` |
| `plecost-db verify-release` | Check signature, checksums and shas of a built release |

```bash
uv sync --frozen
uv run plecost-db sync-feed --state-dir state --output-patch work/patch.json [--backfill-since 2026-04-01]
```

Any download, checksum or parse error fails the command; nothing is swallowed into an empty patch.

## State files (committed under `state/`)

- `state/sync.json`: high-water mark (`last_modified`), feed sha, last run counts and the unmapped CVEs.
- `state/wporg.json`: cache of wordpress.org slug lookups (positives never expire, misses are re-checked after 30 days).
- `state/wpvuln.json`: last-fetch date per `plugin:<slug>` / `theme:<slug>` swept from WPVulnerability (no ETags). Promoted only by the publish job after both uploads, like `sync.json`.
- `state/` is committed by the workflow after each published release; that daily commit also keeps the repo active so GitHub never disables the schedule.

## Automatic backfill

If `state/sync.json` is more than 8 days behind the modified feed, `sync-feed` reads every yearly feed by itself. `--backfill-since <ISO date>` forces it. A run is capped by a byte budget: when it is cut, the rest is picked up by the next daily run.

## WPVulnerability

Vulnerability data from [WPVulnerability](https://www.wpvulnerability.net/) (CC0). It adds plugin and theme vulnerabilities NVD does not cover, as rows with `cpe_vendor="wpvulnerability"` and `match_confidence` 0.9. NVD always wins on a shared CVE id, with one exception: an NVD row with no lower bound (open start, `from n/a through X`) takes the lower bound of the WPVulnerability row of the same CVE id and slug (NVD's upper bound is always kept; if the WPVulnerability start is not below the NVD end, or a version does not parse, the NVD row stays as is and a warning is logged). Entries without a CVE get a stable `WPV-` id.

- Sweep: the universe is the slugs in `state/wporg.json` (slugs absent from wordpress.org, i.e. premium products such as revslider or flatsome, are fetched as plugin and as theme) plus those already in `state/wpvuln.json`. Each slug is re-fetched every 7 days, so a daily run takes `ceil(N/7)` of them, oldest first (4 requests at a time).
- Every response is validated (slug echo, https links on allowlisted hosts, control characters stripped, lengths capped) because our signature covers it afterwards. More than 20% failed slugs, or more than 30% of the existing rows of the swept slugs changing, fails the run instead of publishing.
- Recovery of `premium-unresolved` CVEs (`plecost_db/recover.py`, no LLM): `sync-feed` keeps those CVEs and their product names in `state/sync.json` (`unresolved`) until NVD maps or rejects them. `sync-wpvuln` takes up to 100 per run, oldest attempt first, searches wordpress.org for the name (5 plugins + 3 themes, cached in `state/wporg.json` `candidates`) and accepts a candidate only if WPVulnerability lists that exact CVE id for it: one such candidate gives its WPVulnerability row (slug and range from WPVulnerability), two or more are ambiguous and give nothing. Attempts are recorded in `state/wpvuln.json` (`recovery`); a recovered CVE is not tried again, the others are retried every 7 days. Measured on 100 hand-labelled CVEs: 72 correct, 2 doubtful, 26 abstained (`tools/llm-pilot/`). Cost per run: up to ~200 wordpress.org searches and ~400 WPVulnerability requests (about 6 per CVE) while the backlog drains, a few per day after.
- First release (bootstrap, once): `plecost-db sync-wpvuln --full` sweeps the whole universe (ignoring the 1/7 rotation and the daily 4 MiB budget) and drains the whole recovery queue (no 100/run cap). Run it from the workflow (see Workflow, "First release"). Same politeness as a daily run (4 requests at a time, 4 attempts with backoff, 20% failure limit). Expected size: ~15.6k slugs x 2 kinds (slugs absent from wordpress.org are fetched as plugin and as theme; the real count comes from `state/wporg.json`) plus ~6.3k recoveries at ~6 WPVulnerability requests and up to 2 wordpress.org searches each, i.e. roughly 70k requests. Measured on 15 popular plugins against the real API: 0.4 s for 15 requests (~30 ms of wall time per request at concurrency 4, large responses included), so measured end to end with act on 2026-12-20: about 7 min for the ~23k-key universe; the full run job has a 3 h timeout. Expect ~0.44 new rows per slug (~14k rows, ~20 MB) in the candidate, which is why `build-release` needs `--allow-bulk-add` there; the 45 MiB patch gate still applies.
- The sweep runs only on a day that builds a fresh patch (never when an uploaded patch of today is reused) and is best effort: if it fails the release is built from NVD alone.

## Workflow

`.github/workflows/update-cve-db.yml` runs daily at 03:17 UTC and on demand.

- `build` job (no environment, read-only): `sync-feed`, `sync-wpvuln` (continue-on-error), `build-release` (`--extra` only if the candidate exists), then sign and verify with a throwaway key.
- `publish` job (Environment `db-release`, `main` only, never on a dry run): signs with the production key, verifies, uploads patch and `full.json` first and the index last, then promotes the WPVulnerability state and commits `state/`.
- Manual run: `workflow_dispatch` with `dry_run=true` builds everything and uploads the result as the `release` artifact without publishing; it works from any branch.
- First release (WPVulnerability fully swept, recovery queue drained): after the NVD backfill works, run the workflow from `main` with `wpvuln_full=true` on a later day than the NVD backfill, never in the same run: measured with act on 2026-12-20, backfill plus full sweep in one run makes a 58.99 MB patch, over the 45 MiB gate (deployed clients refuse patches over 50 MiB). Day 1: normal run with `backfill_since` (~40 MiB patch). Day 2: `wpvuln_full=true` (~19 MB). That run alone passes `--full` to `sync-wpvuln` and `--allow-bulk-add` to `build-release`, the build timeout is 3 h, and the sweep step is not best effort: if it fails or today's patch was already uploaded (no sweep), the build fails instead of publishing NVD alone; fix and rerun. `dry_run=true` together with it rehearses everything without publishing (it still hits the real API, so do it once). Daily runs afterwards go back to the 1/7 slice. Nothing is promoted if the publish job does not finish, so a failed run can simply be repeated.
- Actions are pinned by commit SHA; dependencies are installed with `uv sync --frozen` from the committed `uv.lock`.

## Keys

- Only the public key is in the repo: `keys/index-signing-<key_id>.pub` (see `keys/README.md`).
- The private key is the secret `PLECOST_DB_SIGNING_KEY` in the GitHub Environment `db-release` (deployment branch policy: `main`). It is never committed and never regenerated.
- A dry run signs with an ephemeral key generated in the job and verifies with it (`PLECOST_DB_VERIFY_KEY`, base64 raw public key, replaces `keys/` when set).

## Dry run locally with act

Docker context `lighter` only, never Docker Desktop. The default `~/.docker/config.json` has `credsStore: desktop`, which hangs the image pull: use a scratch `DOCKER_CONFIG` containing `{}`.

```bash
export DOCKER_HOST=unix:///Users/cr0hn/.lighter/docker.sock
export DOCKER_CONFIG=$(mktemp -d); echo '{}' > "$DOCKER_CONFIG/config.json"
S=$(mktemp -d); mkdir -p "$S/artifacts"
uv run --no-project --with 'cryptography>=42' python - "$S" <<'PY' > "$S/test.pub.b64"
import base64, sys
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
k = Ed25519PrivateKey.generate()
open(sys.argv[1] + "/test.pem", "wb").write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))
print(base64.b64encode(k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).decode())
PY
act workflow_dispatch -W .github/workflows/update-cve-db.yml \
  --input dry_run=true \
  --env PLECOST_DB_VERIFY_KEY="$(cat "$S/test.pub.b64")" \
  -P ubuntu-latest=catthehacker/ubuntu:act-24.04 \
  --container-daemon-socket - \
  --artifact-server-path "$S/artifacts"
```

`--container-daemon-socket -` is required: act would otherwise bind-mount the lighter socket into the job container and fail. No `-s PLECOST_DB_SIGNING_KEY` is needed: the `build` job always signs with its own ephemeral key (only `publish`, skipped in a dry run, reads the secret), so `test.pem` is not used here. Add `--container-architecture linux/amd64` if setup-python fails on arm64. If the live release already has today's patch the build ends with `published_today=true` and sign/verify and the artifact upload are skipped: to exercise them, run from a clone whose `origin` points at a repository with no `db-patches` release. A first full sweep (`--input wpvuln_full=true`) works the same way. act proves the steps end to end against live NVD, wordpress.org and the live release, and the sign/verify chain; the `publish` job shows as skipped. It cannot prove branch protection on the state push, the real secret matching `keys/*.pub`, upload rate limits, the concurrency group or the schedule.

## Tests

```bash
make check    # mypy --strict + pytest
```

## License

PolyForm Shield License 1.0.0, same as Plecost. The [LICENSE](LICENSE) file is the binding text; this is a plain-language summary only. The license also covers the published database release assets (`index.json`, `full.json`, patches), not just this code.

**Free:** personal use; internal use by any company; security professionals and consultancies using Plecost in paid audits for their clients; research and education; redistribution with the license and notices.

**Needs a commercial license:** offering Plecost or a product built on it as a scanning product or service (SaaS, managed scanning, hosted API); selling or bundling it into a commercial product; using the vulnerability data (the published release files) to feed another scanner, API, feed or database.

Commercial licensing: **daniel@danielalfocea.com**

**Author:** Dani (cr0hn) - [cr0hn@cr0hn.com](mailto:cr0hn@cr0hn.com)
