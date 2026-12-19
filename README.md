# plecost-db

CVE patch feed builder for [Plecost](https://github.com/Plecost/plecost), the WordPress security scanner.

This repository generates the daily CVE feed that Plecost consumes. End users do not need it: they get the data through `plecost update-db`.

## Commands

| Command | Description |
|---------|-------------|
| `plecost-db sync-feed` | Read the NVD JSON 2.0 data feeds and write today's JSON patch |
| `plecost-db build-release` | Fold the patch into the previous release: `full.json`, `index.json`, checksums |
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
- `state/` is committed by the workflow after each published release; that daily commit also keeps the repo active so GitHub never disables the schedule.

## Automatic backfill

If `state/sync.json` is more than 8 days behind the modified feed, `sync-feed` reads every yearly feed by itself. `--backfill-since <ISO date>` forces it. A run is capped by a byte budget: when it is cut, the rest is picked up by the next daily run.

## Workflow

`.github/workflows/update-cve-db.yml` runs daily at 03:17 UTC and on demand.

- `build` job (no environment, read-only): `sync-feed`, `build-release`, then sign and verify with a throwaway key.
- `publish` job (Environment `db-release`, `main` only, never on a dry run): signs with the production key, verifies, uploads patch and `full.json` first and the index last, then commits `state/`.
- Manual run: `workflow_dispatch` with `dry_run=true` builds everything and uploads the result as the `release` artifact without publishing; it works from any branch.
- Actions are pinned by commit SHA; dependencies are installed with `uv sync --frozen` from the committed `uv.lock`.

## Keys

- Only the public key is in the repo: `keys/index-signing-<key_id>.pub` (see `keys/README.md`).
- The private key is the secret `PLECOST_DB_SIGNING_KEY` in the GitHub Environment `db-release` (deployment branch policy: `main`). It is never committed and never regenerated.
- A dry run signs with an ephemeral key generated in the job and verifies with it (`PLECOST_DB_VERIFY_KEY`, base64 raw public key, replaces `keys/` when set).

## Dry run locally with act

Docker context `lighter` only, never Docker Desktop.

```bash
export DOCKER_HOST=unix:///Users/cr0hn/.lighter/docker.sock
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
  -s PLECOST_DB_SIGNING_KEY="$(cat "$S/test.pem")" \
  --env PLECOST_DB_VERIFY_KEY="$(cat "$S/test.pub.b64")" \
  -P ubuntu-latest=catthehacker/ubuntu:act-24.04 \
  --artifact-server-path "$S/artifacts"
```

Add `--container-architecture linux/amd64` if setup-python fails on arm64. act proves the steps end to end against live NVD, wordpress.org and the live release, and the sign/verify chain; the `publish` job shows as skipped. It cannot prove branch protection on the state push, the real secret matching `keys/*.pub`, upload rate limits, the concurrency group or the schedule.

## Tests

```bash
make check    # mypy --strict + pytest
```

## License

Same as Plecost: [PolyForm Noncommercial License 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0/).

**Author:** Dani (cr0hn) - [cr0hn@cr0hn.com](mailto:cr0hn@cr0hn.com)
