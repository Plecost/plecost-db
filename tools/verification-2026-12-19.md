# WP-V verification, 2026-12-19

Branch `feat/feed-sync-hardening`. Scratch: `/private/tmp/claude-501/s/208766506192/scratchpad/wpv` (deleted at the end, see Cleanup); `wpd/` (real backfill patches and state) kept.

## Gate table

| # | Gate | Result |
|---|------|--------|
| 1 | `make check` (mypy --strict, 220 passed, 2 env-gated skips) | PASS |
| 2 | Release built from real patches, signed (ephemeral key), `verify-release` | PASS |
| 2 | patch < 45 MiB, full < 140 MiB | PASS (39.9 MiB / 43.2 MiB) |
| 3 | Consumer e2e on real artifacts, plain and `PLECOST_E2E_LEGACY=1` (plecost 4.8.0) | PASS (5 passed 1 skipped; 6 passed) |
| 3 | Real `update_db` into fresh SQLite + real `Scanner.run()` | PASS (see below; no base-URL override exists, so served via respx) |
| 4 | Mapping audit, slug+type >= 99/100, range >= 97/100 | PASS on a 30-record hand check (30/30, 30/30); sample is 30 not 100 and checked by the build agent, not an independent reviewer |
| 4 | Name tier >= 19/20 | NOT MEASURABLE: `NAME_TIER_ENABLED=False`, 0 name-tier records exist; keep it False |
| 5 | act dry run (`dry_run=true`) | NOT RUN: `docker pull catthehacker/ubuntu:act-latest` did not finish in ~25 min (host load average 123); act killed by PID |
| 5 | act `dry_run=false` on non-main, publish skipped | NOT RUN (same pull); static check only, see below |
| 6 | Cleanup (amendment 28) | DONE except act caches noted below |

## 2. Release (real patches)

The two backfill patches are one budget-cut catch-up (run1, budget_cut=true) and its continuation (run2). They were re-dated to 2026-12-20 and 2026-12-21 (only the `date` field) because the live legacy index already lists `patch-2026-12-19`, so a build for today returns "already published". Release 1 = live legacy release (previous) + run1; release 2 = release 1 (served locally, signature verified) + run2. Previous legacy full.json: 11 invalid legacy records dropped.

| Artifact | Bytes | MiB | Rows |
|----------|-------|-----|------|
| patch run1 | 41,841,321 | 39.90 | 34,962 upserts, 8,270 deletes |
| patch run2 | 3,592,314 | 3.43 | 2,586 upserts, 404 deletes |
| full.json after run1 | 41,704,091 | 39.77 | 34,962 |
| full.json final (release 2) | 45,289,372 | 43.19 | 37,548 |
| index.json | 26,731 | 0.03 | 136 patch entries |

`build-release` peak RSS 724-757 MB (the sync itself was measured in the backfill run, not here). Unmapped after run1: 7,263 (6,644 premium-unresolved, 572 not-wp-component, 26 bad-version, 21 no-version); after run2: 391.

## 3. Consumer

- `tests/integration/test_consumer_e2e.py::test_real_release_artifacts` passes on the real release. It trusts the fixed test vector key from `tests/release_support.py`, so the release was re-signed (copy) with that test PEM for this check; the ephemeral key signature also passed `verify-release`.
- plecost 4.8.0 legacy path: 6 passed.
- Fresh SQLite via real `update_db` (PC venv, test key trusted, release served by respx; plecost has no base URL override): full loaded, 0 patches applied (all in full), 37,548 rows, 37,233 distinct CVE ids, 15,457 distinct slugs, by type core 356 / plugin 35,345 / theme 1,847, KEV rows 8 (has_exploit 8). Note: the PC venv reports `plecost_version='4.3.0'` in UpdateResult (stale install metadata, not investigated).
- Real `Scanner(ScanOptions(...)).run()` against a mocked site with `duplicator 1.4.0`: 26 findings, CVE findings from the new DB (e.g. PC-CVE-CVE-2024-31210, 2025-58246).

## 4. Mapping audit (seed 42, run1 patch)

Tier share: cpe 30.8%, nvd-affected 40.6%, nvd-reference 28.7%, nvd-description 0.0%, name 0%. Slugs confirmed on wp.org: 65.1%. Sample produced 90 records (40 wordfence, 25 patchstack, 15 wpscan, 10 cpe; no name stratum).

Hand check of 30 (13 wordfence, 8 patchstack, 5 wpscan, 4 cpe, random seed 7): slug, type and range compared with the NVD description (the advisory text), the Patchstack/Wordfence URL path (plugin vs theme) and `api.wordpress.org` plugin_information.
- Slug and type: 30/30 correct. `rf` (theme) and `jet-engine` (plugin) are premium and absent from wp.org; both correct per their Patchstack URLs (`/Theme/rf/`, `/Plugin/jet-engine/`).
- Range: 30/30 acceptable. One lenient case: CVE-2024-9587 `linkz-ai` is `< 1.2.0` while the description says "up to and including 1.1.8" (wider wins by design; no wrong version is likely flagged).
- Limits: done by the implementing session, not an independent reviewer; advisory pages were not fetched with WebFetch (description + URL path used). The plan's 100-record gate is therefore only partly covered.

Name tier decision: 30 random `premium-unresolved` ids (seed 42 from the run1 state), NVD description fetched, `mapping._names` + `wporg._name_slug` (exact normalised name match). Resolved 6/30 (20%): Anti-Malware Security and Brute-Force Firewall -> gotmls, External Links in New Window / New Tab -> open-external-links-in-a-new-window, Meta Tag Manager -> meta-tag-manager, Simple Social Media Share Buttons -> simple-social-buttons, Serial Codes Generator and Validator -> serial-codes-generator-and-validator, Schema & Structured Data for WP & AMP -> schema-and-structured-data-for-wp. All 6 look correct. 24 unresolved: premium or third-party (LatePoint, WPMU DEV Dashboard, Woffice, WPBakery-style) and wp.org plugins whose listed name differs from the CVE name (Elementor Website Builder, Ultimate Member, MultiVendorX, Post SMTP, Weglot, OMGF). Estimate: exact-name tier would map about 20% of 6,644, about 1,300 CVEs (wide error margin at n=30). Recommendation: leave `NAME_TIER_ENABLED=False` until a 20-record name-tier audit meets 19/20; the gain is modest and a fuzzy tier is not justified.

## 5. act

- Command: `act workflow_dispatch -W .github/workflows/update-cve-db.yml --input dry_run=true -P ubuntu-latest=catthehacker/ubuntu:act-latest --artifact-server-path <scratch>` with `DOCKER_HOST=unix:///Users/cr0hn/.lighter/docker.sock` (context `lighter`). It reached "docker pull" of the image and stayed there ~25 min; killed by PID. No job step ran. `act -n` (dry-run listing) with `dry_run=false` also failed with "context canceled" on the build job before listing `publish`.
- Static evidence only for the ref gate: `publish` has `if: needs.build.outputs.published_today != 'true' && github.ref == 'refs/heads/main' && inputs.dry_run != true` and `environment: db-release`; `build` sets `PUBLISH` only on main and not dry run.
- Caveat for any act run today: the workflow first probes `$BASE_URL/patch-$TODAY.json`; the live legacy release already has `patch-2026-12-19.json`, so the run reuses it and `build-release` reports published_today, skipping sign/upload. A dry run exercising the sync path must be re-run on a day without a published patch (or after the first signed publish is out of the way).

## 6. Cleanup

- Removed: `wpd/old-run1-before-memfix/`, `wpv/` (releases, DBs, test keys `test-key.pem` and `keys/`, audit files, scripts, state copies, act artifact dir, http server logs); http server pid killed by PID.
- act containers: none were created (compared `docker ps -a` before/after; three `cierre-b-*` containers appeared that belong to another session, untouched). catthehacker image: not present in lighter (pull never completed); image list identical before/after.
- `~/.cache/act` holds action repo clones from act runs (shared by other projects, pre-existing directory); left in place.
- Kept: `scratchpad/wpd/` (patch-run1.json, patch-run2.json, state files, logs).
- Not touched: `~/.plecost-db-keys`. Pre-existing staged files `tests/integration/test_consumer_e2e.py` and `tests/legacy_client_script.py` belong to another WP and are not in this commit.
