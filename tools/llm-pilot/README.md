# LLM slug-mapping pilot: inputs and ground truth

Question: can an LLM map WordPress CVEs that the deterministic mapper leaves as `premium-unresolved` to the right wordpress.org slug?

## Method
- Population: re-ran `nvd.iter_feed` + `mapping.map_cve` (oracle = `wporg.json` of the backfill) over the NVD 2026 yearly and modified feeds (2026-12-19); 2924 CVEs came out `premium-unresolved`. Seeded sample: sort ids, `random.Random(7).shuffle`, first 100.
- `inputs.jsonl` (no answers): `cve_id`, `description`, `references`, `affected` (vendor/product/packageName), `search_terms` (names the mapper extracted), `candidates` (up to 8: 5 plugins + themes from `query_plugins`/`query_themes` search, fields slug,name,active_installs; UA `plecost-db-research`, concurrency 4). Note: wordpress.org search never returns closed plugins.
- `truth.jsonl`: `slug` + `type` (or `none`), `evidence` URL, `closed` flag. Decided by hand from the wordpress.org plugin page/API (name, author, current version vs the CVE's fixed/affected version, changelog spot checks via WebFetch) and the advisory/vendor links in the CVE; never from the candidate list alone. Caveat: wpscan.com advisories are behind Cloudflare and r.jina.ai was rate-limited, so wpscan-only CVEs were matched on name + version consistency, not by reading the advisory.

## Counts (100 CVEs)
- Truth on wordpress.org: 79 (all plugins; 5 of them closed plugins: logmytrip, advance-guest-post, insurify, file-media-renamer, wp-businessdirectory).
- Truth `none`: 21 (premium/CodeCanyon/vendor-only or theme not on wp.org; 4 of them, CVE-2026-113617, -94235, -103325, -85004, are "no wp.org plugin found" and could be removed/unlisted plugins rather than premium).
- Truth slug present among `candidates`: 73 of 79 (92%). Misses: 5 closed plugins (search excludes them) + CVE-2026-86797 (`b-pricing-table`).
- 5 inputs have zero candidates.
- Traps: wp.org lite plugin with the same name as the premium product (wpDataTables, ARForms, LoginPress Pro, Slider Revolution); add-ons of a free plugin (Give P2P).

## Results (2026-12-19)

Graded against `truth.jsonl` (79 CVEs with a wordpress.org slug, 21 `none`) with `grade.py`.

| Arm | Correct | Wrong | Abstained correctly | Missed | Precision | Recall |
|---|---|---|---|---|---|---|
| Deterministic (`det_arm.py`: wp.org candidate accepted only if WPVulnerability lists that exact CVE for it) | 72 | 2 | 19 | 7 | 97.3% | 91.1% |
| Haiku, blind (inputs only, Claude Code Haiku subagent, not the API) | 72 | 1 | 20 | 7 | 98.6% | 91.1% |
| Both agree (accept only when the two arms give the same slug) | 71 | 0 | - | 8 | 100% | 89.9% |
| Deterministic, Haiku fallback where deterministic abstains | 73 | 2 | - | 6 | 97.3% | 92.4% |

- The arms agree on 71 of the 72 CVEs both answered; all 71 are correct.
- The only disagreement is CVE-2026-85004 (Popup Maker): deterministic `popup-maker-wp`, Haiku `popup-maker`, truth `none` (the labeller marked this truth as uncertain).
- Haiku adds 1 CVE the deterministic arm misses (CVE-2026-14238 `vitepos-lite`, correct).
- The 7 CVEs both miss are closed plugins (absent from wp.org search) and `b-pricing-table`.
- The deterministic arm's two "wrong" answers (CVE-2026-8322 `wpdatatables`, CVE-2026-85004 `popup-maker-wp`) are both cases where the hand label is `none`; not re-verified.
- Not measured yet: API cost/latency (no API key yet) and Haiku run through the API with a fixed prompt.

## Production path (2026-12-19)
`new_arm.py` replays the 100 inputs through `plecost_db/recover.py` (live wordpress.org search of the `search_terms`, live WPVulnerability) and gives the same answers as `det_arm.py`: correct=72 wrong=2 abstain_ok=19 missed=7 (same two wrong, CVE-2026-8322 and CVE-2026-85004). Cost of those 100 CVEs: 200 wordpress.org searches and about 410 distinct WPVulnerability requests.
