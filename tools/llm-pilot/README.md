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
