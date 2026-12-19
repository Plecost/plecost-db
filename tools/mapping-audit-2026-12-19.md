# Mapping audit, 2026-12-19

Branch `feat/feed-sync-hardening`. Inputs: backfill `full.json` (38,050 rows), `state/wporg.json`, WPVulnerability (`/plugin/{slug}/`, UA `plecost-db (+https://github.com/Plecost/plecost-db)`, concurrency 4) for the 100 most-installed slugs of the CVE universe (wp.org `browse=popular`, intersected with `wporg.json`) plus 28 generic-word slugs. Touched CVEs were re-downloaded from the NVD API (72 records, 6 s apart) and re-mapped with `parse_cve` + `map_cve` and the real `wporg.json` oracle. A full re-map of the feeds is not possible offline: the counts below are exact for the CVEs re-downloaded and a lower bound for the rest.

## Root causes

1. `_build_targets` accepted a CPE product whenever `oracle.kind(canonical(product))` was a confirmed wp.org slug. That only proves a plugin with that slug exists, not that it is the CPE's product. Once a CPE target existed, the advisory's own slug (packageName / reference URL) was never consulted. `website_builder` (Elementor), `seo` (Rank Math), `file_manager` (wp-file-manager), `live_chat` (3CX) all hit unrelated wp.org plugins.
2. CPE `sw_edition` (`lite` / `pro`) was ignored: Pro and free matches of one product were merged by `_hull` (widest range), so the Pro fix version (3.8.7.1) became the free plugin's range.
3. A Pro/Premium product name (CNA product or "The X Pro plugin for WordPress") was mapped to the free slug.
4. A description with one bound per edition ("X before 1.3.28 (and X Pro before 3.8.7.1)") was dropped as ambiguous, leaving the structured range, which lumps editions.
5. Reference patterns missed `plugins.trac.wordpress.org/changeset?...new=REV%40slug%2F...` and `patchstack.com/database/vulnerability/<slug>/...`: 414 of the 804 single-CPE vs single-reference conflicts were invisible without them.

## Error classes

| Class | Rows / CVEs found | Fixed |
|-------|-------------------|-------|
| A. Lone CPE slug is a different wp.org plugin, advisory reference names the right one (elementor, seo-by-rank-math, wp-file-manager, ewww-image-optimizer, saphali-woocommerce-lite, ...) | 804 CVEs where the only CPE slug differs from the only reference slug; sample of 40: ref correct in all but 2 doubtful (both closed duplicates) | Yes (ref wins; `candidates` / tests / gold) |
| B. Same, no reference to disambiguate | 68 (vendor, product) pairs with >= 2 agreeing refs elsewhere, 9 more with WPVulnerability evidence; ~21 of 37 website-builder rows had no ref | Yes for the 77 listed pairs (`CPE_SLUG_ALIASES`); others open |
| C. CPE pair that is another vendor's plugin, real slug unknown (wpbakery:page_builder 14 rows, 10web:slider 9, ays-pro:popup_box 10, ...) | 10 pairs, >= 3 CVEs each, 0 listed by WPVulnerability under that slug | Yes (`CPE_NOT_THAT_SLUG`, falls to later tiers or unmapped) |
| D. Pro CPE edition merged into free range (duplicator CVE-2020-11738, Duplicator Pro CVE-2023-33309) | edition only visible in raw CPE; 1 free + 1 pro seen | Yes |
| E. Pro/Premium product name mapped to the free slug | 253 rows match the title/description heuristic (140 CPE, 60 nvd-reference, 53 nvd-affected); includes Elementor Pro (3 CVEs), Bit Form Pro, WP All Export Pro, ACF Pro, Cooked Pro | Yes (premium-unresolved, or the pro slug when a reference names it) |
| F. Description with one bound per edition | CVE-2020-11738, CVE-2023-6114 | Yes |
| G. Generic-word slugs: top 50 by rows are all real plugins; collisions are in the long tail (file-manager, seo, live-chat, page-builder, popup, slider, gallery, video-gallery: WPVulnerability has 0 or few CVEs for them) | 134 slugs with >= 2 CPE vendors checked | Mostly via A-C; no-reference, unknown-alias pairs remain |
| H. Multi-plugin advisories ("Multiple plugins ... Magnific Popup", Freemius) map to the first reference slug only (CVE-2024-5647 bold-page-builder, CVE-2024-13362 add-search-to-menu) | seen in 2 of 20 sampled disagreements | No |
| I. NVD config lists two products where WPVulnerability lists one (CVE-2013-2010: wp-super-cache next to w3-total-cache) | 1 | No (NVD is the source of truth) |
| J. WPVulnerability-merged rows can carry NVD-rejected CVE ids (CVE-2021-4342 has 4 rows, NVD status Rejected, `rejected_cves` is empty) | 1 confirmed, scale unknown (502 WPV rows) | No: needs a rejected check in the wpvuln merge |
| K. CVE-2022-2654 | see below | Verified correct for the plugin; theme not mapped |

## The three reported CVEs

- CVE-2021-24891, CVE-2022-29455: root cause 1 (and the missing reference for 24891). Now `elementor` (alias `elementor:website_builder`; 29455 also via `wordpress.org/plugins/elementor/`).
- CVE-2020-11738: root cause 2 and 4. Now `duplicator < 1.3.28`.
- CVE-2022-2654: the advisory (WPScan) covers theme Classima < 2.1.11 and plugins Classified Listing < 2.2.14, Classified Listing Pro < 2.0.20, Store & Membership < 1.4.20, Classima Core < 1.10. Only Classified Listing is on wordpress.org (oracle confirms it). Row `classified-listing < 2.2.14` matches the advisory; the Pro range (2.0.20) is lower than the free one so the hull is right by luck. Classima theme and the premium plugins stay unmapped (not on wp.org, CPE slug unconfirmed). Gold fixture added as the current correct behaviour.

## Before / after (CVEs re-downloaded and re-mapped)

| Slug | Before | After | Detail |
|------|--------|-------|--------|
| website-builder | 38 rows | 1 | 34 moved to elementor, 3 Elementor Pro CVEs premium-unresolved (CVE-2024-2120, -4107, -8494); the remaining one (CVE-2025-58033, packageName tier) is kept |
| elementor | 19 | 53 | 19 untouched (not re-downloaded, mapped by packageName/reference) + 34 |
| duplicator | 14 | 13 | CVE-2023-33309 (Pro) moved to `duplicator-pro`; ranges fixed for CVE-2020-11738 (3.8.7.1 to 1.3.28) and CVE-2023-6114 (4.5.14.2 to 1.5.7.1); 4 older rows re-checked unchanged |
| classified-listing (CVE-2022-2654) | < 2.2.14 | < 2.2.14 | unchanged, correct |

Other CVEs changed by the same rules in the re-mapped sample: CVE-2016-20010 and CVE-2020-36750 image-optimizer to ewww-image-optimizer, CVE-2018-16966 file-manager to wp-file-manager, CVE-2020-11514 seo to seo-by-rank-math, CVE-2022-46851 and CVE-2023-41805 starter-templates to astra-sites, CVE-2023-23999 google-analytics-dashboard to google-analytics-for-wordpress, CVE-2024-8850 mailchimp to mailchimp-for-wp, CVE-2023-25788 and CVE-2023-32575 woocommerce to the add-on slugs, CVE-2023-6630 contact-form-7 to contact-form-7-dynamic-text-extension, CVE-2024-43250 bit-form to bitformpro.

## WPVulnerability cross-check (100 slugs)

Ours 1,208 CVE-slug pairs, WPVulnerability 1,545, both 1,181 (97.8% of ours). Disagreements: ours-only 27 (26 attributed nowhere else), WPVulnerability-only 364 (87 where we attribute the CVE to another slug, 277 not in our data at all, a coverage gap not investigated). Of the 87, 80+ were class A/B (fixed); the rest read by hand: CVE-2023-33999 and CVE-2021-34650 are WPVulnerability being wrong (NVD names wp-mail-log, the trac URL names smart-id); CVE-2013-2010 (class I), CVE-2024-5647 (class H), CVE-2021-4342 (class J).

## Not done

- Re-run of the backfill (impossible offline): `full.json` in the scratch dir still has the old rows until the next sync-feed run.
- No raw-feed measurement of how many Pro editions exist in CPEs; rule is by `sw_edition` and name.
- Process note: one `pkill -P $$ -f` and one `kill $(pgrep -f ...)` were used to stop my own download script.
