# Methodological decisions

Format: **ID – decision** · reason · date · who. Mark proposals as *(proposed)* until the group agrees.

## General

- **G1 – Platform `linux/amd64`, images pinned by digest** · every tool scans identical content · 2026-11 · group
- **G2 – One snapshot date for scans, EPSS and KEV** (`config.json`) · results comparable and reproducible · *(proposed, date to agree)*

## Block A – Scanning

- *(to be filled in by the Block A owner: scanner versions, database update, how GHSA IDs are handled, duplicates…)*

## Block B – Enrichment & prioritisation

- **B1 – CVSS source: NVD API 2.0, v3.1 base score, fallback to v3.0, otherwise missing** · one consistent source for all scanners; v4.0 and v2 are **not** mixed in (different scales). Pilot (3 images, Trivy, EPSS 2026-11-30): 747 of 1,444 CVEs (52%) had a v3 score; 668 of the 697 without one are 2026 CVEs still in NVD status *Received/Awaiting Analysis*, only 31 had v4.0 only and 22 v2 only, so a v4/v2 fallback would add little. Coverage is reported as a limitation · *(proposed, reviewed in pilot #9)* · Sira
- **B2 – EPSS score taken on the snapshot date** (historical scores via the FIRST API/daily file) · avoids using information from after the scan · *(proposed)* · Sira
- **B3 – KEV membership = listed in the CISA catalogue with `dateAdded` ≤ snapshot date** · ground-truth proxy for real-world exploitation; KEV under-reports exploitation (limitation) · *(proposed)* · Sira
- **B4 – Unit of ranking = unique CVE per image and scanner** (a CVE affecting several packages counts once) · *(proposed)* · Sira
- **B5 – Ties:** CVSS ranking → EPSS, then CVE ID; EPSS ranking → CVSS, then CVE ID · deterministic results · *(proposed)* · Sira
- **B6 – Missing values go last** in the ranking that uses them · conservative: an unscored CVE is never pushed into the top-k. Pilot: 481 CVEs (33%) had neither CVSS nor EPSS, so B10 checks the effect · *(proposed, reviewed in pilot #9)* · Sira
- **B7 – Criterion `cvss7_epss`:** CVEs with CVSS ≥ 7.0 ranked by EPSS, followed by the remaining CVEs ranked by EPSS · all three lists have the same length · *(proposed)* · Sira
- **B8 – KEV recall@k = KEV CVEs in top-k / KEV CVEs in that image–scanner list**, k = 10 and 20; lists with no KEV CVE are excluded from the recall and reported separately; summary = mean over images and pooled recall. **Complementary metric: KEV rank** = position of every KEV CVE in each ranking (median, mean, worst per scanner × criterion; `results/kev_ranks*.csv`), because KEV CVEs are rare in container images and recall@k is very noisy with few hits. Pilot: 1 KEV CVE in 3 images (CVE-2026-123158 in python): rank 57 by CVSS, rank 1 by EPSS and by cvss7_epss · *(proposed, reviewed in pilot #9)* · Sira
- **B9 – Non-CVE IDs (GHSA…, TEMP-…) without a CVE alias are excluded from enrichment; their number is reported per scanner** · NVD/EPSS/KEV are keyed by CVE. Pilot: 541 of 4,441 Trivy findings were Debian `TEMP-` IDs and 2 were GHSA · *(proposed, depends on Block A – see #7)* · Sira
- **B10 – Sensitivity analysis on scored CVEs only** (`b5_prioritise.py --scored-only`: CVEs with both CVSS v3 and EPSS) · shows whether conclusions depend on how missing values are handled (B6) · *(proposed)* · Sira

## Block C – Analysis

- *(to be filled in by the Block C owner)*
