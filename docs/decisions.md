# Methodological decisions

Format: **ID – decision** · reason · date · who. Mark proposals as *(proposed)* until the group agrees.

## General

- **G1 – Platform `linux/amd64`, images pinned by digest** · every tool scans identical content · 2026-11 · group
- **G2 – One snapshot date for scans, EPSS and KEV** (`config.json`) · results comparable and reproducible · *(proposed, date to agree)*

## Block A – Scanning

- *(to be filled in by the Block A owner: scanner versions, database update, how GHSA IDs are handled, duplicates…)*

## Block B – Enrichment & prioritisation

- **B1 – CVSS source: NVD API 2.0, v3.1 base score, fallback to v3.0, otherwise missing** · one consistent source for all scanners · *(proposed)* · Sira
- **B2 – EPSS score taken on the snapshot date** (historical scores via the FIRST API/daily file) · avoids using information from after the scan · *(proposed)* · Sira
- **B3 – KEV membership = listed in the CISA catalogue with `dateAdded` ≤ snapshot date** · ground-truth proxy for real-world exploitation; KEV under-reports exploitation (limitation) · *(proposed)* · Sira
- **B4 – Unit of ranking = unique CVE per image and scanner** (a CVE affecting several packages counts once) · *(proposed)* · Sira
- **B5 – Ties:** CVSS ranking → EPSS, then CVE ID; EPSS ranking → CVSS, then CVE ID · deterministic results · *(proposed)* · Sira
- **B6 – Missing values go last** in the ranking that uses them · *(proposed)* · Sira
- **B7 – Criterion `cvss7_epss`:** CVEs with CVSS ≥ 7.0 ranked by EPSS, followed by the remaining CVEs ranked by EPSS · all three lists have the same length · *(proposed)* · Sira
- **B8 – KEV recall@k = KEV CVEs in top-k / KEV CVEs in that image–scanner list**, k = 10 and 20; lists with no KEV CVE are excluded from the recall and reported separately; summary = mean over images and pooled recall · *(proposed)* · Sira
- **B9 – Non-CVE IDs (GHSA…) without a CVE alias are excluded from enrichment** · NVD/EPSS/KEV are keyed by CVE · *(proposed, depends on Block A)* · Sira

## Block C – Analysis

- *(to be filled in by the Block C owner)*
