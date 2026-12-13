# Methodological decisions

Format: **ID – decision** · reason · date · who. Mark proposals as *(proposed)* until the group agrees.

## General

- **G1 – Platform `linux/amd64`, images pinned by digest** · every tool scans identical content · 2026-11 · group
- **G2 – One snapshot date for scans, EPSS and KEV** (`config.json`) · results comparable and reproducible · *(proposed, date to agree)*

## Block A – Scanning

- *(to be filled in by the Block A owner: scanner versions, database update, how GHSA IDs are handled, duplicates…)*

### 1. Dataset & Snapshot Window
- **Candidate & Scanned Corpus:** Evaluated a 60-image candidate set (`images_60.txt`) spanning current tags and 1–2 year older tags across official Docker Hub repositories (`library/*`). Images that failed manifest resolution or pull availability were logged in `logs/pull_failures.txt`, resulting in the verified local scan target list (`logs/scan_targets.txt`).
- **Fixed Snapshot Date:** Recorded `2026-12-10` (`logs/snapshot.txt`) as the canonical data-collection snapshot date so local scans, ACR rescans, and downstream threat-intelligence feeds (NVD CVSS, FIRST EPSS, CISA KEV) align to a single point in time.
- **Image Digest Pinning:** Pinned image digests (`sha256:...`) in `logs/images_60_pinned.json` and populated the `digest` column for every normalised row so findings are tied to immutable image manifests rather than mutable tags.

### 2. Scanner Selection & Execution Protocol
- **Local Scanners Evaluated:** Benchmarked **Trivy**, **Grype**, and **Docker Scout** locally against cached container images to avoid Docker Hub unauthenticated pull rate limits (`429 toomanyrequests`) during repeated runs.
- **3-Repetition Timing Protocol:** Executed 3 independent scan runs (`run1`–`run3`) per `(image, scanner)` pair and recorded wall-clock durations (`image,scanner,run,duration_sec`) in `logs/scan_times.csv` for mean ± SD latency reporting.
- **Database & Output Format Controls:**
  - **Grype:** Refreshed the local vulnerability database (`grype db update`, schema `v6.1.10`, built `2026-12-10`) so cached DB age stayed within Grype's 5-day validity window, and invoked local daemon images (`docker:<repo>:<tag>`) with `-o json`.
  - **Docker Scout:** Invoked `docker scout cves --format sarif <image>` so vulnerability reports are emitted as structured SARIF 2.1.0 JSON rather than default plain-text CLI output.

### 3. Cloud Registry Verification (Azure Container Registry)
- **ACR Baseline:** Imported and rescanned target images in Azure Container Registry (`sim600conre.azurecr.io`, Basic tier, resource group `sim600-container-vuln-prioritisation`), archiving tag and manifest verification records (`logs/final_acr_tags.txt` / `data/acr/`) prior to resource group deletion.

### 4. Findings Normalisation & CVE Alias Resolution
- **Common Findings Schema:** Normalised raw scanner reports into `data/findings.csv` matching `data/sample/findings_sample.csv`:
  `image,digest,scanner,cve_id,package,installed_version,scanner_severity`
- **Grype & Advisory Alias Resolution:** Resolved non-CVE primary identifiers (such as `GHSA-...`) to canonical `CVE-...` IDs by inspecting `vulnerability.relatedVulnerabilities` (Grype) and advisory alias lists (Trivy/Scout) before cross-scanner overlap analysis.
- **Non-CVE / Temporary Identifiers:** Excluded unresolved temporary/distro-only identifiers lacking a `CVE-...` mapping (such as `TEMP-...` records) from `data/findings.csv` so all downstream CVSS, EPSS, KEV, and pairwise Jaccard calculations operate on valid `CVE-...` keys.
- **Deduplication & Severity Standardisation:** Uppercased `scanner_severity` values (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`) and deduplicated repeated findings per `(image, digest, scanner, cve_id, package, installed_version)`.

## Block B – Enrichment & prioritisation

- **B1 – CVSS source: NVD API 2.0, v3.1 base score, fallback to v3.0, otherwise missing** · one consistent source for all scanners; v4.0 and v2 are **not** mixed in (different scales). Pilot (3 images, Trivy, EPSS 2026-11-30): 747 of 1,444 CVEs (52%) had a v3 score; 668 of the 697 without one are 2026 CVEs still in NVD status *Received/Awaiting Analysis*, only 31 had v4.0 only and 22 v2 only, so a v4/v2 fallback would add little. Coverage is reported as a limitation · *(proposed, reviewed in pilot #9)* · Sira
- **B2 – EPSS score taken on the snapshot date** (historical scores via the FIRST API/daily file) · avoids using information from after the scan · *(proposed)* · Sira
- **B3 – KEV membership = listed in the CISA catalogue with `dateAdded` ≤ snapshot date** · ground-truth proxy for real-world exploitation; KEV under-reports exploitation (limitation) · *(proposed)* · Sira
- **B4 – Unit of ranking = unique CVE per image and scanner** (a CVE affecting several packages counts once) · *(proposed)* · Sira
- **B5 – Ties:** CVSS ranking → EPSS, then CVE ID; EPSS ranking → CVSS, then CVE ID · deterministic results · *(proposed)* · Sira
- **B6 – Missing values go last** in the ranking that uses them · conservative: an unscored CVE is never pushed into the top-k. Pilot: 481 CVEs (33%) had neither CVSS nor EPSS, so B10 checks the effect · *(proposed, reviewed in pilot #9)* · Sira
- **B7 – Criterion `cvss7_epss`:** CVEs with CVSS ≥ 7.0 ranked by EPSS, followed by the remaining CVEs ranked by EPSS · all three lists have the same length · *(proposed)* · Sira
- **B8 – KEV recall@k = KEV CVEs in top-k / KEV CVEs in that image–scanner list**, k = 10 and 20; lists with no KEV CVE are excluded from the recall and reported separately; summary = mean over images and pooled recall. **Complementary metric: KEV rank** = position of every KEV CVE in each ranking (median, mean, worst per scanner × criterion; `results/kev_ranks*.csv`), because KEV CVEs are rare in container images and recall@k is very noisy with few hits. Pilot: 1 KEV CVE in 3 images (CVE-2026-123158 in python): rank 57 by CVSS, rank 1 by EPSS and by cvss7_epss · *(proposed, reviewed in pilot #9)* · Sira
- **B9 – Non-CVE IDs (GHSA, TEMP, GO, ALAS, ELSA, DLA, DSA…) without a CVE alias are excluded from enrichment; their number is reported per scanner and ID type** (`results/excluded_ids.csv`, script `b8_data_coverage.py`) · NVD/EPSS/KEV are keyed by CVE. Block A uses the CVE alias when the scanner gives one (Grype `relatedVulnerabilities`) and strips suffixes such as `CVE-2026-1965_1` (Scout); malformed IDs are also excluded by `common.load_cve_list` · *(proposed, depends on Block A – see #7)* · Sira
- **B10 – Sensitivity analysis on scored CVEs only** (`b5_prioritise.py --scored-only`: CVEs with both CVSS v3 and EPSS) · shows whether conclusions depend on how missing values are handled (B6) · *(proposed)* · Sira
- **B11 – Combined ranking per scanner** (`b6_combined_ranking.py`): all CVEs a scanner found in any image, each counted once, ranked with the three criteria (same ordering as B5–B7); KEV recall@10/20/50/100 = KEV CVEs in the top-k / all KEV CVEs found by that scanner, plus the rank of every KEV CVE · teacher feedback: few images contain KEV CVEs (10 KEV CVEs in 30 images), so per-image recall is undefined for most images · *(proposed)* · Sira
- **B12 – Prospective EPSS check** (`b7_prospective_epss.py`): EPSS taken at an earlier date T0; population = CVEs with an EPSS score at T0 and not in KEV at T0; hits = CVEs added to KEV after T0 and up to the snapshot date; combined ranking per scanner · teacher feedback: EPSS partly uses exploitation evidence, so CVEs already in KEV tend to have high EPSS and EPSS looks better than it is. This checks whether EPSS anticipated later KEV additions. Limitation: CVSS comes from today's NVD, not from T0 · Reported for two T0 dates (3 and 6 months before the snapshot) instead of choosing one after seeing the results. Pilot on 6 Dec data: only 1 (T0 = 6 Jun) and 2 (T0 = 6 Sep) CVEs added to KEV after T0, all from Trivy, so this is a sensitivity check, not a main result · *(proposed)* · Sira
- **B13 – Coverage is reported per scanner** (`b8_data_coverage.py`, `results/cve_coverage.csv`): unique CVEs, with/without CVSS v3, with/without EPSS, in KEV · teacher feedback: report how many CVEs have no NVD score (B1, B6) · *(proposed)* · Sira

## Block C – Analysis

- *(to be filled in by the Block C owner)*

## Limitations (for the report)

- **L1 – EPSS and KEV are not independent:** EPSS uses exploitation evidence, so recall of EPSS against KEV is optimistic; B12 is the prospective check.
- **L2 – CVSS from today's NVD**, not frozen at the snapshot date; NVD keeps scoring new CVEs (e.g. 21 more CVEs had a score on 9 Dec than on 7 Dec).
- **L3 – KEV under-reports real exploitation** and contains few CVEs found in container images.
