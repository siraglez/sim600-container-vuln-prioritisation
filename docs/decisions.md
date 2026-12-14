# Methodological decisions

Format: **ID – decision** · reason · date · who. Mark proposals as *(proposed)* until the group agrees.

## General

- **G1 – Platform `linux/amd64`, images pinned by digest** · every tool scans identical content · 2026-11 · group
- **G2 – One snapshot date for scans, EPSS and KEV: 2026-12-10** (`config.json`, rescan day of Block A, #41) · results comparable and reproducible · 2026-12-14 · group

## Block A – Scanning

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

Final run on 2026-12-14 on the merged Block A findings (#41): 51 images, 3 scanners, 14,348 unique CVEs, 25 of them in KEV.

- **B1 – CVSS source: NVD API 2.0, v3.1 base score, fallback to v3.0, otherwise missing** · one consistent source for all scanners; v4.0 and v2 are **not** mixed in (different scales). Pilot (#9): most CVEs without a v3 score were 2026 CVEs still in NVD status *Received/Awaiting Analysis*, so a v4/v2 fallback would add little. Final data: 10,504 of 14,348 CVEs (73%) have a v3 score, 3,844 do not · 2026-12-14 · Sira
- **B2 – EPSS score taken on the snapshot date** (FIRST daily file, 2026-12-10) · avoids using information from after the scan · 2026-12-14 · Sira
- **B3 – KEV membership = listed in the CISA catalogue with `dateAdded` ≤ snapshot date** (catalogue 2026.12.11: 1,825 entries up to 2026-12-10) · ground-truth proxy for real-world exploitation; KEV under-reports exploitation (L3) · 2026-12-14 · Sira
- **B4 – Unit of ranking = unique CVE per image and scanner** (a CVE affecting several packages counts once) · 2026-12-14 · Sira
- **B5 – Ties:** CVSS ranking → EPSS, then CVE ID; EPSS ranking → CVSS, then CVE ID · deterministic results · 2026-12-14 · Sira
- **B6 – Missing values go last** in the ranking that uses them · conservative: an unscored CVE is never pushed into the top-k; B10 checks the effect · 2026-12-14 · Sira
- **B7 – Criterion `cvss7_epss`:** CVEs with CVSS ≥ 7.0 ranked by EPSS, followed by the remaining CVEs ranked by EPSS · all three lists have the same length · 2026-12-14 · Sira
- **B8 – KEV recall@k = KEV CVEs in top-k / KEV CVEs in that image–scanner list**, k = 10 and 20; lists with no KEV CVE are excluded and reported separately; summary = mean over images and pooled recall. **Complementary metric: KEV rank** (median, mean, worst position of every KEV CVE; `results/kev_ranks*.csv`), because recall@k is noisy with few KEV CVEs. Final data: 47 of 149 image–scanner lists contain at least one KEV CVE · 2026-12-14 · Sira
- **B9 – Non-CVE IDs without a CVE alias are excluded from enrichment** · NVD/EPSS/KEV are keyed by CVE. Block A resolves advisory IDs to their CVE alias when the scanner provides one (Grype `relatedVulnerabilities`, #41) and removed the remaining unresolved IDs (e.g. Debian `TEMP-`) before `data/findings.csv` (Block A §4). The final `findings.csv` therefore only contains 69 non-CVE rows (Docker Scout: 45 GHSA, 1 GO, 1 BSA, 1 GMS unique IDs), which are counted in `results/excluded_ids.csv`; counts for the IDs removed by Block A are not available per scanner (limitation) · 2026-12-14 · Sira
- **B10 – Sensitivity analysis on scored CVEs only** (`b5_prioritise.py --scored-only`: 84,147 of 114,914 image–scanner–CVE rows kept) · CVSS and cvss7_epss recall are unchanged and EPSS recall changes by at most 0.02, so the conclusions do not depend on B6 · 2026-12-14 · Sira
- **B11 – Combined ranking per scanner** (`b6_combined_ranking.py`): all CVEs a scanner found in any image, each counted once, ranked with the three criteria; KEV recall@10/20/50/100 plus the rank of every KEV CVE · teacher feedback: KEV CVEs are rare per image. Final data: recall@10 is 0.00 for CVSS with all three scanners, against 0.19 (Trivy), 0.56 (Grype) and 0.60 (Scout) for EPSS · 2026-12-14 · Sira
- **B12 – Prospective EPSS check** (`b7_prospective_epss.py`): EPSS taken at an earlier date T0; population = CVEs with an EPSS score at T0 and not in KEV at T0; hits = CVEs added to KEV after T0 and up to the snapshot date · teacher feedback: EPSS partly uses exploitation evidence (L1). Reported for two T0 dates fixed in advance, 3 and 6 months before the snapshot. Final data: T0 = 2026-09-10 → 5 new KEV CVEs (all Trivy); EPSS and cvss7_epss found 1 of 5 in the top 50, CVSS none in the top 100. T0 = 2026-06-10 → 3 new KEV CVEs (all Trivy), none in the top 100 with any criterion. Too few cases for a conclusion: sensitivity check only · 2026-12-14 · Sira
- **B13 – Coverage is reported per scanner** (`b8_data_coverage.py`, `results/cve_coverage.csv`) · teacher feedback: report how many CVEs have no NVD score. Final data: Trivy 13,867 CVEs (3,770 without CVSS v3, 21 in KEV), Grype 3,169 (234 without, 9 in KEV), Scout 2,750 (206 without, 10 in KEV); all scanners 14,348 (3,844 without CVSS v3, 70 without EPSS, 25 in KEV) · 2026-12-14 · Sira

## Block C – Analysis

### C1 – CVE counts and package exclusion

- Counted unique valid CVE identifiers per scanner using `data/findings.csv`.
- Trivy identified 13,867 unique CVEs, including 11,034 associated with `linux-libc-dev`. Excluding this package leaves 2,833 CVEs.
- Grype identified 3,169 CVEs and Scout identified 2,750 CVEs. Neither had CVEs associated with `linux-libc-dev` in this dataset.
- The measured Trivy count is 11,034, whereas the team previously reported 11,304. This discrepancy remains unresolved and should not be silently corrected.

### C2 – Pairwise scanner agreement

- Used Jaccard similarity to compare scanner CVE sets per image, both with all packages and after excluding `linux-libc-dev`.
- Mean Jaccard similarity:
  - Trivy–Grype: 0.606 with all packages and 0.774 after exclusion.
  - Trivy–Scout: 0.598 with all packages and 0.736 after exclusion.
  - Grype–Scout: 0.593 in both analyses.
- Two Trivy–Scout image comparisons had empty unions, so Jaccard was undefined for those images and excluded from the mean.
- Package exclusion substantially increases measured agreement between Trivy and the other scanners.

### C3 – Scan-time analysis

- Analysed run 1 only because runs 2 and 3 were reported as cached.
- Mean scan times: Trivy 13.253 seconds, Scout 1.080 seconds and Grype 0.131 seconds across 51 images per scanner.
- Grype's unusually low recorded duration requires verification with the person responsible for timing measurements before drawing firm performance conclusions.

### C4 – Per-image KEV recall

- Evaluated KEV recall@10 and recall@20 using CVSS, EPSS and CVSS7+EPSS ranking criteria.
- Lists without KEVs were excluded from the recall summaries.
- EPSS-based criteria generally achieved higher recall than CVSS-only ranking.
- The corrected summary contains 18 combinations: three scanners, three ranking criteria and two cut-offs.

### C5 – Combined scanner-level KEV recall

- Evaluated combined rankings using recall@10, @20, @50 and @100.
- At recall@10, CVSS achieved 0% for all scanners.
- EPSS achieved 55.6% for Grype, 60.0% for Scout and 19.0% for Trivy.
- At recall@100, EPSS achieved 88.9% for Grype, 90.0% for Scout and 38.1% for Trivy.
- CVSS7+EPSS achieved 52.4% for Trivy at recall@100, compared with 38.1% for EPSS.

### C6 – Limitations

- EPSS and KEV are not independent because EPSS incorporates exploitation evidence.
- KEV is a proxy for known exploitation and does not capture all exploited vulnerabilities.
- The Grype scan-time measurement requires clarification.
- The Trivy `linux-libc-dev` count differs from the previously reported team figure and remains to be reconciled.

## Limitations (for the report)

- **L1 – EPSS and KEV are not independent:** EPSS uses exploitation evidence, so recall of EPSS against KEV is optimistic; B12 is the prospective check.
- **L2 – CVSS from today's NVD**, not frozen at the snapshot date; NVD keeps scoring new CVEs (e.g. 21 more CVEs had a score on 9 Dec than on 7 Dec), and 27% of the final CVEs (3,844) had no v3 score yet.
- **L3 – KEV under-reports real exploitation** and contains few CVEs found in container images.
