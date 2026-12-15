# Data files and interfaces

These files connect the three blocks. Changing a column name or format requires agreement in the group.

## logs/images_60_pinned.json and logs/scan_targets.txt (Block A)

- `images_60.txt`: candidate list (60 images, current and older tags)
- `logs/images_60_pinned.json`: repository, tag and `linux/amd64` digest of every image
- `logs/scan_targets.txt`: the 51 images that were scanned; failed pulls in `logs/pull_failures.txt`

## data/findings.csv (Block A) – one row = one vulnerability found by one scanner in one image

| column | type | example | notes |
| --- | --- | --- | --- |
| image | str | nginx | repository:tag, e.g. nginx:1.25.5 |
| digest | str | sha256:… | |
| scanner | str | trivy / grype / scout | lower case |
| non-CVE IDs mapped to their CVE alias when available (decision B9) | str | CVE-2024-12345 | non-CVE IDs (e.g. GHSA-…) kept as they are |
| package | str | openssl | |
| installed_version | str | 3.0.11-1 | |
| scanner_severity | str | HIGH | as reported by the scanner |

## logs/scan_times.csv (Block A)

| column | type | example |
| --- | --- | --- |
| image | str | nginx:1.25.5 |
| scanner | str | trivy |
| run | int | 1 |
| duration_sec | float | 12.4 |

## data/kev.csv, data/epss.csv, data/cvss.csv (Block B, intermediate)

- `kev.csv`: cve_id, kev_date_added, known_ransomware
- `epss.csv`: cve_id, epss, epss_percentile, epss_date
- `cvss.csv`: cve_id, cvss_v3, cvss_version, cvss_severity

## data/cve_enriched.csv (Block B) – one row = one CVE

| column | type | example |
| --- | --- | --- |
| cve_id | str | CVE-2024-12345 |
| cvss_v3 | float or empty | 7.5 |
| cvss_version | str or empty | 3.1 |
| epss | float or empty | 0.0231 |
| epss_percentile | float or empty | 0.87 |
| in_kev | bool | True |
| kev_date_added | date or empty | 2025-03-01 |

## results/ (Block B)

- `rankings.csv`: image, scanner, criterion, rank, cve_id, cvss_v3, epss, in_kev
- `kev_recall.csv`: image, scanner, criterion, k, n_cves, n_kev, kev_in_topk, recall
- `kev_recall_summary.csv`: scanner, criterion, k, images_with_kev, mean_recall, pooled_recall
- `kev_ranks.csv`, `kev_ranks_summary.csv`: position of every KEV CVE (B8)
- `*_scored.csv`: same tables for CVEs with both CVSS and EPSS (B10)
- `combined_recall.csv`, `combined_kev_ranks.csv`: one ranking per scanner over all images (B11)
- `prospective_recall_<T0>.csv`, `prospective_kev_ranks_<T0>.csv`: EPSS at T0 vs. later KEV additions (B12)
- `cve_coverage.csv`, `excluded_ids.csv`: CVSS/EPSS/KEV coverage and excluded IDs (B13)

## results/ (Block C)

- `cve_counts.csv`: unique CVEs per scanner, with and without `linux-libc-dev`
- `jaccard_per_image.csv`, `jaccard_summary.csv`: pairwise Jaccard per image and summary
- `scan_times_run1.csv`, `scan_times_summary.csv`: scan times of run 1
- `RESULTS.md` and `results/figures/`: summary tables and figures
