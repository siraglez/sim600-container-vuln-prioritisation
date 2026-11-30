# Data files and interfaces

These files connect the three blocks. Changing a column name or format requires agreement in the group.

## data/images.csv (Block A)

| column | type | example |
| --- | --- | --- |
| image | str | nginx |
| tag | str | 1.27 |
| digest | str | sha256:… |
| pulls | int | 1000000000 |

## data/findings.csv (Block A) – one row = one vulnerability found by one scanner in one image

| column | type | example | notes |
| --- | --- | --- | --- |
| image | str | nginx | same name as in images.csv |
| digest | str | sha256:… | |
| scanner | str | trivy / grype / scout | lower case |
| cve_id | str | CVE-2024-12345 | non-CVE IDs (e.g. GHSA-…) kept as they are |
| package | str | openssl | |
| installed_version | str | 3.0.11-1 | |
| scanner_severity | str | HIGH | as reported by the scanner |

## data/scan_times.csv (Block A)

| column | type | example |
| --- | --- | --- |
| image | str | nginx |
| scanner | str | trivy |
| run | int | 1 |
| seconds | float | 12.4 |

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
