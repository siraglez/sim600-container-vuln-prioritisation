# Block C: Scanner overlap and prioritisation analysis

## Dataset

- Inventory images: 30
- Original package-level finding rows: 76365
- Valid CVE image-scanner records after deduplication: 43566
- Unique CVEs across the findings dataset: 11205
- Finding rows excluded from CVE analysis because their identifiers were not valid CVE IDs: 1729
- Scan timing records: 270

## Unique CVE counts

| scanner   |   unique_cves |
|:----------|--------------:|
| trivy     |         10513 |
| grype     |          2031 |
| scout     |          1670 |

Counts are distinct CVE identifiers across the image inventory for each scanner.
The per-image table includes all inventory images, including zero-finding combinations.

## Pairwise Jaccard overlap

| scanner_a   | scanner_b   |   images_compared |   images_with_defined_jaccard |   mean_image_jaccard |   median_image_jaccard |   corpus_intersection |   corpus_union |   corpus_jaccard |
|:------------|:------------|------------------:|------------------------------:|---------------------:|-----------------------:|----------------------:|---------------:|-----------------:|
| trivy       | grype       |                30 |                            29 |             0.450567 |               0.450479 |                  6070 |          31921 |         0.190157 |
| trivy       | scout       |                30 |                            28 |             0.56722  |               0.649937 |                  5184 |          30743 |         0.168624 |
| grype       | scout       |                30 |                            29 |             0.403674 |               0.450794 |                  4317 |           8897 |         0.48522  |

Per-image Jaccard is the intersection divided by the union of two scanners' CVE sets for the same image.
When both scanners report no CVEs for an image, Jaccard is undefined and is not treated as zero.
Corpus-wide Jaccard compares pooled (image, CVE) pairs, preserving image identity.

## Scan time

| scanner   |   count |     mean |    median |     std |      min |      max |
|:----------|--------:|---------:|----------:|--------:|---------:|---------:|
| trivy     |      90 |  6.59449 |  0.616204 | 14.4184 | 0.163271 |  81.7244 |
| grype     |      90 | 41.4191  | 24.9782   | 36.3557 | 3.24576  | 137.352  |
| scout     |      90 | 29.9982  |  7.07149  | 48.5015 | 1.79317  | 326.735  |

These summaries use all available recorded scan runs. They describe measured scan duration,
not necessarily total operational cost or equivalent service-side processing.

## KEV recall

| scanner   | criterion   |   k |   images_with_kev |   mean_recall |   total_kev |   total_kev_in_topk |   pooled_recall |
|:----------|:------------|----:|------------------:|--------------:|------------:|--------------------:|----------------:|
| grype     | cvss        |  10 |                10 |      0.55     |          15 |                   8 |        0.533333 |
| grype     | cvss        |  20 |                10 |      0.583333 |          15 |                   9 |        0.6      |
| grype     | cvss7_epss  |  10 |                10 |      1        |          15 |                  15 |        1        |
| grype     | cvss7_epss  |  20 |                10 |      1        |          15 |                  15 |        1        |
| grype     | epss        |  10 |                10 |      1        |          15 |                  15 |        1        |
| grype     | epss        |  20 |                10 |      1        |          15 |                  15 |        1        |
| scout     | cvss        |  10 |                11 |      0.575758 |          15 |                   8 |        0.533333 |
| scout     | cvss        |  20 |                11 |      0.848485 |          15 |                  11 |        0.733333 |
| scout     | cvss7_epss  |  10 |                11 |      1        |          15 |                  15 |        1        |
| scout     | cvss7_epss  |  20 |                11 |      1        |          15 |                  15 |        1        |
| scout     | epss        |  10 |                11 |      1        |          15 |                  15 |        1        |
| scout     | epss        |  20 |                11 |      1        |          15 |                  15 |        1        |
| trivy     | cvss        |  10 |                10 |      0.475    |          20 |                   7 |        0.35     |
| trivy     | cvss        |  20 |                10 |      0.475    |          20 |                   7 |        0.35     |
| trivy     | cvss7_epss  |  10 |                10 |      0.916667 |          20 |                  16 |        0.8      |
| trivy     | cvss7_epss  |  20 |                10 |      0.916667 |          20 |                  16 |        0.8      |
| trivy     | epss        |  10 |                10 |      0.9      |          20 |                  15 |        0.75     |
| trivy     | epss        |  20 |                10 |      0.916667 |          20 |                  16 |        0.8      |

Mean recall is averaged over image-scanner groups with at least one KEV CVE in their findings.
Pooled recall is total KEV CVEs found in the top-k rankings divided by total KEV CVEs present
in those eligible image-scanner groups. Groups with no KEV CVEs are excluded from these means.

## Figures

- `figures/block_c/jaccard_heatmap.png`
- `figures/block_c/unique_cve_counts.png`
- `figures/block_c/kev_recall_at_10.png`
- `figures/block_c/scan_time_boxplot.png`

## Interpretation cautions

- Scanner findings are package-level records; overlap analysis deduplicates to CVE IDs within each image and scanner.
- Non-CVE identifiers are excluded from CVE overlap and prioritisation comparisons.
- CVE detection overlap does not establish that one scanner is more accurate.
- KEV recall is conditional on KEV CVEs present in each scanner's findings, not the entire KEV catalogue.
- The CVSS, EPSS, KEV, and scanner-intelligence snapshot limitations documented in Block B remain applicable.
- Results describe this selected 30-image linux/amd64 sample and should not be generalised to all container images.
