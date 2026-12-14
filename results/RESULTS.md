# Block C – Results

## 1. CVE counts

| scanner | total_unique_cves | linux_libc_dev_cves | cves_exclusive_to_linux_libc_dev | cves_in_both_package_groups | remaining_after_exclusion |
| --- | --- | --- | --- | --- | --- |
| grype | 3169 | 0 | 0 | 0 | 3169 |
| scout | 2750 | 0 | 0 | 0 | 2750 |
| trivy | 13867 | 11034 | 11034 | 0 | 2833 |

## 2. Pairwise Jaccard similarity

| scanner_a | scanner_b | package_scope | images_compared | images_with_defined_jaccard | mean_jaccard | median_jaccard |
| --- | --- | --- | --- | --- | --- | --- |
| grype | scout | all_packages | 51 | 51 | 0.5929447822193016 | 0.6602870813397129 |
| grype | scout | excluding_linux_libc_dev | 51 | 51 | 0.5929447822193016 | 0.6602870813397129 |
| trivy | grype | all_packages | 51 | 51 | 0.6055182898900201 | 0.7232142857142857 |
| trivy | grype | excluding_linux_libc_dev | 51 | 51 | 0.7737902166363038 | 0.8297872340425532 |
| trivy | scout | all_packages | 51 | 49 | 0.5982029606159255 | 0.6842105263157895 |
| trivy | scout | excluding_linux_libc_dev | 51 | 49 | 0.7358835072491967 | 0.7722308892355694 |

## 3. Scan times (run 1 only)

| scanner | images | mean_seconds | median_seconds | min_seconds | max_seconds |
| --- | --- | --- | --- | --- | --- |
| grype | 51 | 0.1313235294117647 | 0.1306 | 0.0913 | 0.1792 |
| scout | 51 | 1.079872549019608 | 1.0653 | 0.8159 | 1.398 |
| trivy | 51 | 13.25281176470588 | 5.7194 | 0.3659 | 68.6295 |

## 4. Per-image KEV recall

| scanner | criterion | k | images_with_kev | mean_recall | pooled_recall |
| --- | --- | --- | --- | --- | --- |
| grype | cvss | 10 | 14.0 | 0.5238095238095238 | 0.4666666666666667 |
| grype | cvss | 20 | 14.0 | 0.5238095238095238 | 0.4666666666666667 |
| grype | cvss7_epss | 10 | 14.0 | 0.8333333333333333 | 0.8333333333333334 |
| grype | cvss7_epss | 20 | 14.0 | 0.9285714285714286 | 0.9333333333333333 |
| grype | epss | 10 | 14.0 | 0.863095238095238 | 0.8333333333333334 |
| grype | epss | 20 | 14.0 | 0.9047619047619048 | 0.9 |
| scout | cvss | 10 | 18.0 | 0.4722222222222222 | 0.42857142857142855 |
| scout | cvss | 20 | 18.0 | 0.4722222222222222 | 0.42857142857142855 |
| scout | cvss7_epss | 10 | 18.0 | 0.8888888888888888 | 0.8571428571428571 |
| scout | cvss7_epss | 20 | 18.0 | 0.9629629629629629 | 0.9428571428571428 |
| scout | epss | 10 | 18.0 | 0.9074074074074073 | 0.8857142857142857 |
| scout | epss | 20 | 18.0 | 0.9259259259259258 | 0.9142857142857143 |
| trivy | cvss | 10 | 15.0 | 0.29877899877899877 | 0.10891089108910891 |
| trivy | cvss | 20 | 15.0 | 0.33843101343101345 | 0.1782178217821782 |
| trivy | cvss7_epss | 10 | 15.0 | 0.49231990231990236 | 0.26732673267326734 |
| trivy | cvss7_epss | 20 | 15.0 | 0.5470512820512821 | 0.36633663366336633 |
| trivy | epss | 10 | 15.0 | 0.5384310134310134 | 0.25742574257425743 |
| trivy | epss | 20 | 15.0 | 0.5831623931623932 | 0.33663366336633666 |

![Per-image KEV recall](figures/per_image_kev_recall.png)


## 5. Combined KEV recall

| scanner | criterion | k | n_cves | n_kev | kev_in_topk | recall |
| --- | --- | --- | --- | --- | --- | --- |
| grype | cvss | 10 | 3169 | 9 | 0 | 0.0 |
| grype | cvss | 20 | 3169 | 9 | 0 | 0.0 |
| grype | cvss | 50 | 3169 | 9 | 2 | 0.2222222222222222 |
| grype | cvss | 100 | 3169 | 9 | 2 | 0.2222222222222222 |
| grype | epss | 10 | 3169 | 9 | 5 | 0.5555555555555556 |
| grype | epss | 20 | 3169 | 9 | 6 | 0.6666666666666666 |
| grype | epss | 50 | 3169 | 9 | 7 | 0.7777777777777778 |
| grype | epss | 100 | 3169 | 9 | 8 | 0.8888888888888888 |
| grype | cvss7_epss | 10 | 3169 | 9 | 5 | 0.5555555555555556 |
| grype | cvss7_epss | 20 | 3169 | 9 | 5 | 0.5555555555555556 |
| grype | cvss7_epss | 50 | 3169 | 9 | 6 | 0.6666666666666666 |
| grype | cvss7_epss | 100 | 3169 | 9 | 7 | 0.7777777777777778 |
| scout | cvss | 10 | 2750 | 10 | 0 | 0.0 |
| scout | cvss | 20 | 2750 | 10 | 3 | 0.3 |
| scout | cvss | 50 | 2750 | 10 | 3 | 0.3 |
| scout | cvss | 100 | 2750 | 10 | 3 | 0.3 |
| scout | epss | 10 | 2750 | 10 | 6 | 0.6 |
| scout | epss | 20 | 2750 | 10 | 7 | 0.7 |
| scout | epss | 50 | 2750 | 10 | 8 | 0.8 |
| scout | epss | 100 | 2750 | 10 | 9 | 0.9 |
| scout | cvss7_epss | 10 | 2750 | 10 | 6 | 0.6 |
| scout | cvss7_epss | 20 | 2750 | 10 | 6 | 0.6 |
| scout | cvss7_epss | 50 | 2750 | 10 | 7 | 0.7 |
| scout | cvss7_epss | 100 | 2750 | 10 | 8 | 0.8 |
| trivy | cvss | 10 | 13867 | 21 | 0 | 0.0 |
| trivy | cvss | 20 | 13867 | 21 | 2 | 0.09523809523809523 |
| trivy | cvss | 50 | 13867 | 21 | 3 | 0.14285714285714285 |
| trivy | cvss | 100 | 13867 | 21 | 3 | 0.14285714285714285 |
| trivy | epss | 10 | 13867 | 21 | 4 | 0.19047619047619047 |
| trivy | epss | 20 | 13867 | 21 | 5 | 0.23809523809523808 |
| trivy | epss | 50 | 13867 | 21 | 8 | 0.38095238095238093 |
| trivy | epss | 100 | 13867 | 21 | 8 | 0.38095238095238093 |
| trivy | cvss7_epss | 10 | 13867 | 21 | 4 | 0.19047619047619047 |
| trivy | cvss7_epss | 20 | 13867 | 21 | 4 | 0.19047619047619047 |
| trivy | cvss7_epss | 50 | 13867 | 21 | 7 | 0.3333333333333333 |
| trivy | cvss7_epss | 100 | 13867 | 21 | 11 | 0.5238095238095238 |

![Combined KEV recall](figures/combined_kev_recall.png)

## 6. Interpretation

EPSS-based ranking generally identifies more KEV vulnerabilities near
the top of the combined rankings than CVSS-only ranking. The results
differ by scanner, and Trivy benefits from the CVSS7+EPSS criterion
at higher cut-offs.

Excluding linux-libc-dev increases mean Jaccard agreement between
Trivy and Grype, and between Trivy and Scout.

Grype's unusually low recorded scan time requires verification.

## 7. Limitations

- EPSS and KEV are not independent.
- KEV does not represent every exploited vulnerability.
- CVSS scores were not frozen to the scan snapshot date.
- The Trivy linux-libc-dev count discrepancy remains unresolved.
- Grype scan-time measurement requires clarification.
