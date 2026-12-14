
from pathlib import Path
from itertools import combinations

import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
FINDINGS_FILE = ROOT / "data" / "findings.csv"

RESULTS_DIR = ROOT / "results"
COUNTS_FILE = RESULTS_DIR / "cve_counts.csv"
JACCARD_IMAGE_FILE = RESULTS_DIR / "jaccard_per_image.csv"
JACCARD_SUMMARY_FILE = RESULTS_DIR / "jaccard_summary.csv"

PACKAGE_TO_EXCLUDE = "linux-libc-dev"
SCANNERS = ["trivy", "grype", "scout"]


def load_findings():
    if not FINDINGS_FILE.exists():
        raise FileNotFoundError(f"Findings file not found: {FINDINGS_FILE}")

    findings = pd.read_csv(FINDINGS_FILE)

    required = {"image", "scanner", "cve_id", "package"}
    missing = required - set(findings.columns)

    if missing:
        raise ValueError(f"Missing columns: {sorted(missing)}")

    findings["image"] = findings["image"].astype(str).str.strip()
    findings["scanner"] = (
        findings["scanner"].astype(str).str.lower().str.strip()
    )
    findings["cve_id"] = findings["cve_id"].astype(str).str.strip()
    findings["package"] = (
        findings["package"].fillna("").astype(str).str.strip()
    )

    valid = findings[
        findings["cve_id"].str.match(r"^CVE-\d{4}-\d+$", na=False)
    ].copy()

    return valid


def calculate_cve_counts(findings):
    results = []

    for scanner, group in findings.groupby("scanner"):
        all_cves = set(group["cve_id"])

        libc_rows = group[
            group["package"].str.casefold() == PACKAGE_TO_EXCLUDE
        ]

        other_rows = group[
            group["package"].str.casefold() != PACKAGE_TO_EXCLUDE
        ]

        libc_cves = set(libc_rows["cve_id"])
        other_cves = set(other_rows["cve_id"])

        results.append({
            "scanner": scanner,
            "total_unique_cves": len(all_cves),
            "linux_libc_dev_cves": len(libc_cves),
            "cves_exclusive_to_linux_libc_dev": len(
                libc_cves - other_cves
            ),
            "cves_in_both_package_groups": len(
                libc_cves & other_cves
            ),
            "remaining_after_exclusion": len(other_cves),
        })

    output = pd.DataFrame(results).sort_values("scanner")
    output.to_csv(COUNTS_FILE, index=False)

    print("\nCVE count analysis")
    print(output.to_string(index=False))


def jaccard_index(set_a, set_b):
    union = set_a | set_b

    if not union:
        return float("nan")

    return len(set_a & set_b) / len(union)


def calculate_jaccard(findings):
    images = sorted(findings["image"].unique())

    comparisons = list(combinations(SCANNERS, 2))
    per_image_results = []

    for image in images:
        image_data = findings[findings["image"] == image]

        for scanner_a, scanner_b in comparisons:
            set_a_all = set(
                image_data.loc[
                    image_data["scanner"] == scanner_a, "cve_id"
                ]
            )
            set_b_all = set(
                image_data.loc[
                    image_data["scanner"] == scanner_b, "cve_id"
                ]
            )

            for exclusion in [False, True]:
                if exclusion:
                    data = image_data[
                        image_data["package"].str.casefold()
                        != PACKAGE_TO_EXCLUDE
                    ]
                else:
                    data = image_data

                set_a = set(
                    data.loc[
                        data["scanner"] == scanner_a, "cve_id"
                    ]
                )
                set_b = set(
                    data.loc[
                        data["scanner"] == scanner_b, "cve_id"
                    ]
                )

                intersection = set_a & set_b
                union = set_a | set_b

                per_image_results.append({
                    "image": image,
                    "scanner_a": scanner_a,
                    "scanner_b": scanner_b,
                    "package_scope": (
                        "excluding_linux_libc_dev"
                        if exclusion else "all_packages"
                    ),
                    "cves_scanner_a": len(set_a),
                    "cves_scanner_b": len(set_b),
                    "intersection": len(intersection),
                    "union": len(union),
                    "jaccard": jaccard_index(set_a, set_b),
                })

    per_image = pd.DataFrame(per_image_results)
    per_image.to_csv(JACCARD_IMAGE_FILE, index=False)

    summary = (
        per_image
        .groupby(
            ["scanner_a", "scanner_b", "package_scope"],
            as_index=False
        )
        .agg(
            images_compared=("image", "count"),
            images_with_defined_jaccard=("jaccard", "count"),
            mean_jaccard=("jaccard", "mean"),
            median_jaccard=("jaccard", "median"),
        )
    )

    summary.to_csv(JACCARD_SUMMARY_FILE, index=False)

    print("\nJaccard summary")
    print(summary.to_string(index=False))


def main():
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    findings = load_findings()

    print(f"Valid CVE finding rows: {len(findings)}")
    print(f"Images: {findings['image'].nunique()}")

    calculate_cve_counts(findings)
    calculate_jaccard(findings)

    print("\nSaved:")
    print(COUNTS_FILE)
    print(JACCARD_IMAGE_FILE)
    print(JACCARD_SUMMARY_FILE)


if __name__ == "__main__":
    main()
