
from pathlib import Path
from itertools import combinations
import re

import pandas as pd
import matplotlib.pyplot as plt


# =============================================================
# CONFIGURATION
# =============================================================

ROOT = Path(__file__).resolve().parents[1]

IMAGES_FILE = ROOT / "data" / "images.csv"
FINDINGS_FILE = ROOT / "data" / "block_a" / "findings.csv"
TIMES_FILE = ROOT / "data" / "block_a" / "scan_times.csv"
RECALL_FILE = ROOT / "results" / "kev_recall.csv"

OUT = ROOT / "results" / "block_c"
FIG = ROOT / "figures" / "block_c"

SCANNERS = ["trivy", "grype", "scout"]
CRITERIA = ["cvss", "epss", "cvss7_epss"]
K_VALUES = [10, 20]

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


# =============================================================
# HELPER FUNCTIONS
# =============================================================

def require_columns(df, columns, filename):
    missing = set(columns) - set(df.columns)

    if missing:
        raise ValueError(
            f"{filename} is missing columns: {sorted(missing)}"
        )


def save_csv(df, filename):
    df.to_csv(OUT / filename, index=False)


def validate_scanners(df, column, filename):
    values = set(df[column].dropna().astype(str).str.lower().unique())
    unexpected = values - set(SCANNERS)

    if unexpected:
        raise ValueError(
            f"Unexpected scanner names in {filename}: {unexpected}"
        )


# =============================================================
# MAIN ANALYSIS
# =============================================================

def main():

    OUT.mkdir(parents=True, exist_ok=True)
    FIG.mkdir(parents=True, exist_ok=True)

    # ---------------------------------------------------------
    # 1. LOAD SOURCE DATA
    # ---------------------------------------------------------

    print("Loading source data...")

    images = pd.read_csv(IMAGES_FILE)
    findings = pd.read_csv(FINDINGS_FILE)
    times = pd.read_csv(TIMES_FILE)
    recall = pd.read_csv(RECALL_FILE)

    require_columns(
        images,
        ["image"],
        "data/images.csv"
    )

    require_columns(
        findings,
        ["image", "scanner", "cve_id"],
        "data/block_a/findings.csv"
    )

    require_columns(
        times,
        ["image", "scanner", "run", "seconds"],
        "data/block_a/scan_times.csv"
    )

    require_columns(
        recall,
        [
            "image",
            "scanner",
            "criterion",
            "k",
            "n_cves",
            "n_kev",
            "kev_in_topk",
            "recall"
        ],
        "results/kev_recall.csv"
    )

    image_names = sorted(
        images["image"].dropna().astype(str).unique()
    )

    if len(image_names) != 30:
        raise ValueError(
            f"Expected 30 inventory images; found {len(image_names)}"
        )

    findings["image"] = findings["image"].astype(str)
    findings["scanner"] = (
        findings["scanner"].astype(str).str.lower()
    )

    times["scanner"] = (
        times["scanner"].astype(str).str.lower()
    )

    recall["image"] = recall["image"].astype(str)
    recall["scanner"] = (
        recall["scanner"].astype(str).str.lower()
    )
    recall["criterion"] = (
        recall["criterion"].astype(str).str.lower()
    )

    validate_scanners(
        findings, "scanner", "data/block_a/findings.csv"
    )
    validate_scanners(
        times, "scanner", "data/block_a/scan_times.csv"
    )
    validate_scanners(
        recall, "scanner", "results/kev_recall.csv"
    )

    # ---------------------------------------------------------
    # 2. VALIDATE AND NORMALISE CVE FINDINGS
    # ---------------------------------------------------------

    print("Validating CVE findings...")

    findings["cve_id"] = (
        findings["cve_id"].astype("string").str.upper()
    )

    valid_mask = findings["cve_id"].str.match(
        CVE_PATTERN,
        na=False
    )

    non_cve_rows = int((~valid_mask).sum())

    cve_findings = findings.loc[valid_mask].copy()

    # One CVE per image and scanner.
    cve_findings = cve_findings.drop_duplicates(
        subset=["image", "scanner", "cve_id"]
    )

    unknown_images = (
        set(cve_findings["image"].unique()) - set(image_names)
    )

    if unknown_images:
        raise ValueError(
            f"Findings contain images absent from inventory: "
            f"{unknown_images}"
        )

    total_valid_rows = len(cve_findings)
    total_unique_cves = cve_findings["cve_id"].nunique()

    # ---------------------------------------------------------
    # 3. UNIQUE CVE COUNTS PER IMAGE AND SCANNER
    # ---------------------------------------------------------

    print("Calculating unique CVE counts...")

    count_rows = []

    for image_name in image_names:

        for scanner in SCANNERS:

            subset = cve_findings[
                (cve_findings["image"] == image_name)
                & (cve_findings["scanner"] == scanner)
            ]

            count_rows.append({
                "image": image_name,
                "scanner": scanner,
                "unique_cves": subset["cve_id"].nunique()
            })

    counts = pd.DataFrame(count_rows)

    save_csv(
        counts,
        "scanner_cve_counts.csv"
    )

    scanner_counts = (
        cve_findings.groupby("scanner")["cve_id"]
        .nunique()
        .reindex(SCANNERS, fill_value=0)
        .rename("unique_cves")
        .reset_index()
    )

    save_csv(
        scanner_counts,
        "scanner_cve_totals.csv"
    )

    # ---------------------------------------------------------
    # 4. PAIRWISE JACCARD OVERLAP PER IMAGE
    # ---------------------------------------------------------

    print("Calculating pairwise Jaccard overlap...")

    cve_sets = {}

    for image_name in image_names:

        for scanner in SCANNERS:

            subset = cve_findings[
                (cve_findings["image"] == image_name)
                & (cve_findings["scanner"] == scanner)
            ]

            cve_sets[(image_name, scanner)] = set(
                subset["cve_id"]
            )

    jaccard_rows = []

    for image_name in image_names:

        for scanner_a, scanner_b in combinations(SCANNERS, 2):

            set_a = cve_sets[(image_name, scanner_a)]
            set_b = cve_sets[(image_name, scanner_b)]

            intersection = len(set_a & set_b)
            union = len(set_a | set_b)

            score = (
                intersection / union
                if union > 0
                else float("nan")
            )

            jaccard_rows.append({
                "image": image_name,
                "scanner_a": scanner_a,
                "scanner_b": scanner_b,
                "cves_a": len(set_a),
                "cves_b": len(set_b),
                "intersection": intersection,
                "union": union,
                "jaccard": score
            })

    jaccard = pd.DataFrame(jaccard_rows)

    save_csv(
        jaccard,
        "jaccard_by_image.csv"
    )

    # ---------------------------------------------------------
    # 5. CORPUS-WIDE JACCARD
    # ---------------------------------------------------------

    print("Calculating corpus-wide Jaccard overlap...")

    jaccard_summary_rows = []

    for scanner_a, scanner_b in combinations(SCANNERS, 2):

        subset = jaccard[
            (jaccard["scanner_a"] == scanner_a)
            & (jaccard["scanner_b"] == scanner_b)
        ]

        # Preserve image identity by comparing (image, CVE) pairs.
        pairs_a = set(
            zip(
                cve_findings.loc[
                    cve_findings["scanner"] == scanner_a,
                    "image"
                ],
                cve_findings.loc[
                    cve_findings["scanner"] == scanner_a,
                    "cve_id"
                ]
            )
        )

        pairs_b = set(
            zip(
                cve_findings.loc[
                    cve_findings["scanner"] == scanner_b,
                    "image"
                ],
                cve_findings.loc[
                    cve_findings["scanner"] == scanner_b,
                    "cve_id"
                ]
            )
        )

        corpus_intersection = len(pairs_a & pairs_b)
        corpus_union = len(pairs_a | pairs_b)

        corpus_score = (
            corpus_intersection / corpus_union
            if corpus_union > 0
            else float("nan")
        )

        jaccard_summary_rows.append({
            "scanner_a": scanner_a,
            "scanner_b": scanner_b,
            "images_compared": len(subset),
            "images_with_defined_jaccard": int(
                subset["jaccard"].notna().sum()
            ),
            "mean_image_jaccard": subset["jaccard"].mean(),
            "median_image_jaccard": subset["jaccard"].median(),
            "corpus_intersection": corpus_intersection,
            "corpus_union": corpus_union,
            "corpus_jaccard": corpus_score
        })

    jaccard_summary = pd.DataFrame(jaccard_summary_rows)

    save_csv(
        jaccard_summary,
        "jaccard_summary.csv"
    )

    # ---------------------------------------------------------
    # 6. SCAN-TIME ANALYSIS
    # ---------------------------------------------------------

    print("Calculating scan-time statistics...")

    times["seconds"] = pd.to_numeric(
        times["seconds"],
        errors="coerce"
    )

    if times["seconds"].isna().any():
        raise ValueError(
            "Scan timings contain missing or invalid seconds."
        )

    if (times["seconds"] < 0).any():
        raise ValueError(
            "Scan timings contain negative values."
        )

    if len(times) != 270:
        raise ValueError(
            f"Expected 270 timing records; found {len(times)}"
        )

    timing_summary = (
        times.groupby("scanner")["seconds"]
        .agg([
            "count",
            "mean",
            "median",
            "std",
            "min",
            "max"
        ])
        .reindex(SCANNERS)
        .reset_index()
    )

    save_csv(
        timing_summary,
        "timing_summary.csv"
    )

    timing_by_run = (
        times.groupby(["scanner", "run"])["seconds"]
        .agg([
            "count",
            "mean",
            "median",
            "std"
        ])
        .reset_index()
    )

    save_csv(
        timing_by_run,
        "timing_by_run.csv"
    )

    # ---------------------------------------------------------
    # 7. KEV RECALL DATA VALIDATION
    # ---------------------------------------------------------

    print("Validating KEV recall data...")

    recall["k"] = pd.to_numeric(
        recall["k"],
        errors="coerce"
    )

    recall["n_cves"] = pd.to_numeric(
        recall["n_cves"],
        errors="coerce"
    )

    recall["n_kev"] = pd.to_numeric(
        recall["n_kev"],
        errors="coerce"
    )

    recall["kev_in_topk"] = pd.to_numeric(
        recall["kev_in_topk"],
        errors="coerce"
    )

    recall["recall"] = pd.to_numeric(
        recall["recall"],
        errors="coerce"
    )

    # These fields must always be present.
    required_numeric = [
        "k",
        "n_cves",
        "n_kev",
        "kev_in_topk"
    ]

    if recall[required_numeric].isna().any().any():
        raise ValueError(
            "KEV recall data contains missing K or count values."
        )

    if set(recall["criterion"].unique()) != set(CRITERIA):
        raise ValueError(
            "Unexpected or missing prioritisation criteria: "
            f"{sorted(recall['criterion'].unique())}"
        )

    if set(recall["k"].unique()) != set(K_VALUES):
        raise ValueError(
            f"Expected K values {K_VALUES}; "
            f"found {sorted(recall['k'].unique())}"
        )

    if (recall["n_kev"] < 0).any():
        raise ValueError("KEV counts cannot be negative.")

    if (recall["kev_in_topk"] < 0).any():
        raise ValueError("KEV top-k counts cannot be negative.")

    if (recall["kev_in_topk"] > recall["n_kev"]).any():
        raise ValueError(
            "KEV top-k count exceeds the number of KEVs present."
        )

    # Recall is meaningful only if the group contains KEV CVEs.
    eligible = recall[recall["n_kev"] > 0].copy()

    if eligible["recall"].isna().any():
        raise ValueError(
            "Recall is missing for a group containing KEV vulnerabilities."
        )

    if (
        (eligible["recall"] < 0)
        | (eligible["recall"] > 1)
    ).any():
        raise ValueError(
            "Recall values must be between 0 and 1."
        )

    # Check that recall agrees with KEV hits / KEVs present.
    expected_recall = (
        eligible["kev_in_topk"] / eligible["n_kev"]
    )

    if not (
        (eligible["recall"] - expected_recall).abs() < 1e-9
    ).all():
        raise ValueError(
            "Some detailed KEV recall values do not match "
            "kev_in_topk / n_kev."
        )

    # ---------------------------------------------------------
    # 8. KEV RECALL SUMMARY
    # ---------------------------------------------------------

    print("Calculating KEV Recall@10 and Recall@20...")

    kev_summary = (
        eligible.groupby(["scanner", "criterion", "k"])
        .agg(
            images_with_kev=("image", "nunique"),
            mean_recall=("recall", "mean"),
            total_kev=("n_kev", "sum"),
            total_kev_in_topk=("kev_in_topk", "sum")
        )
        .reset_index()
    )

    kev_summary["pooled_recall"] = (
        kev_summary["total_kev_in_topk"]
        / kev_summary["total_kev"]
    )

    # Every scanner x criterion x K combination must exist.
    expected_keys = {
        (scanner, criterion, k)
        for scanner in SCANNERS
        for criterion in CRITERIA
        for k in K_VALUES
    }

    actual_keys = set(
        zip(
            kev_summary["scanner"],
            kev_summary["criterion"],
            kev_summary["k"].astype(int)
        )
    )

    missing_keys = expected_keys - actual_keys
    extra_keys = actual_keys - expected_keys

    if missing_keys or extra_keys:
        raise ValueError(
            f"KEV summary groups incorrect. "
            f"Missing: {sorted(missing_keys)}; "
            f"Extra: {sorted(extra_keys)}"
        )

    expected_groups = (
        len(SCANNERS) * len(CRITERIA) * len(K_VALUES)
    )

    if len(kev_summary) != expected_groups:
        raise ValueError(
            f"Expected {expected_groups} KEV summary groups; "
            f"found {len(kev_summary)}."
        )

    # Explicitly verify the previously missing group.
    trivy_cvss_20 = (
        (kev_summary["scanner"] == "trivy")
        & (kev_summary["criterion"] == "cvss")
        & (kev_summary["k"] == 20)
    )

    if not trivy_cvss_20.any():
        raise ValueError(
            "Trivy CVSS Recall@20 is missing."
        )

    save_csv(
        kev_summary,
        "kev_recall_summary_recalculated.csv"
    )

    # ---------------------------------------------------------
    # 9. FIGURE 1: JACCARD HEATMAP
    # ---------------------------------------------------------

    print("Generating figures...")

    matrix = pd.DataFrame(
        1.0,
        index=SCANNERS,
        columns=SCANNERS
    )

    for row in jaccard_summary.itertuples():

        matrix.loc[
            row.scanner_a,
            row.scanner_b
        ] = row.corpus_jaccard

        matrix.loc[
            row.scanner_b,
            row.scanner_a
        ] = row.corpus_jaccard

    fig, ax = plt.subplots(figsize=(7, 6))

    image_plot = ax.imshow(
        matrix.values,
        vmin=0,
        vmax=1
    )

    ax.set_xticks(
        range(len(SCANNERS)),
        SCANNERS
    )

    ax.set_yticks(
        range(len(SCANNERS)),
        SCANNERS
    )

    ax.set_title(
        "Corpus-wide image-CVE Jaccard overlap"
    )

    for i in range(len(SCANNERS)):
        for j in range(len(SCANNERS)):

            value = matrix.iloc[i, j]

            label = (
                f"{value:.3f}"
                if pd.notna(value)
                else "N/A"
            )

            ax.text(
                j,
                i,
                label,
                ha="center",
                va="center"
            )

    fig.colorbar(
        image_plot,
        ax=ax,
        label="Jaccard similarity"
    )

    fig.tight_layout()

    fig.savefig(
        FIG / "jaccard_heatmap.png",
        dpi=200
    )

    plt.close(fig)

    # ---------------------------------------------------------
    # 10. FIGURE 2: UNIQUE CVE COUNTS
    # ---------------------------------------------------------

    fig, ax = plt.subplots(figsize=(7, 5))

    ax.bar(
        scanner_counts["scanner"],
        scanner_counts["unique_cves"]
    )

    ax.set_title(
        "Unique CVEs detected by scanner"
    )

    ax.set_ylabel(
        "Unique CVE identifiers"
    )

    ax.set_xlabel(
        "Scanner"
    )

    fig.tight_layout()

    fig.savefig(
        FIG / "unique_cve_counts.png",
        dpi=200
    )

    plt.close(fig)

    # ---------------------------------------------------------
    # 11. FIGURE 3: KEV RECALL AT 10
    # ---------------------------------------------------------

    recall10 = kev_summary[
        kev_summary["k"] == 10
    ].copy()

    pivot = recall10.pivot(
        index="criterion",
        columns="scanner",
        values="mean_recall"
    ).reindex(CRITERIA)

    fig, ax = plt.subplots(figsize=(9, 5))

    pivot.plot(
        kind="bar",
        ax=ax
    )

    ax.set_title(
        "Mean KEV Recall@10 by scanner and criterion"
    )

    ax.set_ylabel(
        "Mean recall"
    )

    ax.set_xlabel(
        "Prioritisation criterion"
    )

    ax.set_ylim(0, 1.05)

    ax.legend(
        title="Scanner"
    )

    fig.tight_layout()

    fig.savefig(
        FIG / "kev_recall_at_10.png",
        dpi=200
    )

    plt.close(fig)

    # ---------------------------------------------------------
    # 12. FIGURE 4: SCAN-TIME DISTRIBUTION
    # ---------------------------------------------------------

    timing_data = [
        times.loc[
            times["scanner"] == scanner,
            "seconds"
        ].dropna()
        for scanner in SCANNERS
    ]

    fig, ax = plt.subplots(figsize=(7, 5))

    ax.boxplot(
        timing_data,
        tick_labels=SCANNERS
    )

    ax.set_title(
        "Scan-time distribution"
    )

    ax.set_ylabel(
        "Seconds"
    )

    ax.set_xlabel(
        "Scanner"
    )

    fig.tight_layout()

    fig.savefig(
        FIG / "scan_time_boxplot.png",
        dpi=200
    )

    plt.close(fig)

    # ---------------------------------------------------------
    # 13. GENERATE RESULTS REPORT
    # ---------------------------------------------------------

    print("Generating RESULTS.md...")

    report = [

        "# Block C: Scanner overlap and prioritisation analysis",

        "",

        "## Dataset",

        "",

        f"- Inventory images: {len(image_names)}",

        f"- Original package-level finding rows: {len(findings)}",

        f"- Valid CVE image-scanner records after deduplication: {total_valid_rows}",

        f"- Unique CVEs across the findings dataset: {total_unique_cves}",

        f"- Finding rows excluded from CVE analysis because their identifiers were not valid CVE IDs: {non_cve_rows}",

        f"- Scan timing records: {len(times)}",

        "",

        "## Unique CVE counts",

        "",

        scanner_counts.to_markdown(index=False),

        "",

        "Counts are distinct CVE identifiers across the image inventory for each scanner.",

        "The per-image table includes all inventory images, including zero-finding combinations.",

        "",

        "## Pairwise Jaccard overlap",

        "",

        jaccard_summary.to_markdown(index=False),

        "",

        "Per-image Jaccard is the intersection divided by the union of two scanners' CVE sets for the same image.",

        "When both scanners report no CVEs for an image, Jaccard is undefined and is not treated as zero.",

        "Corpus-wide Jaccard compares pooled (image, CVE) pairs, preserving image identity.",

        "",

        "## Scan time",

        "",

        timing_summary.to_markdown(index=False),

        "",

        "These summaries use all available recorded scan runs. They describe measured scan duration,",

        "not necessarily total operational cost or equivalent service-side processing.",

        "",

        "## KEV recall",

        "",

        kev_summary.to_markdown(index=False),

        "",

        "Mean recall is averaged over image-scanner groups with at least one KEV CVE in their findings.",

        "Pooled recall is total KEV CVEs found in the top-k rankings divided by total KEV CVEs present",

        "in those eligible image-scanner groups. Groups with no KEV CVEs are excluded from these means.",

        "",

        "## Figures",

        "",

        "- `figures/block_c/jaccard_heatmap.png`",

        "- `figures/block_c/unique_cve_counts.png`",

        "- `figures/block_c/kev_recall_at_10.png`",

        "- `figures/block_c/scan_time_boxplot.png`",

        "",

        "## Interpretation cautions",

        "",

        "- Scanner findings are package-level records; overlap analysis deduplicates to CVE IDs within each image and scanner.",

        "- Non-CVE identifiers are excluded from CVE overlap and prioritisation comparisons.",

        "- CVE detection overlap does not establish that one scanner is more accurate.",

        "- KEV recall is conditional on KEV CVEs present in each scanner's findings, not the entire KEV catalogue.",

        "- The CVSS, EPSS, KEV, and scanner-intelligence snapshot limitations documented in Block B remain applicable.",

        "- Results describe this selected 30-image linux/amd64 sample and should not be generalised to all container images.",

        ""

    ]

    (OUT / "RESULTS.md").write_text(
        "\n".join(report),
        encoding="utf-8"
    )

    # ---------------------------------------------------------
    # 14. FINAL VALIDATION AND OUTPUT
    # ---------------------------------------------------------

    print("\n" + "=" * 65)
    print("BLOCK C ANALYSIS COMPLETED SUCCESSFULLY")
    print("=" * 65)

    print("\nDATASET")
    print("Inventory images:", len(image_names))
    print("Original finding rows:", len(findings))
    print("Valid CVE finding records:", total_valid_rows)
    print("Unique CVEs:", total_unique_cves)
    print("Non-CVE rows excluded:", non_cve_rows)
    print("Timing records:", len(times))

    print("\nUNIQUE CVE TOTALS")
    print(scanner_counts.to_string(index=False))

    print("\nJACCARD SUMMARY")
    print(jaccard_summary.to_string(index=False))

    print("\nTIMING SUMMARY")
    print(timing_summary.to_string(index=False))

    print("\nKEV RECALL SUMMARY")
    print(
        kev_summary.sort_values(
            ["scanner", "criterion", "k"]
        ).to_string(index=False)
    )

    print("\nVALIDATION")
    print("Jaccard comparisons:", len(jaccard_summary))
    print("KEV summary groups:", len(kev_summary))
    print("Expected KEV summary groups:", expected_groups)
    print("Trivy CVSS Recall@20: present")

    print("\nOUTPUT FILES")
    print("Tables and report:", OUT)
    print("Figures:", FIG)

    print("\nGenerated tables:")
    for file in sorted(OUT.glob("*")):
        print(" -", file.name)

    print("\nGenerated figures:")
    for file in sorted(FIG.glob("*")):
        print(" -", file.name)

    print("\nBlock C validation finished.")


if __name__ == "__main__":
    main()
