
"""B5 – Build vulnerability rankings and calculate KEV recall@k."""

import argparse
from pathlib import Path

import numpy as np
import pandas as pd

from common import DATA, RESULTS, default_findings, load_config, valid_cve_ids


RANKING_COLUMNS = [
    "image", "scanner", "criterion", "rank", "cve_id",
    "cvss_v3", "epss", "in_kev",
]

RECALL_COLUMNS = [
    "image", "scanner", "criterion", "k",
    "n_cves", "n_kev", "kev_in_topk", "recall",
]

KEV_RANK_COLUMNS = [
    "image", "scanner", "criterion", "cve_id",
    "rank", "n_cves", "cvss_v3", "epss",
]

SUMMARY_COLUMNS = [
    "scanner", "criterion", "k",
    "images_with_kev", "mean_recall", "pooled_recall",
]

KEV_SUMMARY_COLUMNS = [
    "scanner", "criterion", "kev_cves",
    "median_rank", "mean_rank", "worst_rank",
]


def _order(df: pd.DataFrame, keys: list[str]) -> pd.DataFrame:
    """Sort descending by numeric scores, missing values last, then CVE ID."""
    result = df.copy()
    sort_columns = []

    for key in keys:
        result[f"_{key}"] = pd.to_numeric(result[key], errors="coerce")
        result[f"_{key}"] = result[f"_{key}"].fillna(-np.inf)
        sort_columns.append(f"_{key}")

    result = result.sort_values(
        sort_columns + ["cve_id"],
        ascending=[False] * len(keys) + [True],
        kind="mergesort",
    )

    return result.drop(columns=sort_columns)


def rank(df: pd.DataFrame, criterion: str, threshold: float) -> pd.DataFrame:
    """Apply one of the three pre-defined prioritisation criteria."""

    if criterion == "cvss":
        result = _order(df, ["cvss_v3", "epss"])

    elif criterion == "epss":
        result = _order(df, ["epss", "cvss_v3"])

    elif criterion == "cvss7_epss":
        high = df[df["cvss_v3"] >= threshold]
        rest = df[df["cvss_v3"].isna() | (df["cvss_v3"] < threshold)]

        result = pd.concat(
            [
                _order(high, ["epss", "cvss_v3"]),
                _order(rest, ["epss", "cvss_v3"]),
            ]
        )

    else:
        raise ValueError(f"Unknown ranking criterion: {criterion}")

    result = result.reset_index(drop=True)
    result["rank"] = np.arange(1, len(result) + 1)

    return result


def parse_bool(series: pd.Series) -> pd.Series:
    """Convert explicit boolean values safely; reject ambiguous values."""

    mapping = {
        "true": True,
        "false": False,
        "1": True,
        "0": False,
    }

    values = series.astype("string").str.strip().str.lower()
    parsed = values.map(mapping)

    invalid = values.notna() & parsed.isna()
    if invalid.any():
        raise ValueError(
            f"Invalid in_kev values: {values[invalid].unique().tolist()}"
        )

    return parsed.fillna(False).astype(bool)


def load_inputs(findings_path: Path, enriched_path: Path) -> pd.DataFrame:
    """Create one CVE-level row per image and scanner."""

    if not findings_path.is_file():
        raise FileNotFoundError(f"Findings file not found: {findings_path}")

    if not enriched_path.is_file():
        raise FileNotFoundError(f"Enrichment file not found: {enriched_path}")

    findings = pd.read_csv(findings_path, dtype=str)

    required_findings = {"image", "scanner", "cve_id"}
    missing = required_findings - set(findings.columns)

    if missing:
        raise ValueError(f"Findings file missing columns: {sorted(missing)}")

    findings["cve_id"] = findings["cve_id"].str.strip().str.upper()
    valid_ids = set(valid_cve_ids(findings["cve_id"]))

    findings = findings[
        findings["cve_id"].isin(valid_ids)
    ].copy()

    findings = findings.dropna(subset=["image", "scanner"])
    findings["image"] = findings["image"].str.strip()
    findings["scanner"] = findings["scanner"].str.strip()

    findings = findings[
        (findings["image"] != "") & (findings["scanner"] != "")
    ]

    # One row per image, scanner and CVE.
    lists = findings[["image", "scanner", "cve_id"]].drop_duplicates()

    enriched = pd.read_csv(
        enriched_path,
        dtype={"cve_id": "string"},
    )

    required_enriched = {
        "cve_id", "cvss_v3", "epss", "in_kev"
    }
    missing = required_enriched - set(enriched.columns)

    if missing:
        raise ValueError(
            f"Enrichment file missing columns: {sorted(missing)}"
        )

    enriched["cve_id"] = enriched["cve_id"].str.strip().str.upper()

    if enriched["cve_id"].isna().any():
        raise ValueError("Enrichment file contains empty CVE identifiers.")

    if enriched["cve_id"].duplicated().any():
        duplicates = enriched.loc[
            enriched["cve_id"].duplicated(keep=False), "cve_id"
        ].unique()

        raise ValueError(
            f"Duplicate CVEs in enrichment file: {duplicates[:10].tolist()}"
        )

    enriched["cvss_v3"] = pd.to_numeric(
        enriched["cvss_v3"], errors="coerce"
    )
    enriched["epss"] = pd.to_numeric(
        enriched["epss"], errors="coerce"
    )
    enriched["in_kev"] = parse_bool(enriched["in_kev"])

    lists = lists.merge(
        enriched[["cve_id", "cvss_v3", "epss", "in_kev"]],
        on="cve_id",
        how="left",
        validate="many_to_one",
        indicator=True,
    )

    unmatched = lists["_merge"] != "both"
    if unmatched.any():
        missing_ids = lists.loc[unmatched, "cve_id"].unique()
        raise ValueError(
            f"{len(missing_ids)} CVEs missing from enrichment: "
            f"{missing_ids[:10].tolist()}"
        )

    return lists.drop(columns="_merge")


def main():
    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument(
        "--findings",
        type=Path,
        default=default_findings(),
    )
    parser.add_argument(
        "--enriched",
        type=Path,
        default=DATA / "cve_enriched.csv",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=RESULTS,
    )
    parser.add_argument(
        "--scored-only",
        action="store_true",
        help="Keep only CVEs with both CVSS v3 and EPSS.",
    )

    args = parser.parse_args()

    config = load_config()
    criteria = config["criteria"]
    threshold = float(config["cvss_threshold"])
    top_k = sorted(set(int(k) for k in config["top_k"]))

    if not criteria or not top_k or any(k < 1 for k in top_k):
        raise ValueError("Invalid criteria or top_k configuration.")

    lists = load_inputs(args.findings, args.enriched)

    if args.scored_only:
        before = len(lists)
        lists = lists[
            lists["cvss_v3"].notna() & lists["epss"].notna()
        ].copy()

        print(
            f"Scored-only: kept {len(lists)} of {before} "
            "image-scanner-CVE rows."
        )

    rankings = []
    recalls = []

    for (image, scanner), group in lists.groupby(
        ["image", "scanner"], sort=True
    ):
        n_kev = int(group["in_kev"].sum())

        for criterion in criteria:
            ranked = rank(group, criterion, threshold)

            # Assign rather than insert: group already contains image/scanner.
            ranked["criterion"] = criterion
            ranked["scanner"] = scanner
            ranked["image"] = image

            rankings.append(ranked)

            for k in top_k:
                hits = int(ranked.head(k)["in_kev"].sum())

                recalls.append({
                    "image": image,
                    "scanner": scanner,
                    "criterion": criterion,
                    "k": k,
                    "n_cves": len(ranked),
                    "n_kev": n_kev,
                    "kev_in_topk": hits,
                    "recall": hits / n_kev if n_kev else np.nan,
                })

    args.out_dir.mkdir(parents=True, exist_ok=True)
    suffix = "_scored" if args.scored_only else ""

    if rankings:
        ranking_df = pd.concat(rankings, ignore_index=True)
        ranking_df = ranking_df[RANKING_COLUMNS]
    else:
        ranking_df = pd.DataFrame(columns=RANKING_COLUMNS)

    recall_df = pd.DataFrame(recalls, columns=RECALL_COLUMNS)

    ranking_df.to_csv(
        args.out_dir / f"rankings{suffix}.csv",
        index=False,
    )
    recall_df.to_csv(
        args.out_dir / f"kev_recall{suffix}.csv",
        index=False,
    )

    if not ranking_df.empty:
        sizes = (
            ranking_df.groupby(["image", "scanner", "criterion"])
            .size()
            .rename("n_cves")
            .reset_index()
        )

        kev_ranks = ranking_df[
            ranking_df["in_kev"]
        ].merge(
            sizes,
            on=["image", "scanner", "criterion"],
            validate="many_to_one",
        )

        kev_ranks = kev_ranks[KEV_RANK_COLUMNS]
    else:
        kev_ranks = pd.DataFrame(columns=KEV_RANK_COLUMNS)

    kev_ranks.to_csv(
        args.out_dir / f"kev_ranks{suffix}.csv",
        index=False,
    )

    if not kev_ranks.empty:
        kev_summary = (
            kev_ranks.groupby(["scanner", "criterion"])
            .agg(
                kev_cves=("cve_id", "size"),
                median_rank=("rank", "median"),
                mean_rank=("rank", "mean"),
                worst_rank=("rank", "max"),
            )
            .reset_index()
        )
    else:
        kev_summary = pd.DataFrame(columns=KEV_SUMMARY_COLUMNS)

    kev_summary.to_csv(
        args.out_dir / f"kev_ranks_summary{suffix}.csv",
        index=False,
    )

    with_kev = recall_df[recall_df["n_kev"] > 0]

    if not with_kev.empty:
        recall_summary = (
            with_kev.groupby(["scanner", "criterion", "k"])
            .agg(
                images_with_kev=("image", "nunique"),
                mean_recall=("recall", "mean"),
                kev_in_topk=("kev_in_topk", "sum"),
                n_kev=("n_kev", "sum"),
            )
            .reset_index()
        )

        recall_summary["pooled_recall"] = (
            recall_summary["kev_in_topk"] / recall_summary["n_kev"]
        )

        recall_summary = recall_summary[SUMMARY_COLUMNS]
    else:
        recall_summary = pd.DataFrame(columns=SUMMARY_COLUMNS)

    recall_summary.to_csv(
        args.out_dir / f"kev_recall_summary{suffix}.csv",
        index=False,
    )

    print(f"Image-scanner-CVE rows: {len(lists)}")
    print(f"Ranking rows: {len(ranking_df)}")
    print(f"KEV ranking rows: {len(kev_ranks)}")
    print(f"Output directory: {args.out_dir}")

    if not recall_summary.empty:
        print("\nKEV recall summary:")
        print(recall_summary.round(3).to_string(index=False))
    else:
        print("\nNo KEV-positive image-scanner lists to summarise.")


if __name__ == "__main__":
    main()
