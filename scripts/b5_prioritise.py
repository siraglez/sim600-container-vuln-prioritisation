"""B5 – Build the three rankings per image and scanner and compute KEV recall@k.

Criteria (docs/decisions.md B5–B8):
  cvss        CVSS v3 descending; ties: EPSS, then CVE ID; missing CVSS last
  epss        EPSS descending;   ties: CVSS, then CVE ID; missing EPSS last
  cvss7_epss  CVEs with CVSS >= threshold ranked by EPSS, then all others ranked by EPSS

KEV recall@k = KEV CVEs in the top-k / KEV CVEs in that image-scanner list
(lists without any KEV CVE get recall = empty and are excluded from the summary).

Input:  findings (Block A or sample), data/cve_enriched.csv
Output: results/rankings.csv, results/kev_recall.csv, results/kev_recall_summary.csv

Usage: python scripts/b5_prioritise.py [--findings PATH]
"""
import argparse

import numpy as np
import pandas as pd

from common import DATA, RESULTS, default_findings, load_config


def _order(df: pd.DataFrame, keys: list[str]) -> pd.DataFrame:
    """Sort descending by the numeric keys (missing values last), then by CVE ID."""
    tmp = df.copy()
    sort_cols = []
    for k in keys:
        tmp[f"_{k}"] = tmp[k].fillna(-np.inf)
        sort_cols.append(f"_{k}")
    tmp = tmp.sort_values(sort_cols + ["cve_id"], ascending=[False] * len(keys) + [True])
    return tmp.drop(columns=sort_cols)


def rank(df: pd.DataFrame, criterion: str, threshold: float) -> pd.DataFrame:
    if criterion == "cvss":
        out = _order(df, ["cvss_v3", "epss"])
    elif criterion == "epss":
        out = _order(df, ["epss", "cvss_v3"])
    elif criterion == "cvss7_epss":
        high = df[df["cvss_v3"] >= threshold]
        rest = df[~(df["cvss_v3"] >= threshold)]
        out = pd.concat([_order(high, ["epss", "cvss_v3"]), _order(rest, ["epss", "cvss_v3"])])
    else:
        raise ValueError(criterion)
    out = out.reset_index(drop=True)
    out["rank"] = out.index + 1
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", default=str(default_findings()))
    args = ap.parse_args()
    cfg = load_config()

    findings = pd.read_csv(args.findings, dtype=str)
    findings["cve_id"] = findings["cve_id"].str.strip().str.upper()
    findings = findings[findings["cve_id"].str.startswith("CVE-")]
    # B4: a CVE counts once per image and scanner, even if several packages are affected
    lists = findings[["image", "scanner", "cve_id"]].drop_duplicates()

    enriched = pd.read_csv(DATA / "cve_enriched.csv")
    lists = lists.merge(enriched[["cve_id", "cvss_v3", "epss", "in_kev"]], on="cve_id", how="left")
    lists["in_kev"] = lists["in_kev"].fillna(False).astype(bool)

    rankings, recall = [], []
    for (image, scanner), group in lists.groupby(["image", "scanner"]):
        n_kev = int(group["in_kev"].sum())
        for crit in cfg["criteria"]:
            r = rank(group, crit, cfg["cvss_threshold"])
            r.insert(0, "criterion", crit)
            rankings.append(r)
            for k in cfg["top_k"]:
                hits = int(r.head(k)["in_kev"].sum())
                recall.append({"image": image, "scanner": scanner, "criterion": crit, "k": k,
                               "n_cves": len(r), "n_kev": n_kev, "kev_in_topk": hits,
                               "recall": hits / n_kev if n_kev else np.nan})

    RESULTS.mkdir(exist_ok=True)
    rk = pd.concat(rankings)[["image", "scanner", "criterion", "rank", "cve_id", "cvss_v3", "epss", "in_kev"]]
    rk.to_csv(RESULTS / "rankings.csv", index=False)
    rc = pd.DataFrame(recall)
    rc.to_csv(RESULTS / "kev_recall.csv", index=False)

    with_kev = rc[rc["n_kev"] > 0]
    summary = (with_kev.groupby(["scanner", "criterion", "k"])
               .agg(images_with_kev=("image", "nunique"),
                    mean_recall=("recall", "mean"),
                    kev_in_topk=("kev_in_topk", "sum"),
                    n_kev=("n_kev", "sum"))
               .reset_index())
    summary["pooled_recall"] = summary["kev_in_topk"] / summary["n_kev"]
    summary = summary.drop(columns=["kev_in_topk", "n_kev"])
    summary.to_csv(RESULTS / "kev_recall_summary.csv", index=False)

    no_kev = rc[rc["n_kev"] == 0][["image", "scanner"]].drop_duplicates()
    print(f"{lists[['image', 'scanner']].drop_duplicates().shape[0]} image-scanner lists, "
          f"{len(no_kev)} without any KEV CVE (excluded from recall)")
    print(summary.round(3).to_string(index=False))


if __name__ == "__main__":
    main()
