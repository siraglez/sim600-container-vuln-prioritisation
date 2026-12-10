"""B6 – Combined ranking per scanner over all images (decision B11).

Teacher feedback: few images contain KEV CVEs, so recall per image is often
undefined. Here every scanner gets ONE ranking with all the CVEs it found in
any image (each CVE counted once), ranked with the same three criteria as b5.

KEV recall@k = KEV CVEs in the top-k / all KEV CVEs found by that scanner.

Input:  findings (Block A), data/cve_enriched.csv
Output: results/combined_recall.csv     (scanner, criterion, k, n_cves, n_kev, kev_in_topk, recall)
        results/combined_kev_ranks.csv  (scanner, criterion, cve_id, rank, n_cves, cvss_v3, epss)

Usage: python scripts/b6_combined_ranking.py [--findings PATH] [--k 10 20 50 100]
"""
import argparse

import pandas as pd

from b5_prioritise import rank
from common import DATA, RESULTS, default_findings, load_config

CVE_PATTERN = r"CVE-\d{4}-\d{4,}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", default=str(default_findings()))
    ap.add_argument("--k", type=int, nargs="+", default=[10, 20, 50, 100])
    args = ap.parse_args()
    cfg = load_config()

    findings = pd.read_csv(args.findings, dtype=str)
    findings["cve_id"] = findings["cve_id"].str.strip().str.upper()
    findings = findings[findings["cve_id"].str.fullmatch(CVE_PATTERN, na=False)]
    # one row per scanner and CVE, no matter in how many images it was found
    lists = findings[["scanner", "cve_id"]].drop_duplicates()

    enriched = pd.read_csv(DATA / "cve_enriched.csv")
    lists = lists.merge(enriched[["cve_id", "cvss_v3", "epss", "in_kev"]], on="cve_id", how="left")
    lists["in_kev"] = lists["in_kev"].fillna(False).astype(bool)

    recall, kev_ranks = [], []
    for scanner, group in lists.groupby("scanner"):
        n_kev = int(group["in_kev"].sum())
        for crit in cfg["criteria"]:
            r = rank(group, crit, cfg["cvss_threshold"])
            for k in args.k:
                hits = int(r.head(k)["in_kev"].sum())
                recall.append({"scanner": scanner, "criterion": crit, "k": k,
                               "n_cves": len(r), "n_kev": n_kev, "kev_in_topk": hits,
                               "recall": hits / n_kev if n_kev else None})
            kev = r[r["in_kev"]]
            for _, row in kev.iterrows():
                kev_ranks.append({"scanner": scanner, "criterion": crit, "cve_id": row["cve_id"],
                                  "rank": row["rank"], "n_cves": len(r),
                                  "cvss_v3": row["cvss_v3"], "epss": row["epss"]})

    RESULTS.mkdir(exist_ok=True)
    rc = pd.DataFrame(recall)
    rc.to_csv(RESULTS / "combined_recall.csv", index=False)
    pd.DataFrame(kev_ranks).to_csv(RESULTS / "combined_kev_ranks.csv", index=False)

    table = rc.pivot_table(index=["scanner", "criterion"], columns="k", values="recall")
    print("KEV recall@k, one combined ranking per scanner:")
    print(table.round(2).to_string())


if __name__ == "__main__":
    main()