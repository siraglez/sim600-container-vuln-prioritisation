"""B7 – Prospective check of EPSS against KEV (decision B12).

Teacher feedback: EPSS partly uses exploitation evidence, so CVEs that are
already in KEV tend to have high EPSS, which makes EPSS look better than it is.
Here EPSS is taken from an EARLIER date T0, and only CVEs that were added to KEV
AFTER T0 (up to the snapshot date) count as hits. So EPSS has to "predict"
exploitation it could not know about yet.

Population (per scanner, combined over all images):
  CVEs found by the scanner that already had an EPSS score at T0
  and were NOT in KEV at T0.
Hits: CVEs with T0 < kev_date_added <= snapshot date.
Criteria: cvss (current NVD score), epss (EPSS at T0), cvss7_epss (both).

Before running, download EPSS for T0:
  python scripts/b2_download_epss.py --date 2026-06-06 --out data/epss_t0.csv

Input:  findings, data/cve_enriched.csv, data/epss_t0.csv
Output: results/prospective_recall_<T0>.csv     (t0, scanner, criterion, k, n_cves, n_kev_new, kev_in_topk, recall)
        results/prospective_kev_ranks_<T0>.csv  (t0, scanner, criterion, cve_id, kev_date_added, rank, n_cves, cvss_v3, epss_t0)

Usage: python scripts/b7_prospective_epss.py [--epss-t0 PATH] [--findings PATH] [--k 10 20 50 100]
"""
import argparse

import pandas as pd

from b5_prioritise import rank
from common import DATA, RESULTS, default_findings, load_config

CVE_PATTERN = r"CVE-\d{4}-\d{4,}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--epss-t0", default=str(DATA / "epss_t0.csv"),
                    help="EPSS file for the earlier date T0 (made with b2 --out)")
    ap.add_argument("--findings", default=str(default_findings()))
    ap.add_argument("--k", type=int, nargs="+", default=[10, 20, 50, 100])
    args = ap.parse_args()
    cfg = load_config()

    epss_t0 = pd.read_csv(args.epss_t0)
    t0 = str(epss_t0["epss_date"].iloc[0])
    epss_t0 = epss_t0[["cve_id", "epss"]].rename(columns={"epss": "epss_t0"})

    findings = pd.read_csv(args.findings, dtype=str)
    findings["cve_id"] = findings["cve_id"].str.strip().str.upper()
    findings = findings[findings["cve_id"].str.fullmatch(CVE_PATTERN, na=False)]
    lists = findings[["scanner", "cve_id"]].drop_duplicates()

    enriched = pd.read_csv(DATA / "cve_enriched.csv", dtype={"kev_date_added": str})
    lists = lists.merge(enriched[["cve_id", "cvss_v3", "kev_date_added"]], on="cve_id", how="left")
    lists = lists.merge(epss_t0, on="cve_id", how="left")

    already_in_kev = lists["kev_date_added"].notna() & (lists["kev_date_added"] <= t0)
    population = lists[lists["epss_t0"].notna() & ~already_in_kev].copy()
    population["in_kev"] = population["kev_date_added"].notna()  # added after T0
    # rank() uses the column "epss": here that is the EPSS score at T0
    population["epss"] = population["epss_t0"]

    print(f"T0 = {t0}, snapshot = {cfg['snapshot_date']}")
    print(f"CVEs left out: {int((lists['epss_t0'].isna()).sum())} without EPSS at T0 (too new), "
          f"{int(already_in_kev.sum())} already in KEV at T0 (rows per scanner)")

    recall, kev_ranks = [], []
    for scanner, group in population.groupby("scanner"):
        n_new = int(group["in_kev"].sum())
        for crit in cfg["criteria"]:
            r = rank(group, crit, cfg["cvss_threshold"])
            for k in args.k:
                hits = int(r.head(k)["in_kev"].sum())
                recall.append({"t0": t0, "scanner": scanner, "criterion": crit, "k": k,
                               "n_cves": len(r), "n_kev_new": n_new, "kev_in_topk": hits,
                               "recall": hits / n_new if n_new else None})
            for _, row in r[r["in_kev"]].iterrows():
                kev_ranks.append({"t0": t0, "scanner": scanner, "criterion": crit,
                                  "cve_id": row["cve_id"], "kev_date_added": row["kev_date_added"],
                                  "rank": row["rank"], "n_cves": len(r),
                                  "cvss_v3": row["cvss_v3"], "epss_t0": row["epss_t0"]})

    RESULTS.mkdir(exist_ok=True)
    rc = pd.DataFrame(recall)
    rc.to_csv(RESULTS / f"prospective_recall_{t0}.csv", index=False)
    kr = pd.DataFrame(kev_ranks)
    kr.to_csv(RESULTS / f"prospective_kev_ranks_{t0}.csv", index=False)

    if rc.empty or rc["n_kev_new"].max() == 0:
        print("No CVE in the population was added to KEV after T0 -> choose a different T0.")
        return
    print("New KEV CVEs per scanner:", rc.groupby("scanner")["n_kev_new"].first().to_dict())
    print(rc.pivot_table(index=["scanner", "criterion"], columns="k", values="recall").round(2).to_string())


if __name__ == "__main__":
    main()