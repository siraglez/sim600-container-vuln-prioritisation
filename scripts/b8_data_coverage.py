"""B8 – How many IDs were excluded and how many CVEs lack scores (decisions B1, B9).

Teacher feedback: report how many non-CVE IDs were excluded and how many CVEs
have no NVD score.

Input:  findings (Block A), data/cve_enriched.csv
Output: results/excluded_ids.csv  (scanner, id_type, unique_ids, finding_rows)
        results/cve_coverage.csv  (scanner, unique_cves, with_cvss_v3, without_cvss_v3,
                                   with_epss, without_epss, in_kev)
        "all" = all scanners together (each ID / CVE counted once)

Usage: python scripts/b8_data_coverage.py [--findings PATH]
"""
import argparse

import pandas as pd

from common import DATA, RESULTS, default_findings

CVE_PATTERN = r"CVE-\d{4}-\d{4,}"


def id_type(cve_id: str) -> str:
    """CVE, malformed CVE (e.g. CVE-2026-1965_1) or the prefix of other IDs (GHSA, TEMP, GO, ALAS ...)."""
    if pd.Series([cve_id]).str.fullmatch(CVE_PATTERN).iloc[0]:
        return "CVE"
    if cve_id.startswith("CVE-"):
        return "CVE (malformed)"
    return cve_id.split("-")[0] if "-" in cve_id else "other"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", default=str(default_findings()))
    args = ap.parse_args()

    findings = pd.read_csv(args.findings, dtype=str)
    findings["cve_id"] = findings["cve_id"].fillna("").str.strip().str.upper()
    types = {i: id_type(i) for i in findings["cve_id"].unique()}
    findings["id_type"] = findings["cve_id"].map(types)
    every = findings.assign(scanner="all")
    both = pd.concat([findings, every])

    excluded = (both[both["id_type"] != "CVE"]
                .groupby(["scanner", "id_type"])
                .agg(unique_ids=("cve_id", "nunique"), finding_rows=("cve_id", "size"))
                .reset_index())

    enriched = pd.read_csv(DATA / "cve_enriched.csv")
    cves = both[both["id_type"] == "CVE"][["scanner", "cve_id"]].drop_duplicates()
    cves = cves.merge(enriched[["cve_id", "cvss_v3", "epss", "in_kev"]], on="cve_id", how="left")
    coverage = (cves.groupby("scanner")
                .agg(unique_cves=("cve_id", "size"),
                     with_cvss_v3=("cvss_v3", "count"),
                     with_epss=("epss", "count"),
                     in_kev=("in_kev", lambda s: int(s.fillna(False).astype(bool).sum())))
                .reset_index())
    coverage["without_cvss_v3"] = coverage["unique_cves"] - coverage["with_cvss_v3"]
    coverage["without_epss"] = coverage["unique_cves"] - coverage["with_epss"]
    coverage = coverage[["scanner", "unique_cves", "with_cvss_v3", "without_cvss_v3",
                         "with_epss", "without_epss", "in_kev"]]

    RESULTS.mkdir(exist_ok=True)
    excluded.to_csv(RESULTS / "excluded_ids.csv", index=False)
    coverage.to_csv(RESULTS / "cve_coverage.csv", index=False)
    print("Excluded IDs (not valid CVE IDs):")
    print(excluded.to_string(index=False))
    print("\nCVE coverage:")
    print(coverage.to_string(index=False))


if __name__ == "__main__":
    main()