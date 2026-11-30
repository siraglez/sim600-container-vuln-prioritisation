"""B4 – Merge CVSS, EPSS and KEV into one table per CVE.

Input:  findings (Block A or sample), data/cvss.csv, data/epss.csv, data/kev.csv
Output: data/cve_enriched.csv
        (cve_id, cvss_v3, cvss_version, epss, epss_percentile, in_kev, kev_date_added)

Usage: python scripts/b4_enrich.py [--findings PATH]
"""
import argparse

import pandas as pd

from common import DATA, default_findings, load_cve_list


def enrich(cves: list[str], cvss: pd.DataFrame, epss: pd.DataFrame, kev: pd.DataFrame) -> pd.DataFrame:
    df = pd.DataFrame({"cve_id": cves})
    df = df.merge(cvss[["cve_id", "cvss_v3", "cvss_version"]], on="cve_id", how="left")
    df = df.merge(epss[["cve_id", "epss", "epss_percentile"]], on="cve_id", how="left")
    df = df.merge(kev[["cve_id", "kev_date_added"]], on="cve_id", how="left")
    df["in_kev"] = df["kev_date_added"].notna()
    return df[["cve_id", "cvss_v3", "cvss_version", "epss", "epss_percentile", "in_kev", "kev_date_added"]]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", default=str(default_findings()))
    args = ap.parse_args()

    cves = load_cve_list(args.findings)
    df = enrich(cves,
                pd.read_csv(DATA / "cvss.csv"),
                pd.read_csv(DATA / "epss.csv"),
                pd.read_csv(DATA / "kev.csv"))
    df.to_csv(DATA / "cve_enriched.csv", index=False)

    n = len(df)
    print(f"{n} unique CVEs -> data/cve_enriched.csv")
    print(f"  with CVSS v3: {df['cvss_v3'].notna().sum()} ({df['cvss_v3'].notna().mean():.0%})")
    print(f"  with EPSS:    {df['epss'].notna().sum()} ({df['epss'].notna().mean():.0%})")
    print(f"  in KEV:       {df['in_kev'].sum()}")


if __name__ == "__main__":
    main()
