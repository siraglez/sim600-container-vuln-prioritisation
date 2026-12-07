
"""B4 – Merge CVSS, EPSS and KEV into one row per CVE."""

import argparse
from pathlib import Path

import pandas as pd

from common import DATA, default_findings, load_cve_list

OUTPUT_COLUMNS = [
    "cve_id",
    "cvss_v3",
    "cvss_version",
    "epss",
    "epss_percentile",
    "in_kev",
    "kev_date_added",
]


def load_unique_table(path: Path, required_columns: list[str]) -> pd.DataFrame:
    """Load a lookup table and reject missing or duplicate CVE identifiers."""
    if not path.is_file():
        raise FileNotFoundError(f"Required input file not found: {path}")

    df = pd.read_csv(path, dtype={"cve_id": "string"})

    missing = set(required_columns) - set(df.columns)
    if missing:
        raise ValueError(f"{path} is missing columns: {sorted(missing)}")

    df["cve_id"] = df["cve_id"].str.strip().str.upper()

    if df["cve_id"].isna().any() or (df["cve_id"] == "").any():
        raise ValueError(f"{path} contains empty CVE identifiers.")

    duplicates = df.loc[df["cve_id"].duplicated(keep=False), "cve_id"].unique()
    if len(duplicates):
        raise ValueError(
            f"{path} contains duplicate CVE identifiers: "
            f"{sorted(duplicates)[:10]}"
        )

    return df[required_columns].copy()


def enrich(
    cves: list[str],
    cvss: pd.DataFrame,
    epss: pd.DataFrame,
    kev: pd.DataFrame,
) -> pd.DataFrame:
    """Create exactly one enrichment row per unique CVE."""
    df = pd.DataFrame({"cve_id": sorted(set(cves))})

    df = df.merge(
        cvss[["cve_id", "cvss_v3", "cvss_version"]],
        on="cve_id",
        how="left",
        validate="one_to_one",
    )

    df = df.merge(
        epss[["cve_id", "epss", "epss_percentile"]],
        on="cve_id",
        how="left",
        validate="one_to_one",
    )

    df = df.merge(
        kev[["cve_id", "kev_date_added"]],
        on="cve_id",
        how="left",
        validate="one_to_one",
    )

    df["in_kev"] = df["kev_date_added"].notna()

    return df[OUTPUT_COLUMNS]


def main():
    parser = argparse.ArgumentParser(
        description="Enrich unique findings CVEs with CVSS, EPSS and KEV data."
    )
    parser.add_argument(
        "--findings",
        type=Path,
        default=default_findings(),
        help="Block A findings CSV",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=DATA / "cve_enriched.csv",
        help="Output enrichment CSV",
    )
    args = parser.parse_args()

    cves = load_cve_list(args.findings)

    if not cves:
        raise ValueError(f"No valid CVE identifiers found in {args.findings}")

    cvss = load_unique_table(
        DATA / "cvss.csv",
        ["cve_id", "cvss_v3", "cvss_version"],
    )
    epss = load_unique_table(
        DATA / "epss.csv",
        ["cve_id", "epss", "epss_percentile"],
    )
    kev = load_unique_table(
        DATA / "kev.csv",
        ["cve_id", "kev_date_added"],
    )

    result = enrich(cves, cvss, epss, kev)

    if result["cve_id"].duplicated().any():
        raise RuntimeError("Internal error: duplicate CVEs in enrichment output.")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    result.to_csv(args.out, index=False)

    print(f"Unique CVEs: {len(result)}")
    print(f"With CVSS v3: {result['cvss_v3'].notna().sum()}")
    print(f"With EPSS: {result['epss'].notna().sum()}")
    print(f"In KEV: {result['in_kev'].sum()}")
    print(f"Output: {args.out}")


if __name__ == "__main__":
    main()
