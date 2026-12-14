
from pathlib import Path
from itertools import combinations
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
PACKAGE = "linux-libc-dev"


def load_findings():
    path = ROOT / "data" / "findings.csv"
    df = pd.read_csv(path)
    required = {"image", "scanner", "cve_id", "package"}
    if not required.issubset(df.columns):
        raise ValueError(f"Missing columns: {required - set(df.columns)}")

    for col in ["image", "scanner", "cve_id", "package"]:
        df[col] = df[col].fillna("").astype(str).str.strip()

    df["scanner"] = df["scanner"].str.lower()
    return df[df["cve_id"].str.match(r"^CVE-\d{4}-\d+$")].copy()


def cve_counts(df):
    rows = []
    for scanner, group in df.groupby("scanner"):
        libc = group[group.package.str.casefold() == PACKAGE]
        other = group[group.package.str.casefold() != PACKAGE]
        a, b = set(libc.cve_id), set(other.cve_id)
        rows.append({
            "scanner": scanner,
            "total_unique_cves": len(a | b),
            "linux_libc_dev_cves": len(a),
            "cves_exclusive_to_linux_libc_dev": len(a - b),
            "cves_in_both_package_groups": len(a & b),
            "remaining_after_exclusion": len(b)
        })
    result = pd.DataFrame(rows).sort_values("scanner")
    result.to_csv(RESULTS / "cve_counts.csv", index=False)
    print("\nCVE COUNTS\n", result.to_string(index=False))


def jaccard(df):
    rows = []
    for image in sorted(df.image.unique()):
        data = df[df.image == image]
        for a, b in combinations(["trivy", "grype", "scout"], 2):
            for exclude in [False, True]:
                subset = data
                if exclude:
                    subset = data[data.package.str.casefold() != PACKAGE]
                x = set(subset.loc[subset.scanner == a, "cve_id"])
                y = set(subset.loc[subset.scanner == b, "cve_id"])
                union = x | y
                rows.append({
                    "image": image, "scanner_a": a, "scanner_b": b,
                    "package_scope": "excluding_linux_libc_dev" if exclude else "all_packages",
                    "cves_scanner_a": len(x), "cves_scanner_b": len(y),
                    "intersection": len(x & y), "union": len(union),
                    "jaccard": len(x & y) / len(union) if union else float("nan")
                })

    result = pd.DataFrame(rows)
    result.to_csv(RESULTS / "jaccard_per_image.csv", index=False)
    summary = result.groupby(
        ["scanner_a", "scanner_b", "package_scope"], as_index=False
    ).agg(
        images_compared=("image", "count"),
        images_with_defined_jaccard=("jaccard", "count"),
        mean_jaccard=("jaccard", "mean"),
        median_jaccard=("jaccard", "median")
    )
    summary.to_csv(RESULTS / "jaccard_summary.csv", index=False)
    print("\nJACCARD SUMMARY\n", summary.to_string(index=False))


def scan_times():
    path = ROOT / "logs" / "scan_times.csv"
    df = pd.read_csv(path)
    required = {"image", "scanner", "run", "duration_sec"}
    if not required.issubset(df.columns):
        raise ValueError(f"Missing columns: {required - set(df.columns)}")

    df["run"] = pd.to_numeric(df.run, errors="raise")
    df["duration_sec"] = pd.to_numeric(df.duration_sec, errors="raise")
    run1 = df[df.run == 1].copy()

    if run1.empty or run1.duration_sec.isna().any() or (run1.duration_sec < 0).any():
        raise ValueError("Invalid run 1 scan-time data")

    run1.to_csv(RESULTS / "scan_times_run1.csv", index=False)
    summary = run1.groupby("scanner").duration_sec.agg(
        images="count", mean_seconds="mean", median_seconds="median",
        min_seconds="min", max_seconds="max"
    ).reset_index()
    summary.to_csv(RESULTS / "scan_times_summary.csv", index=False)
    print("\nSCAN TIMES (RUN 1)\n", summary.round(3).to_string(index=False))
    print("\nNote: Grype timing requires verification with Nishan.")


def main():
    RESULTS.mkdir(parents=True, exist_ok=True)
    findings = load_findings()
    print(f"Valid CVE rows: {len(findings)} | Images: {findings.image.nunique()}")
    cve_counts(findings)
    jaccard(findings)
    scan_times()
    print("\nBlock C analyses completed.")


if __name__ == "__main__":
    main()
