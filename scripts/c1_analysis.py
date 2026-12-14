
from pathlib import Path
import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
FINDINGS_FILE = ROOT / "data" / "findings.csv"
OUTPUT_FILE = ROOT / "results" / "cve_counts.csv"

PACKAGE_TO_EXCLUDE = "linux-libc-dev"


def main():
    if not FINDINGS_FILE.exists():
        raise FileNotFoundError(f"Findings file not found: {FINDINGS_FILE}")

    findings = pd.read_csv(FINDINGS_FILE)

    required_columns = {"scanner", "cve_id", "package"}
    missing = required_columns - set(findings.columns)

    if missing:
        raise ValueError(f"Missing required columns: {sorted(missing)}")

    # Keep valid CVE identifiers only.
    findings["cve_id"] = findings["cve_id"].astype(str).str.strip()
    findings["package"] = findings["package"].fillna("").astype(str).str.strip()
    findings["scanner"] = findings["scanner"].astype(str).str.lower().str.strip()

    valid = findings[
        findings["cve_id"].str.match(r"^CVE-\d{4}-\d+$", na=False)
    ].copy()

    results = []

    for scanner, group in valid.groupby("scanner"):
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
            "cves_exclusive_to_linux_libc_dev": len(libc_cves - other_cves),
            "cves_in_both_package_groups": len(libc_cves & other_cves),
            "remaining_after_exclusion": len(other_cves),
        })

    output = pd.DataFrame(results).sort_values("scanner")

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    output.to_csv(OUTPUT_FILE, index=False)

    print("\nBlock C – CVE count analysis")
    print(output.to_string(index=False))
    print(f"\nSaved results to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
