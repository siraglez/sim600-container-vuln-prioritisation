"""Pilot helper: convert one Trivy JSON report into rows of findings.csv.

This is only for testing Block B/C scripts before Block A delivers the real
findings. Block A owns the final, multi-scanner version.

Example:
  trivy image --platform linux/amd64 --format json -o trivy_nginx.json nginx:latest
  python tools/trivy_to_findings.py trivy_nginx.json --image nginx --out data/findings.csv
"""
import argparse
import json
from pathlib import Path

import pandas as pd

COLUMNS = ["image", "digest", "scanner", "cve_id", "package", "installed_version", "scanner_severity"]


def convert(report: dict, image: str) -> pd.DataFrame:
    digest = ""
    meta = report.get("Metadata", {})
    if meta.get("RepoDigests"):
        digest = meta["RepoDigests"][0].split("@")[-1]
    rows = []
    for result in report.get("Results", []):
        for v in result.get("Vulnerabilities") or []:
            rows.append({"image": image, "digest": digest, "scanner": "trivy",
                         "cve_id": v.get("VulnerabilityID"), "package": v.get("PkgName"),
                         "installed_version": v.get("InstalledVersion"),
                         "scanner_severity": v.get("Severity")})
    return pd.DataFrame(rows, columns=COLUMNS)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("report")
    ap.add_argument("--image", required=True)
    ap.add_argument("--out", default="data/findings.csv")
    args = ap.parse_args()

    df = convert(json.loads(Path(args.report).read_text()), args.image)
    out = Path(args.out)
    if out.exists():  # append to an existing pilot file
        df = pd.concat([pd.read_csv(out, dtype=str), df]).drop_duplicates()
    df.to_csv(out, index=False)
    print(f"{len(df)} rows in {out}")


if __name__ == "__main__":
    main()
