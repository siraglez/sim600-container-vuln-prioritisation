"""Convert a Trivy JSON report to the project's seven-column findings schema.

The expected registry digest is mandatory. Trivy's RepoDigests must contain it;
we do not infer identity from ImageID (which is a local config ID).
"""
import argparse
import csv
import json
import re
from pathlib import Path

COLUMNS = ["image", "digest", "scanner", "cve_id", "package", "installed_version", "scanner_severity"]
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")


def convert(report: dict, image: str, expected_digest: str) -> list[dict]:
    if not DIGEST_RE.fullmatch(expected_digest):
        raise ValueError("Expected digest must be a full sha256 digest")
    repo_digests = report.get("Metadata", {}).get("RepoDigests") or []
    if not any(str(item).endswith("@" + expected_digest) for item in repo_digests):
        raise ValueError(
            "Expected digest not found in Trivy Metadata.RepoDigests; "
            f"expected={expected_digest}, report={repo_digests}"
        )

    rows = []
    for result in report.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            vuln_id = str(vuln.get("VulnerabilityID") or "").strip().upper()
            if not vuln_id:
                raise ValueError("Trivy vulnerability record has no VulnerabilityID")
            package = str(vuln.get("PkgName") or "").strip()
            version = str(vuln.get("InstalledVersion") or "").strip()
            severity = str(vuln.get("Severity") or "UNKNOWN").strip().upper()
            if not package or not version:
                raise ValueError(f"Trivy record {vuln_id} lacks package or installed version")
            rows.append({"image": image, "digest": expected_digest, "scanner": "trivy",
                         "cve_id": vuln_id, "package": package,
                         "installed_version": version, "scanner_severity": severity})
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("report")
    ap.add_argument("--image", required=True)
    ap.add_argument("--digest", required=True)
    ap.add_argument("--out", required=True, help="Write a per-report CSV; does not modify shared findings.csv")
    args = ap.parse_args()
    report = json.loads(Path(args.report).read_text(encoding="utf-8-sig"))
    rows = convert(report, args.image, args.digest)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Trivy rows: {len(rows)}; unique identifiers: {len({r['cve_id'] for r in rows})}; output: {out}")


if __name__ == "__main__":
    main()
