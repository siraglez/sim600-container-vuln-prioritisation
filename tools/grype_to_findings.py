"""Convert a Grype JSON report to the project's seven-column findings schema.

The expected registry digest is mandatory and is checked against repoDigests.
An empty matches array is a valid successful scan with zero findings.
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
    target = report.get("source", {}).get("target", {})
    repo_digests = target.get("repoDigests") or []
    if not any(str(item).endswith("@" + expected_digest) for item in repo_digests):
        raise ValueError(
            "Expected digest not found in Grype source.target.repoDigests; "
            f"expected={expected_digest}, report={repo_digests}"
        )
    matches = report.get("matches")
    if not isinstance(matches, list):
        raise ValueError("Grype report does not contain a matches array")

    rows = []
    for index, match in enumerate(matches, start=1):
        vulnerability = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        vuln_id = str(vulnerability.get("id") or "").strip().upper()
        package = str(artifact.get("name") or "").strip()
        version = str(artifact.get("version") or "").strip()
        severity = str(vulnerability.get("severity") or "UNKNOWN").strip().upper()
        if not vuln_id or not package or not version:
            raise ValueError(f"Grype match {index} lacks vulnerability ID, package, or version")
        rows.append({"image": image, "digest": expected_digest, "scanner": "grype",
                     "cve_id": vuln_id, "package": package,
                     "installed_version": version, "scanner_severity": severity})
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("input")
    ap.add_argument("--image", required=True)
    ap.add_argument("--digest", required=True)
    ap.add_argument("--out", required=True, help="Write a per-report CSV; does not modify shared findings.csv")
    args = ap.parse_args()
    report = json.loads(Path(args.input).read_text(encoding="utf-8-sig"))
    rows = convert(report, args.image, args.digest)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    non_cve = sorted({r["cve_id"] for r in rows if not re.fullmatch(r"CVE-\d{4}-\d+", r["cve_id"])})
    print(f"Grype rows: {len(rows)}; unique identifiers: {len({r['cve_id'] for r in rows})}; non-CVE identifiers: {len(non_cve)}; output: {out}")
    if non_cve:
        print("Non-CVE examples:", ", ".join(non_cve[:20]))


if __name__ == "__main__":
    main()
