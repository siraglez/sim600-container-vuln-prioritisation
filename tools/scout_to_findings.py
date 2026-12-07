
"""Convert Docker Scout SARIF 2.1.0 to the project's findings schema.

Scout SARIF does not reliably include the registry manifest digest.
Therefore --digest is supplied by the scan runner, which must invoke
Scout on that exact digest reference.

Non-CVE identifiers are preserved for later processing.
Package namespaces are preserved for language ecosystems.
For Debian, RPM and APK, the distribution namespace is excluded.
"""

import argparse
import csv
import json
import re
from pathlib import Path
from urllib.parse import unquote


COLUMNS = [
    "image",
    "digest",
    "scanner",
    "cve_id",
    "package",
    "installed_version",
    "scanner_severity",
]

DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")


def field_value(message: str, field: str) -> str:
    """Extract a named field from a Scout SARIF message."""
    match = re.search(
        rf"(?m)^\s*{re.escape(field)}\s*:\s*(.*?)\s*$",
        message or "",
    )
    return match.group(1).strip() if match else ""


def parse_package_purl(purl: str) -> tuple[str, str]:
    """Extract package name and version from a Package URL.

    Debian, RPM and APK namespaces identify the operating-system
    distribution, so only the final package component is retained.

    For other ecosystems, preserve the namespace because it can
    be part of the package's identity.
    """
    if not purl.startswith("pkg:"):
        raise ValueError(f"Unexpected package URL: {purl}")

    body = purl[4:].split("?", 1)[0].split("#", 1)[0]

    if "/" not in body:
        raise ValueError(f"Malformed package URL: {purl}")

    package_type, package_path = body.split("/", 1)
    package_type = package_type.lower()

    leaf = package_path.rsplit("/", 1)[-1]

    if "@" not in leaf:
        raise ValueError(f"Package URL has no version: {purl}")

    _, version = leaf.rsplit("@", 1)

    if package_type in {"deb", "rpm", "apk"}:
        name = leaf.rsplit("@", 1)[0]
    else:
        name = package_path.rsplit("@", 1)[0]

    name = unquote(name).strip()
    version = unquote(version).strip()

    if not name or not version:
        raise ValueError(f"Could not extract package and version: {purl}")

    return name, version


def convert(report: dict, image: str, digest: str) -> list[dict]:
    """Convert a Scout SARIF report into normalized finding rows."""
    if not DIGEST_RE.fullmatch(digest):
        raise ValueError("Expected digest must be a full sha256 digest")

    if report.get("version") != "2.1.0":
        raise ValueError(
            f"Expected SARIF 2.1.0, got {report.get('version')!r}"
        )

    rows = []
    errors = []

    for run_no, run in enumerate(report.get("runs", []), start=1):
        for result_no, result in enumerate(
            run.get("results", []), start=1
        ):
            message = (result.get("message") or {}).get("text", "")

            identifier = str(
                result.get("ruleId")
                or field_value(message, "Vulnerability")
            ).strip().upper()

            purl = field_value(message, "Package")

            severity = (
                field_value(message, "Severity").upper() or "UNKNOWN"
            )

            try:
                if not identifier:
                    raise ValueError("Missing vulnerability/rule identifier")

                if not purl:
                    raise ValueError("Missing Package field")

                package, version = parse_package_purl(purl)

                rows.append({
                    "image": image,
                    "digest": digest,
                    "scanner": "scout",
                    "cve_id": identifier,
                    "package": package,
                    "installed_version": version,
                    "scanner_severity": severity,
                })

            except ValueError as exc:
                errors.append(
                    f"run {run_no}, result {result_no}: {exc}"
                )

    if errors:
        raise ValueError(
            f"{len(errors)} malformed SARIF result(s):\n"
            + "\n".join(errors[:20])
        )

    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument("report", help="Input Docker Scout SARIF report")
    parser.add_argument("--image", required=True)
    parser.add_argument("--digest", required=True)
    parser.add_argument(
        "--out",
        required=True,
        help="Write a per-report CSV; does not modify shared findings.csv",
    )

    args = parser.parse_args()

    report = json.loads(
        Path(args.report).read_text(encoding="utf-8-sig")
    )

    rows = convert(report, args.image, args.digest)

    output_path = Path(args.out)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as output_file:
        writer = csv.DictWriter(
            output_file,
            fieldnames=COLUMNS,
        )
        writer.writeheader()
        writer.writerows(rows)

    non_cve = sorted({
        row["cve_id"]
        for row in rows
        if not re.fullmatch(r"CVE-\d{4}-\d+", row["cve_id"])
    })

    unique_identifiers = len({
        row["cve_id"] for row in rows
    })

    print(
        f"Scout rows: {len(rows)}; "
        f"unique identifiers: {unique_identifiers}; "
        f"non-CVE identifiers: {len(non_cve)}; "
        f"output: {output_path}"
    )

    if non_cve:
        print(
            "Non-CVE examples:",
            ", ".join(non_cve[:20]),
        )


if __name__ == "__main__":
    main()
