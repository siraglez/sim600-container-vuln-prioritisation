import argparse
import csv
import json
import re
from pathlib import Path

COLUMNS = [
    "image",
    "digest",
    "scanner",
    "cve_id",
    "package",
    "installed_version",
    "scanner_severity",
]


def load_image_digest_map(pinned_path: Path) -> dict[str, tuple[str, str]]:
    mapping: dict[str, tuple[str, str]] = {}
    if not pinned_path.exists():
        return mapping
    for entry in json.loads(pinned_path.read_text(encoding="utf-8")):
        repo = entry.get("repo", "")
        tag = entry.get("tag", "")
        digest = entry.get("linux_amd64_digest", "")
        short_repo = repo.removeprefix("library/")
        image = f"{short_repo}:{tag}" if tag else short_repo
        for key in {
            image,
            f"{repo}:{tag}" if tag else repo,
            f"{short_repo}_{tag}".replace(":", "_"),
            f"{repo}_{tag}".replace("/", "_").replace(":", "_"),
        }:
            mapping[key] = (image, digest)
    return mapping


def extract_cve_ids(match: dict) -> list[str]:
    ids: list[str] = []
    seen: set[str] = set()

    vid = ((match.get("vulnerability") or {}).get("id") or "").strip().upper()
    if vid.startswith("CVE-") and vid not in seen:
        seen.add(vid)
        ids.append(vid)

    for rv in match.get("relatedVulnerabilities") or []:
        rvid = (rv.get("id") or "").strip().upper()
        if rvid.startswith("CVE-") and rvid not in seen:
            seen.add(rvid)
            ids.append(rvid)

    return ids


def grype_json_to_rows(json_path: Path, image_map: dict[str, tuple[str, str]]) -> list[dict]:
    stem = re.sub(r"_run\d+$", "", json_path.stem)
    image, digest = image_map.get(stem, (stem, ""))

    data = json.loads(json_path.read_text(encoding="utf-8"))
    rows: list[dict] = []

    for match in data.get("matches") or []:
        vuln = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        pkg = (artifact.get("name") or "").strip()
        ver = (artifact.get("version") or "").strip()
        sev = (vuln.get("severity") or "UNKNOWN").strip().upper()

        for cve_id in extract_cve_ids(match):
            rows.append(
                {
                    "image": image,
                    "digest": digest,
                    "scanner": "grype",
                    "cve_id": cve_id,
                    "package": pkg,
                    "installed_version": ver,
                    "scanner_severity": sev,
                }
            )

    return rows


def merge_into_findings(findings_path: Path, new_rows: list[dict]) -> int:
    existing_rows: list[dict] = []
    if findings_path.exists():
        with findings_path.open(newline="", encoding="utf-8") as f:
            existing_rows = list(csv.DictReader(f))

    seen: set[tuple[str, ...]] = set()
    merged: list[dict] = []
    for row in existing_rows + new_rows:
        key = tuple((row.get(col) or "") for col in COLUMNS[:6])
        if key not in seen:
            seen.add(key)
            merged.append({col: (row.get(col) or "") for col in COLUMNS})

    tmp_path = findings_path.with_suffix(".csv.tmp")
    with tmp_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(merged)

    tmp_path.replace(findings_path)
    return len(merged)


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest Grype JSON with relatedVulnerabilities CVE aliases.")
    parser.add_argument("--grype-dir", type=Path, default=Path("data/raw/scanners/grype"))
    parser.add_argument("--pinned", type=Path, default=Path("logs/images_60_pinned.json"))
    parser.add_argument("--out", type=Path, default=Path("data/findings.csv"))
    args = parser.parse_args()

    image_map = load_image_digest_map(args.pinned)
    parsed_rows: list[dict] = []
    for path in sorted(args.grype_dir.rglob("*.json")):
        parsed_rows.extend(grype_json_to_rows(path, image_map))

    total = merge_into_findings(args.out, parsed_rows)
    print(f"Parsed {len(parsed_rows)} Grype CVE rows -> {args.out} now has {total} unique rows.")


if __name__ == "__main__":
    main()