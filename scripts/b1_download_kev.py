"""Download and snapshot the CISA Known Exploited Vulnerabilities catalogue."""

import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path

import pandas as pd
import requests

from common import DATA, RAW, load_config

SOURCES = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
]

COLUMNS = ["cve_id", "kev_date_added", "known_ransomware"]


def download():
    errors = []

    for url in SOURCES:
        try:
            response = requests.get(url, timeout=60)
            response.raise_for_status()

            payload = response.json()
            if "vulnerabilities" not in payload:
                raise ValueError("Response has no vulnerabilities field")

            print(f"Downloaded KEV catalogue from: {url}")
            return response.content, payload, url

        except Exception as exc:
            errors.append(f"{url}: {exc}")
            print(f"Source failed: {url} ({exc})")

    raise RuntimeError("All KEV sources failed:\n" + "\n".join(errors))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--as-of",
        default=load_config()["snapshot_date"],
        help="Include vulnerabilities added on or before this date",
    )
    args = parser.parse_args()

    try:
        snapshot_date = dt.date.fromisoformat(args.as_of)
    except ValueError:
        raise SystemExit("Invalid date. Use YYYY-MM-DD.")

    raw_bytes, catalogue, source_url = download()

    vulnerabilities = catalogue["vulnerabilities"]
    df = pd.DataFrame(vulnerabilities)

    required = {
        "cveID",
        "dateAdded",
        "knownRansomwareCampaignUse",
    }
    missing = required - set(df.columns)
    if missing:
        raise SystemExit(f"KEV catalogue missing fields: {sorted(missing)}")

    df = df.rename(
        columns={
            "cveID": "cve_id",
            "dateAdded": "kev_date_added",
            "knownRansomwareCampaignUse": "known_ransomware",
        }
    )

    df = df[COLUMNS].copy()
    df["cve_id"] = df["cve_id"].astype("string").str.strip().str.upper()
    df["kev_date_added"] = pd.to_datetime(
        df["kev_date_added"], errors="coerce"
    ).dt.date

    if df["cve_id"].isna().any() or df["kev_date_added"].isna().any():
        raise SystemExit("KEV catalogue contains missing or invalid CVE/date values.")

    if df["cve_id"].duplicated().any():
        raise SystemExit("KEV catalogue contains duplicate CVE identifiers.")

    total = len(df)
    df = df[df["kev_date_added"] <= snapshot_date].copy()
    df["kev_date_added"] = df["kev_date_added"].astype(str)
    df = df.sort_values("cve_id").reset_index(drop=True)

    raw_dir = RAW / "kev"
    raw_dir.mkdir(parents=True, exist_ok=True)
    DATA.mkdir(parents=True, exist_ok=True)

    downloaded_at = dt.datetime.now(dt.timezone.utc).isoformat()
    download_date = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    raw_path = raw_dir / f"kev_{download_date}.json"
    raw_path.write_bytes(raw_bytes)

    metadata = {
        "source_url": source_url,
        "downloaded_at_utc": downloaded_at,
        "snapshot_date": args.as_of,
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "catalogue_entries_downloaded": total,
        "entries_in_snapshot": len(df),
    }

    metadata_path = raw_dir / f"kev_{download_date}_metadata.json"
    metadata_path.write_text(
        json.dumps(metadata, indent=2),
        encoding="utf-8",
    )

    output_path = DATA / "kev.csv"
    temporary_path = DATA / "kev.csv.tmp"
    df.to_csv(temporary_path, index=False)
    temporary_path.replace(output_path)

    print("\nKEV download completed.")
    print(f"Catalogue entries downloaded: {total}")
    print(f"Entries dated on or before {args.as_of}: {len(df)}")
    print(f"Output: {output_path}")
    print(f"Raw catalogue: {raw_path}")
    print(f"Download metadata: {metadata_path}")


if __name__ == "__main__":
    main()