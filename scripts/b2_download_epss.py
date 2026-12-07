
"""Download historical EPSS scores for the configured snapshot date."""

import argparse
import datetime as dt
import gzip
import hashlib
import io
import json
import time
from pathlib import Path

import pandas as pd
import requests

from common import DATA, RAW, default_findings, load_config, load_cve_list

BULK_URLS = [
    "https://epss.empiricalsecurity.com/epss_scores-{date}.csv.gz",
    "https://epss.cyentia.com/epss_scores-{date}.csv.gz",
]
API_URL = "https://api.first.org/data/v1/epss"
BATCH_SIZE = 100
OUTPUT_COLUMNS = ["cve_id", "epss", "epss_percentile", "epss_date"]


def download_bulk(date):
    errors = []

    for url_template in BULK_URLS:
        url = url_template.format(date=date)
        try:
            response = requests.get(url, timeout=120)
            response.raise_for_status()

            raw_bytes = response.content
            text = gzip.decompress(raw_bytes).decode("utf-8")

            # Retain the comment/header metadata supplied with the daily file.
            comments = [
                line for line in text.splitlines()
                if line.startswith("#")
            ]

            df = pd.read_csv(io.StringIO(text), comment="#")
            df = df.rename(
                columns={"cve": "cve_id", "percentile": "epss_percentile"}
            )

            required = {"cve_id", "epss", "epss_percentile"}
            missing = required - set(df.columns)
            if missing:
                raise ValueError(f"Bulk EPSS file missing columns: {sorted(missing)}")

            df = df[["cve_id", "epss", "epss_percentile"]].copy()
            df["cve_id"] = df["cve_id"].astype("string").str.strip().str.upper()
            df["epss"] = pd.to_numeric(df["epss"], errors="coerce")
            df["epss_percentile"] = pd.to_numeric(
                df["epss_percentile"], errors="coerce"
            )
            df["epss_date"] = date

            if df["cve_id"].isna().any() or df["cve_id"].duplicated().any():
                raise ValueError("Bulk EPSS file contains missing or duplicate CVE IDs")

            if df[["epss", "epss_percentile"]].isna().any().any():
                raise ValueError("Bulk EPSS file contains invalid score values")

            if not df["epss"].between(0, 1).all():
                raise ValueError("EPSS scores must be between 0 and 1")

            if not df["epss_percentile"].between(0, 1).all():
                raise ValueError("EPSS percentiles must be between 0 and 1")

            raw_dir = RAW / "epss"
            raw_dir.mkdir(parents=True, exist_ok=True)
            raw_path = raw_dir / f"epss_scores-{date}.csv.gz"
            raw_path.write_bytes(raw_bytes)

            metadata = {
                "source_url": url,
                "snapshot_date": date,
                "downloaded_at_utc": dt.datetime.now(
                    dt.timezone.utc
                ).isoformat(),
                "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                "comment_lines": comments,
                "rows": len(df),
            }
            metadata_path = raw_dir / f"epss_scores-{date}_metadata.json"
            metadata_path.write_text(
                json.dumps(metadata, indent=2),
                encoding="utf-8",
            )

            print(f"Downloaded daily EPSS file: {url}")
            return df[OUTPUT_COLUMNS], "bulk"

        except Exception as exc:
            errors.append(f"{url}: {exc}")
            print(f"Bulk source failed: {url} ({exc})")

    raise RuntimeError("All bulk EPSS sources failed:\n" + "\n".join(errors))


def request_api_batch(session, date, cves):
    params = {
        "cve": ",".join(cves),
        "date": date,
        "limit": BATCH_SIZE,
    }

    last_error = None
    for attempt in range(5):
        try:
            response = session.get(API_URL, params=params, timeout=60)

            if response.status_code in (429, 500, 502, 503, 504):
                raise requests.HTTPError(
                    f"HTTP {response.status_code}", response=response
                )

            response.raise_for_status()
            payload = response.json()

            rows = []
            for item in payload.get("data", []):
                rows.append({
                    "cve_id": str(item["cve"]).strip().upper(),
                    "epss": float(item["epss"]),
                    "epss_percentile": float(item["percentile"]),
                    "epss_date": item.get("date") or date,
                })

            return rows

        except (requests.RequestException, ValueError, KeyError) as exc:
            last_error = exc
            if attempt < 4:
                wait = 5 * (attempt + 1)
                print(f"EPSS API request failed; retrying in {wait}s: {exc}")
                time.sleep(wait)

    raise RuntimeError(f"EPSS API batch failed after 5 attempts: {last_error}")


def download_api(date, cves):
    rows = []
    session = requests.Session()

    for start in range(0, len(cves), BATCH_SIZE):
        batch = cves[start:start + BATCH_SIZE]
        rows.extend(request_api_batch(session, date, batch))
        print(f"EPSS API: {min(start + BATCH_SIZE, len(cves))}/{len(cves)} CVEs")
        time.sleep(1)

    df = pd.DataFrame(rows, columns=OUTPUT_COLUMNS)

    if not df.empty and df["cve_id"].duplicated().any():
        raise ValueError("EPSS API returned duplicate CVE IDs")

    return df


def save_output(df, date, method, requested_cves):
    DATA.mkdir(parents=True, exist_ok=True)

    df = df[OUTPUT_COLUMNS].copy()
    df["cve_id"] = df["cve_id"].astype("string").str.strip().str.upper()
    df = df.sort_values("cve_id").reset_index(drop=True)

    output_path = DATA / "epss.csv"
    temporary_path = DATA / "epss.csv.tmp"
    df.to_csv(temporary_path, index=False)
    temporary_path.replace(output_path)

    returned = set(df["cve_id"].dropna())
    missing = sorted(set(requested_cves) - returned)

    missing_path = DATA / "epss_missing_cves.csv"
    pd.DataFrame({"cve_id": missing}).to_csv(missing_path, index=False)

    metadata = {
        "snapshot_date": date,
        "method": method,
        "downloaded_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "requested_cve_count": len(set(requested_cves)),
        "returned_cve_count": len(returned),
        "missing_cve_count": len(missing),
        "missing_cves_file": str(missing_path),
    }
    metadata_path = DATA / "epss_metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    print("\nEPSS download completed.")
    print(f"Method: {method}")
    print(f"Snapshot date: {date}")
    print(f"Rows saved: {len(df)}")
    print(f"Requested CVEs: {len(set(requested_cves))}")
    print(f"Requested CVEs without a returned score: {len(missing)}")
    print(f"Output: {output_path}")
    print(f"Missing CVEs list: {missing_path}")
    print(f"Metadata: {metadata_path}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--date", default=load_config()["snapshot_date"])
    parser.add_argument(
        "--api",
        action="store_true",
        help="Use the FIRST API instead of the daily bulk file",
    )
    parser.add_argument("--findings", default=str(default_findings()))
    args = parser.parse_args()

    try:
        dt.date.fromisoformat(args.date)
    except ValueError:
        raise SystemExit("Invalid date. Use YYYY-MM-DD.")

    findings_path = Path(args.findings)
    cves = load_cve_list(findings_path)
    if not cves:
        raise SystemExit(
            f"No valid CVE IDs found in {findings_path}. "
            "Check that you are using the intended findings file."
        )

    print(f"Snapshot date: {args.date}")
    print(f"Findings file: {findings_path}")
    print(f"Unique CVEs in findings: {len(cves)}")

    if args.api:
        df = download_api(args.date, cves)
        method = "FIRST API"
    else:
        try:
            df, method = download_bulk(args.date)
        except Exception as exc:
            print(f"Bulk download unavailable: {exc}")
            print("Falling back to the FIRST API for CVEs in findings.")
            df = download_api(args.date, cves)
            method = "FIRST API fallback"

    save_output(df, args.date, method, cves)


if __name__ == "__main__":
    main()
