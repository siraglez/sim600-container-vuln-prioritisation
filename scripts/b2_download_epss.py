"""B2 – Download EPSS scores for the snapshot date.

Method 1 (default): the daily file with scores for all CVEs
  https://epss.empiricalsecurity.com/epss_scores-YYYY-MM-DD.csv.gz
  (older domain epss.cyentia.com tried as a fallback)
Method 2 (fallback or --api): the FIRST API for the CVEs in the findings file
  https://api.first.org/data/v1/epss?cve=CVE-A,CVE-B&date=YYYY-MM-DD

Output: data/epss.csv  (cve_id, epss, epss_percentile, epss_date); 
other path with --out

Usage: python scripts/b2_download_epss.py [--date YYYY-MM-DD] [--api] 
[--findings PATH] [--out PATH]
e.g. EPSS at an earlier date for b7:  --date 2026-06-06 --out data/epss_t0.csv"""
import argparse
import gzip
import io
import time

import pandas as pd
import requests

from common import DATA, RAW, default_findings, load_config, load_cve_list

BULK_URLS = [
    "https://epss.empiricalsecurity.com/epss_scores-{date}.csv.gz",
    "https://epss.cyentia.com/epss_scores-{date}.csv.gz",
]
API_URL = "https://api.first.org/data/v1/epss"
BATCH = 100  # CVEs per API request


def from_bulk(date: str) -> pd.DataFrame:
    r, errors = None, []
    for url in BULK_URLS:
        try:
            r = requests.get(url.format(date=date), timeout=120)
            r.raise_for_status()
            print(f"Downloaded {url.format(date=date)}")
            break
        except Exception as e:
            errors.append(f"{url.format(date=date)}: {e}")
            r = None
    if r is None:
        raise RuntimeError("; ".join(errors))
    (RAW / "epss").mkdir(parents=True, exist_ok=True)
    (RAW / "epss" / f"epss_scores-{date}.csv.gz").write_bytes(r.content)
    text = gzip.decompress(r.content).decode("utf-8")
    # first line is a comment such as "#model_version:v2025.03.14,score_date:..."
    df = pd.read_csv(io.StringIO(text), comment="#")
    df = df.rename(columns={"cve": "cve_id", "percentile": "epss_percentile"})
    df["epss_date"] = date
    return df[["cve_id", "epss", "epss_percentile", "epss_date"]]


def parse_api_response(payload: dict) -> list[dict]:
    rows = []
    for item in payload.get("data", []):
        rows.append({"cve_id": item["cve"], "epss": float(item["epss"]),
                     "epss_percentile": float(item["percentile"]),
                     "epss_date": item.get("date")})
    return rows


def from_api(date: str, cves: list[str]) -> pd.DataFrame:
    rows = []
    for i in range(0, len(cves), BATCH):
        batch = cves[i:i + BATCH]
        params = {"cve": ",".join(batch), "date": date, "limit": BATCH}
        r = requests.get(API_URL, params=params, timeout=60)
        r.raise_for_status()
        rows += parse_api_response(r.json())
        print(f"  EPSS API: {min(i + BATCH, len(cves))}/{len(cves)} CVEs")
        time.sleep(1)  # be polite
    return pd.DataFrame(rows, columns=["cve_id", "epss", "epss_percentile", "epss_date"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--date", default=load_config()["snapshot_date"])
    ap.add_argument("--api", action="store_true", help="use the API instead of the daily file")
    ap.add_argument("--findings", default=str(default_findings()))
    ap.add_argument("--out", default=str(DATA / "epss.csv"), help="output file")
    args = ap.parse_args()

    cves = load_cve_list(args.findings)
    df = None
    if not args.api:
        try:
            df = from_bulk(args.date)
            print(f"Daily EPSS file for {args.date}: {len(df)} CVEs")
        except Exception as e:
            print(f"Daily file not available ({e}); falling back to the API")
    if df is None:
        df = from_api(args.date, cves)

    df = df[df["cve_id"].isin(cves)].sort_values("cve_id")
    df.to_csv(args.out, index=False)
    print(f"{len(df)} of {len(cves)} CVEs from {args.findings} have an EPSS score -> {args.out}")


if __name__ == "__main__":
    main()
