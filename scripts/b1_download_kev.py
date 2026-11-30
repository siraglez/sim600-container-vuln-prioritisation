"""B1 – Download the CISA Known Exploited Vulnerabilities (KEV) catalogue.

Output:
  data/raw/kev/kev_<download-date>.json   raw copy of the catalogue
  data/kev.csv                            cve_id, kev_date_added, known_ransomware

Only entries added on or before the snapshot date (config.json) are kept, so the
result is the same even if the script is run after the snapshot day.

Usage: python scripts/b1_download_kev.py [--as-of YYYY-MM-DD]
"""
import argparse
import datetime as dt
import json

import pandas as pd
import requests

from common import DATA, RAW, load_config

SOURCES = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
]


def download() -> dict:
    last_error = None
    for url in SOURCES:
        try:
            r = requests.get(url, timeout=60)
            r.raise_for_status()
            print(f"Downloaded KEV from {url}")
            return r.json()
        except Exception as e:  # try the next mirror
            last_error = e
            print(f"Could not use {url}: {e}")
    raise SystemExit(f"KEV download failed: {last_error}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--as-of", default=load_config()["snapshot_date"],
                    help="keep entries with dateAdded <= this date (default: snapshot_date)")
    args = ap.parse_args()

    catalogue = download()
    today = dt.date.today().isoformat()
    (RAW / "kev").mkdir(parents=True, exist_ok=True)
    with open(RAW / "kev" / f"kev_{today}.json", "w", encoding="utf-8") as f:
        json.dump(catalogue, f)

    df = pd.DataFrame(catalogue["vulnerabilities"])
    df = df.rename(columns={"cveID": "cve_id", "dateAdded": "kev_date_added",
                            "knownRansomwareCampaignUse": "known_ransomware"})
    df = df[["cve_id", "kev_date_added", "known_ransomware"]]
    total = len(df)
    df = df[df["kev_date_added"] <= args.as_of].sort_values("cve_id")
    df.to_csv(DATA / "kev.csv", index=False)
    print(f"Catalogue version {catalogue.get('catalogVersion')}: {total} entries, "
          f"{len(df)} added on or before {args.as_of} -> data/kev.csv")


if __name__ == "__main__":
    main()
