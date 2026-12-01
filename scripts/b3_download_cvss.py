"""B3 – Get CVSS v3 base scores from the NVD CVE API 2.0.

Each CVE is downloaded once and cached in data/raw/nvd/<CVE>.json, so the script
can be stopped and restarted. With a free API key (NVD_API_KEY in .env) it can do
about 50 requests per 30 s; without a key only about 5 per 30 s.

Output: data/cvss.csv  (cve_id, cvss_v3, cvss_version, cvss_severity)

Usage: python scripts/b3_download_cvss.py [--findings PATH]
"""
import argparse
import json
import os
import time

import pandas as pd
import requests
from dotenv import load_dotenv

from common import DATA, RAW, ROOT, default_findings, load_cve_list

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE = RAW / "nvd"


def extract_cvss(nvd_json: dict) -> dict:
    """CVSS v3.1 base score, else v3.0, else empty. Prefers the NVD 'Primary' score."""
    vulns = nvd_json.get("vulnerabilities", [])
    if not vulns:
        return {"cvss_v3": None, "cvss_version": None, "cvss_severity": None}
    metrics = vulns[0]["cve"].get("metrics", {})
    for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        entries = metrics.get(key, [])
        if entries:
            primary = [m for m in entries if m.get("type") == "Primary"]
            m = (primary or entries)[0]
            data = m["cvssData"]
            return {"cvss_v3": data["baseScore"], "cvss_version": version,
                    "cvss_severity": data.get("baseSeverity")}
    return {"cvss_v3": None, "cvss_version": None, "cvss_severity": None}


def fetch(cve: str, api_key: str | None) -> dict | None:
    """Download one CVE from NVD. Retries on rate limits, timeouts and connection
    errors; returns None if NVD still fails, so the run can continue."""
    headers = {"apiKey": api_key} if api_key else {}
    for attempt in range(5):
        try:
            r = requests.get(API_URL, params={"cveId": cve}, headers=headers, timeout=60)
        except (requests.Timeout, requests.ConnectionError) as e:
            print(f"  {cve}: {type(e).__name__}, retrying ({attempt + 1}/5)")
            time.sleep(10 * (attempt + 1))
            continue
        if r.status_code == 200:
            return r.json()
        if r.status_code in (403, 429, 500, 502, 503, 504):  # rate limited or busy
            time.sleep(10 * (attempt + 1))
            continue
        r.raise_for_status()
    print(f"  {cve}: NVD failed 5 times, skipped (rerun the script later to retry)")
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", default=str(default_findings()))
    args = ap.parse_args()

    load_dotenv(ROOT / ".env")
    api_key = os.getenv("NVD_API_KEY") or None
    pause = 0.7 if api_key else 6.5
    if not api_key:
        print("No NVD_API_KEY found: running slowly (about 6 s per CVE).")

    CACHE.mkdir(parents=True, exist_ok=True)
    cves = load_cve_list(args.findings)
    print(f"{len(cves)} CVEs, {sum((CACHE / f'{c}.json').exists() for c in cves)} already cached; "
          f"API key: {'yes' if api_key else 'NO'}")
    rows, skipped = [], []
    for i, cve in enumerate(cves, 1):
        path = CACHE / f"{cve}.json"
        if not path.exists():
            data = fetch(cve, api_key)
            time.sleep(pause)
            if data is None:  # not cached, so a later run retries it
                skipped.append(cve)
                rows.append({"cve_id": cve, "cvss_v3": None, "cvss_version": None, "cvss_severity": None})
                continue
            path.write_text(json.dumps(data))
        rows.append({"cve_id": cve, **extract_cvss(json.loads(path.read_text()))})
        if i % 50 == 0 or i == len(cves):
            print(f"  {i}/{len(cves)} CVEs")

    df = pd.DataFrame(rows)
    df.to_csv(DATA / "cvss.csv", index=False)
    missing = df["cvss_v3"].isna().sum()
    print(f"{len(df)} CVEs -> data/cvss.csv ({missing} without a CVSS v3 score)")
    if skipped:
        print(f"WARNING: {len(skipped)} CVEs could not be downloaded; run the script again to retry them.")


if __name__ == "__main__":
    main()
