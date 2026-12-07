"""Download CVSS v3 scores from NVD in batches of up to 100 CVEs."""

import argparse
import datetime as dt
import hashlib
import json
import os
import time

import pandas as pd
import requests
from dotenv import load_dotenv

from common import DATA, RAW, ROOT, default_findings, load_cve_list

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE = RAW / "nvd"
BATCH_SIZE = 100

CVSS_COLUMNS = ["cve_id", "cvss_v3", "cvss_version", "cvss_severity"]
STATUS_COLUMNS = ["cve_id", "fetch_status", "retrieved_at_utc", "nvd_total_results"]


def extract_cvss(payload):
    vulnerabilities = payload.get("vulnerabilities", [])
    if not vulnerabilities:
        return {"cvss_v3": None, "cvss_version": None, "cvss_severity": None}

    metrics = vulnerabilities[0]["cve"].get("metrics", {})
    for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        entries = metrics.get(key, [])
        if entries:
            primary = [e for e in entries if e.get("type") == "Primary"]
            data = (primary or entries)[0].get("cvssData", {})
            if "baseScore" in data:
                return {
                    "cvss_v3": data["baseScore"],
                    "cvss_version": version,
                    "cvss_severity": data.get("baseSeverity"),
                }

    return {"cvss_v3": None, "cvss_version": None, "cvss_severity": None}


def read_cache(cve):
    path = CACHE / f"{cve}.json"
    if not path.is_file():
        return None, None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if "totalResults" not in payload or "vulnerabilities" not in payload:
            return None, None
        timestamp = dt.datetime.fromtimestamp(
            path.stat().st_mtime, tz=dt.timezone.utc
        ).isoformat()
        return payload, timestamp
    except (OSError, ValueError, json.JSONDecodeError):
        print(f"Invalid cache for {cve}; it will be downloaded again.")
        return None, None


def write_cache(cve, payload):
    path = CACHE / f"{cve}.json"
    temp = path.with_suffix(".json.tmp")
    temp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    temp.replace(path)


def fetch_batch(cves, api_key, session):
    headers = {"apiKey": api_key} if api_key else {}
    params = {"cveIds": ",".join(cves)}

    for attempt in range(5):
        try:
            response = session.get(
                API_URL, params=params, headers=headers, timeout=90
            )

            if response.status_code == 200:
                return response.json()

            if response.status_code in (403, 429, 500, 502, 503, 504):
                wait = 10 * (attempt + 1)
                print(
                    f"HTTP {response.status_code}; retry "
                    f"{attempt + 1}/5 after {wait}s"
                )
                time.sleep(wait)
                continue

            response.raise_for_status()

        except (requests.Timeout, requests.ConnectionError) as exc:
            wait = 10 * (attempt + 1)
            print(f"{type(exc).__name__}; retry {attempt + 1}/5")
            time.sleep(wait)

        except (requests.RequestException, ValueError) as exc:
            print(f"Batch request failed: {exc}")
            return None

    print("Batch failed after five attempts.")
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--findings", default=str(default_findings()))
    args = parser.parse_args()

    findings_path = os.path.abspath(args.findings)
    cves = load_cve_list(findings_path)
    if not cves:
        raise SystemExit(f"No valid CVEs found in {findings_path}")

    load_dotenv(ROOT / ".env")
    api_key = os.getenv("NVD_API_KEY") or None
    pause = 0.7 if api_key else 6.2

    CACHE.mkdir(parents=True, exist_ok=True)
    DATA.mkdir(parents=True, exist_ok=True)

    started = dt.datetime.now(dt.timezone.utc)
    cached = {}
    pending = []

    for cve in cves:
        payload, timestamp = read_cache(cve)
        if payload is None:
            pending.append(cve)
        else:
            cached[cve] = (payload, timestamp)

    print(f"Findings file: {findings_path}")
    print(f"Unique CVEs: {len(cves)}")
    print(f"Already cached: {len(cached)}")
    print(f"CVEs to retrieve: {len(pending)}")
    print(f"Batch size: {BATCH_SIZE}")
    print(f"Requests required: {(len(pending) + BATCH_SIZE - 1) // BATCH_SIZE}")
    print(f"NVD API key configured: {'yes' if api_key else 'no'}")

    retrieved = dict(cached)
    failed = set()
    batches = [
        pending[i:i + BATCH_SIZE]
        for i in range(0, len(pending), BATCH_SIZE)
    ]

    with requests.Session() as session:
        for batch_number, batch in enumerate(batches, start=1):
            payload = fetch_batch(batch, api_key, session)

            if payload is None:
                failed.update(batch)
            else:
                retrieved_at = dt.datetime.now(dt.timezone.utc).isoformat()
                returned = {}

                for item in payload.get("vulnerabilities", []):
                    cve_id = item.get("cve", {}).get("id")
                    if cve_id in batch:
                        returned[cve_id] = item

                for cve in batch:
                    item = returned.get(cve)
                    if item is None:
                        individual = {
                            "totalResults": 0,
                            "vulnerabilities": [],
                        }
                    else:
                        individual = {
                            "totalResults": 1,
                            "vulnerabilities": [item],
                        }

                    write_cache(cve, individual)
                    retrieved[cve] = (individual, retrieved_at)

            print(
                f"Batch {batch_number}/{len(batches)} completed; "
                f"cached/retrieved: {len(retrieved)}/{len(cves)}; "
                f"failed: {len(failed)}"
            )

            if batch_number < len(batches):
                time.sleep(pause)

    score_rows = []
    status_rows = []

    for cve in cves:
        if cve in failed or cve not in retrieved:
            payload = None
            retrieved_at = None
        else:
            payload, retrieved_at = retrieved[cve]

        if payload is None:
            score = {
                "cvss_v3": None,
                "cvss_version": None,
                "cvss_severity": None,
            }
            status = "fetch_failed"
            total_results = None
        else:
            score = extract_cvss(payload)
            total_results = payload.get("totalResults", 0)

            if total_results == 0:
                status = "no_nvd_record"
            elif score["cvss_v3"] is None:
                status = "retrieved_no_cvss_v3"
            else:
                status = "retrieved_with_cvss_v3"

        score_rows.append({"cve_id": cve, **score})
        status_rows.append({
            "cve_id": cve,
            "fetch_status": status,
            "retrieved_at_utc": retrieved_at,
            "nvd_total_results": total_results,
        })

    scores = pd.DataFrame(score_rows, columns=CVSS_COLUMNS)
    statuses = pd.DataFrame(status_rows, columns=STATUS_COLUMNS)

    scores.to_csv(DATA / "cvss.csv", index=False)
    statuses.to_csv(DATA / "cvss_fetch_status.csv", index=False)

    counts = statuses["fetch_status"].value_counts().to_dict()
    findings_hash = hashlib.sha256(
        open(findings_path, "rb").read()
    ).hexdigest()

    metadata = {
        "findings_file": findings_path,
        "findings_file_sha256": findings_hash,
        "retrieval_started_at_utc": started.isoformat(),
        "completed_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "api": API_URL,
        "batch_size": BATCH_SIZE,
        "cvss_preference": ["3.1", "3.0"],
        "nvd_api_key_configured": bool(api_key),
        "requested_cve_count": len(cves),
        "cached_before_run": len(cached),
        "status_counts": counts,
    }

    (DATA / "cvss_metadata.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )

    print("\nCVSS retrieval completed.")
    print(f"CVEs processed: {len(cves)}")
    for status, count in sorted(counts.items()):
        print(f"{status}: {count}")
    print(f"CVSS output: {DATA / 'cvss.csv'}")
    print(f"Fetch status: {DATA / 'cvss_fetch_status.csv'}")
    print(f"Metadata: {DATA / 'cvss_metadata.json'}")

    if counts.get("fetch_failed", 0):
        print("WARNING: Some CVEs failed. Rerun to retry uncached records.")


if __name__ == "__main__":
    main()
