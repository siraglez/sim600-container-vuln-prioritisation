# Beyond CVSS: Scanner Disagreement and Exploit-Aware Prioritisation of Vulnerabilities in Cloud Container Images

SIM600 Cloud Security – University West, autumn 2026.
Group: Sira González-Madroño · Nishan Thapa · Sabin Budhathoki.

## Research question

To what extent do the choice of scanner and the prioritisation criterion change which actually exploited vulnerabilities are placed at the top of the remediation list for widely used container images?

## Pipeline

```
Block A  images → Trivy / Grype / Docker Scout → data/raw/scanners/ → data/findings.csv, data/scan_times.csv
Block B  findings → CVSS (NVD) · EPSS (FIRST) · KEV (CISA) → data/cve_enriched.csv → results/rankings.csv, results/kev_recall*.csv
Block C  findings + results → results/overlap.csv, results/cve_counts.csv, figures/ → results/RESULTS.md
```

| Block | Owner | Folder / scripts |
| --- | --- | --- |
| A – Scanning & data collection | Nishan | `scripts/a*_*.py` |
| B – Enrichment & prioritisation | Sira | `scripts/b*_*.py` |
| C – Overlap, results & integration | Sabin | `scripts/c*_*.py` |

## Repository structure

```
config.json          shared parameters (snapshot date, platform, criteria, top-k)
data/README.md       column definitions of every shared CSV (the interfaces between blocks)
data/images.csv      image list pinned by digest (Block A)
data/findings.csv    one row per CVE finding (Block A)
data/raw/            raw scanner outputs and downloads – never edited by hand
data/sample/         small fake data for testing scripts
docs/decisions.md    every methodological decision, with date and reason
scripts/             pipeline scripts, prefixed by block (a_, b_, c_)
tools/               helpers (e.g. pilot converters)
results/             generated tables
figures/             generated figures
```

## How to reproduce

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # add your own NVD API key

# Block A (see scripts/a*)
# Block B
python scripts/b1_download_kev.py
python scripts/b2_download_epss.py
python scripts/b3_download_cvss.py
python scripts/b4_enrich.py
python scripts/b5_prioritise.py
# Block C (see scripts/c*)
```

All scripts read `config.json`, so the snapshot date is set in one place.

## Data sources

- CISA Known Exploited Vulnerabilities catalogue (JSON feed, GitHub mirror `cisagov/kev-data`)
- FIRST Exploit Prediction Scoring System (EPSS) – daily scores
- NIST National Vulnerability Database (NVD) CVE API 2.0 – CVSS base scores
- Official Docker Hub images (public)

See `CONTRIBUTING.md` for how we work together.
