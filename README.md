# Beyond CVSS: Scanner Disagreement and Exploit-Aware Prioritisation of Vulnerabilities in Cloud Container Images

SIM600 Cloud Security – University West, autumn 2026.
Group: Sira González-Madroño · Nishan Thapa · Sabin Budhathoki.

## Research question

To what extent do the choice of scanner and the prioritisation criterion change which actually exploited vulnerabilities are placed at the top of the remediation list for widely used container images?

## Study at a glance

- 51 official Docker Hub images (current and 1–2-year-old tags), `linux/amd64`, pinned by digest and imported into Azure Container Registry
- Scanners: Trivy, Grype, Docker Scout (3 runs per image)
- Enrichment: CVSS v3 (NVD API 2.0), EPSS (FIRST), CISA KEV – snapshot date **2026-12-10**
- Rankings: CVSS, EPSS, CVSS ≥ 7 ranked by EPSS · Metric: KEV recall@k
- 14,348 unique CVEs, 25 of them in KEV

## Pipeline

```text
Block A  images → ACR → Trivy / Grype / Docker Scout → data/raw/scanners/ (not in git) → data/findings.csv, logs/scan_times.csv
Block B  data/findings.csv → KEV · EPSS · CVSS → data/cve_enriched.csv → results/ (rankings, KEV recall, combined, prospective, coverage)
Block C  data/findings.csv + logs/scan_times.csv + results/ → results/cve_counts.csv, jaccard_*.csv, scan_times_*.csv, figures, RESULTS.md
```

| Block | Owner | Scripts |
| --- | --- | --- |
| A – Scanning & data collection | Nishan Thapa | `scripts/scan_*.sh`, `tools/*_to_findings.py` |
| B – Enrichment & prioritisation | Sira González-Madroño | `scripts/b1_…` – `scripts/b8_…`, `scripts/common.py` |
| C – Scanner agreement, results & figures | Sabin Budhathoki | `scripts/c1_analysis.py`, `scripts/c2_report.py` |

## Repository structure

```text
config.json                 shared parameters (snapshot date, criteria, CVSS threshold, top-k)
docs/decisions.md           every methodological decision (Block A, B, C) and limitations
docs/setup.md               tools and environment for Block A, link to the raw scanner outputs
images_60.txt               candidate image list (60); scanned list in logs/scan_targets.txt
logs/                       pinned digests, ACR tags, scan targets, pull failures, scan times
data/acr/                   Azure Container Registry records (tags and manifests)
data/findings.csv           one row per finding (image, digest, scanner, CVE, package)
data/processed/             intermediate normalised findings
data/*.csv                  Block B inputs and outputs (KEV, EPSS, CVSS, enriched CVEs)
data/raw/epss, data/raw/kev downloaded EPSS and KEV files (snapshot and T0 dates)
results/                    all result tables, RESULTS.md and results/figures/
scripts/, tools/            pipeline scripts and converters
data/sample/                small fake data for testing
```

## How to reproduce

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # add your own NVD API key (optional, faster)
```

**Block A – scanning** (raw outputs: see the download link in `docs/setup.md`)

```bash
bash scripts/scan_trivy.sh
bash scripts/scan_grype.sh
bash scripts/scan_scout.sh
python tools/grype_to_findings.py
python tools/scout_sarif_to_findings.py
```

**Block B – enrichment and prioritisation** (dates are read from `config.json`)

```bash
python scripts/b1_download_kev.py
python scripts/b2_download_epss.py
python scripts/b3_download_cvss.py
python scripts/b4_enrich.py
python scripts/b5_prioritise.py
python scripts/b5_prioritise.py --scored-only
python scripts/b6_combined_ranking.py
python scripts/b8_data_coverage.py
python scripts/b2_download_epss.py --date 2026-09-10 --out data/epss_t0_2026-09-10.csv
python scripts/b7_prospective_epss.py --epss-t0 data/epss_t0_2026-09-10.csv
python scripts/b2_download_epss.py --date 2026-06-10 --out data/epss_t0_2026-06-10.csv
python scripts/b7_prospective_epss.py --epss-t0 data/epss_t0_2026-06-10.csv
```

**Block C – analysis and figures**

```bash
python scripts/c1_analysis.py
python scripts/c2_report.py
```

Main results are summarised in `results/RESULTS.md`; all decisions and limitations are in `docs/decisions.md`.

## Data sources

- CISA Known Exploited Vulnerabilities catalogue (JSON feed, GitHub mirror `cisagov/kev-data`)
- FIRST Exploit Prediction Scoring System (EPSS) – daily scores
- NIST National Vulnerability Database (NVD) CVE API 2.0 – CVSS base scores
- Official Docker Hub images (public), stored in Azure Container Registry

See `CONTRIBUTING.md` for how we worked together.