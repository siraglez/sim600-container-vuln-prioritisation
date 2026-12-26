## Block A: Environment & Scanning Setup

### 1. Repository & Branch Workflow
- **Repository:** `sim600-container-vuln-prioritisation`
- **Branch:** `scanning` (Block A owner branch for image lists, scanner scripts, raw/normalised findings, and Block A documentation; merge to `main` via pull request only).

### 2. Prerequisites & Tools
- **OS / Runtime:** Linux environment with Docker Engine (`docker`), Python 3 (`venv`), and Azure CLI (`az`).
- **Vulnerability Scanners:**
  - **Trivy** (`trivy image --format json ...`)
  - **Grype** (`grype <image> -o json`, DB updated via `grype db update`)
  - **Docker Scout** (`docker scout cves --format sarif <image>`)
- **Python Environment:**
  ```bash
  python3 -m venv venv
  source venv/bin/activate
  pip install pandas requests

### link to download sample data for scanning  "https://mega.nz/file/PfRghYaR#iLAKuiVmAlhO9Dr6Spoy0D5TmumQUfT5QsY-q-M-hUs"

Here is each `az acr import` with a title and short description:

### 3. Initial Bulk Import from `images_60.txt` (History #909)

* **Description:** Imports images from `images_60.txt` (stripping `\r`, skipping blank/comment lines, and prefixing `docker.io/` if needed) into `$ACR_NAME` using `--force`, logging failures to `logs/import_failures.log` with a `2s` pause between imports.

### 4. Retry Pass on `remaining_images.txt` with 3s Delay (History #927, #932, #946)

* **Description:** Re-runs imports from `logs/remaining_images.txt` without `--force`, sleeping `3s` per image and appending errors to `logs/import_failures.log`.

### 5. Rate-Limited Batch Import on `remaining_images.txt` (History #935, #949)

* **Description:** Imports from `logs/remaining_images.txt` without `--force`, sleeping `10s` per image and pausing `60s` after every 10 imports to avoid Docker Hub rate limits.

### 6. Rate-Limited Batch Import on `remaining_images1.txt` (History #952)

* **Description:** Same rate-limited batch loop (`10s` per image, `60s` pause every 10 imports, no `--force`) run against `logs/remaining_images1.txt`.

### 7. Force Re-Import on `remaining_to_import.txt` with 15s Delay (History #990)

* **Description:** Imports from `logs/remaining_to_import.txt` with `--force` enabled and a `15s` sleep between images, logging failures to `logs/import_failures.log`.

### 8. Slow Retry Pass on `remaining_to_import.txt` with 20s Delay (History #1001, #1004, #1007)

* **Description:** Re-attempts imports from `logs/remaining_to_import.txt` without `--force` using a `20s` delay per image while recording failures in `logs/import_failures.log`.

---

| # (History) | Title | Input File | Key Flags & Pacing | Short Description |
| --- | --- | --- | --- | --- |
| **909** | Initial Bulk Import | `images_60.txt` | `--force`, `sleep 2` | Normalizes `docker.io/` source & target paths and runs the initial import pass. |
| **927, 932, 946** | Standard Retry Pass | `logs/remaining_images.txt` | No `--force`, `sleep 3` | Retries remaining images with a short `3s` delay and logs failures. |
| **935, 949** | Throttled Batch Import | `logs/remaining_images.txt` | No `--force`, `sleep 10` + `60s` every 10 | Paces imports to avoid Docker Hub rate limits. |
| **952** | Throttled Retry (`remaining_images1`) | `logs/remaining_images1.txt` | No `--force`, `sleep 10` + `60s` every 10 | Runs the same rate-limited batch loop on `remaining_images1.txt`. |
| **990** | Force Import (`remaining_to_import`) | `logs/remaining_to_import.txt` | `--force`, `sleep 15` | Overwrites/re-imports targets from `remaining_to_import.txt` with a `15s` pause. |
| **1001, 1004, 1007** | Slow Retry Pass | `logs/remaining_to_import.txt` | No `--force`, `sleep 20` | Retries remaining targets slowly (`20s` interval) without `--force`. |


### 9. Trivy Scanner Script (`scripts/scan_trivy.sh`)

* **Description:** Creates `data/raw/scanners/trivy`, iterates over sorted `.json` files in that directory, and runs `trivy image --platform linux/amd64 --format json` for each resolved image reference (`$img_ref`) to save raw JSON scan output.

### 10. Trivy-to-Findings Conversion Script (`tools/trivy_to_findings.py`)

* **Description:** Pilot helper script that converts a Trivy JSON report into normalized finding rows (`image`, `digest`, `scanner`, etc.) for `data/findings.csv`.

### 11. Manual Trivy CLI Scan Example (from `trivy_to_findings.py` docstring)

* **Description:** Runs a standalone Trivy image scan for `nginx:latest` targeting `linux/amd64` and writes the JSON output to `trivy_nginx.json`.

### 12. Manual Trivy Conversion CLI Example (from `trivy_to_findings.py` docstring)

* **Description:** Invokes `tools/trivy_to_findings.py` on `trivy_nginx.json` for image `nginx` and appends/writes the converted output to `data/findings.csv`.

---

| File / Command | Title | Short Description |
| --- | --- | --- |
| `scripts/scan_trivy.sh` | Batch Trivy Scan Runner | Loops over existing Trivy JSON targets under `data/raw/scanners/trivy` and runs `trivy image` for `linux/amd64`. |
| `tools/trivy_to_findings.py` | Trivy JSON-to-Findings Converter | Parses a Trivy JSON report and builds normalized rows for `data/findings.csv`. |
| `trivy image --platform linux/amd64 --format json -o trivy_nginx.json nginx:latest` | Single-Image Trivy JSON Scan | Scans `nginx:latest` for `linux/amd64` and exports JSON to `trivy_nginx.json`. |
| `python tools/trivy_to_findings.py trivy_nginx.json --image nginx --out data/findings.csv` | Single-Report Conversion Run | Converts `trivy_nginx.json` into findings rows written to `data/findings.csv`. |

### 13. Timing Output CSV Files (`./logs/scan_times.csv`, `./logs/scan_times_local.csv`)

* **Description:** CSV logs recording `image,scanner,run,duration_sec` for timed scanner runs across Trivy, Grype, and Docker Scout.

### 14. Initialize Local Scan Timing CSV (`#966`, `#967`, `#974`, `#975`)

* **Description:** Creates raw scanner and `logs/` directories and initializes `logs/scan_times_local.csv` with the header `image,scanner,run,duration_sec` (using `[ -f ... ] ||` in `#975` to avoid overwriting if present).

### 15. Define `run_timed` Helper for Local Timing (`#976`)

* **Description:** Bash function that captures start and end timestamps in nanoseconds (`date +%s%N`), runs a scanner command redirecting output to a target file, calculates elapsed seconds with `awk`, and appends `<image>,<scanner>,<run>,<elapsed>` to `logs/scan_times_local.csv`.

### 16. Timed 3-Run Loop on `logs/local_ready.txt` (`#977`)

* **Description:** Loops through images in `logs/local_ready.txt` for 3 runs each, timing `trivy image --quiet --format json`, `grype ... -o json`, and `docker scout cves --format json` into `data/raw/scanners/<scanner>/<safe_name>_run<r>.json`.

### 17. Initialize Main Scan Timing CSV (`#1018`, `#1027`, `#1057`, `#1058`, `#1066`, `#1067`)

* **Description:** Ensures scanner directories exist and initializes `logs/scan_times.csv` with the `image,scanner,run,duration_sec` header.

### 18. Define `run_timed` Helper for Main Timing (`#1028`, `#1059`, `#1068`)

* **Description:** Measures nanosecond execution duration for each scanner invocation and appends timing results to `logs/scan_times.csv`.

### 19. Timed 3-Run Loop on `logs/scan_targets.txt` (`#1030`)

* **Description:** Prefers local `docker.io/library/` short names when present locally, then runs 3 timed iterations of Trivy, Grype, and Docker Scout JSON scans for each image in `logs/scan_targets.txt`.

### 20. Timed 3-Run Loop on `logs/new_to_scan.txt` (`#1060`, `#1069`)

* **Description:** Same 3-run timed scan loop across Trivy, Grype, and Docker Scout applied to images listed in `logs/new_to_scan.txt`.

### 21. Check Row Counts & Filter Already Scanned Images (`#1032`, `#1038`, `#1063`, `#1071`, `#1235`)

* **Description:** Uses `wc -l` to check row counts of `logs/scan_times.csv` and `logs/scan_times_local.csv`, and in `#1063` normalizes scanned image names into `logs/already_scanned.txt`.

### 22. Inspect & Validate Non-Empty Scanner JSONs (`#1134`, `#1696`)

* **Description:** Counts total vs. non-empty (`-size +0c`) `.json` files under `data/raw/scanners/{trivy,grype,scout}` and lists files in Trivy and Scout directories.

### 23. Inspect Trivy Conversion & Timing Logs (`#1075`, `#1244`, `#1506`, `#1616`, `#1680`, `#1681`, `#1693`, `#1697`)

* **Description:** Prints `tools/trivy_to_findings.py` and previews rows or Grype entries in `logs/scan_times.csv` and `logs/scan_times_local.csv`.

### 24. Search Scripts/Tools & Create/Validate `scripts/scan_trivy.sh` (`#1682`, `#1684`, `#1733`, `#1734`, `#1794`–`#1820`)

* **Description:** Searches for `scan_times`, `grype`, and related commands, and writes, `chmod +x`s, and syntax-checks (`bash -n`) `scripts/scan_trivy.sh`.

---

| Command / Item | Title | Short Description |
| --- | --- | --- |
| `./logs/scan_times*.csv` | Scan Duration CSV Logs | Stores `image,scanner,run,duration_sec` timings for Trivy, Grype, and Scout. |
| `#966–#975` | Local Timing Setup | Creates directories and initializes `logs/scan_times_local.csv`. |
| `#976`, `#1028`, `#1059`, `#1068` | `run_timed` Function | Times commands via `date +%s%N` + `awk` and logs elapsed seconds to CSV. |
| `#977` | Local Ready Timed Scans | Runs 3 timed passes of Trivy, Grype, and Scout on `logs/local_ready.txt`. |
| `#1018–#1027`, `#1057–#1058`, `#1066–#1067` | Main Timing Setup | Ensures scanner folders exist and initializes `logs/scan_times.csv`. |
| `#1030` | Scan Targets Timed Loop | Runs 3 timed passes per image in `logs/scan_targets.txt` across all 3 scanners. |
| `#1060`, `#1069` | New-to-Scan Timed Loop | Runs 3 timed passes per image in `logs/new_to_scan.txt` across all 3 scanners. |
| `#1032`, `#1038`, `#1063`, `#1071`, `#1235` | Timing Counts & Dedupe List | Checks CSV line counts (`wc -l`) and builds `logs/already_scanned.txt`. |
| `#1134`, `#1696` | Scanner JSON File Checks | Audits non-empty vs. total JSON outputs and lists scanner directories. |
| `#1075–#1697` (inspect/grep) | Trivy & Timing Inspection | Views `tools/trivy_to_findings.py`, `scan_times*.csv`, and code/history matches. |
| `#1794–#1820` | `scan_trivy.sh` Creation & Check | Writes `scripts/scan_trivy.sh`, sets executable permissions, and runs `bash -n`. |

### 25. Safe File Preview Command (`head -n 60 tools/trivy_to_findings.py 2>/dev/null || true`)

* **Description:** Prints up to the first 60 lines of `tools/trivy_to_findings.py`, suppresses error messages (`2>/dev/null`), and exits cleanly (`|| true`) if the file is missing or unreadable.

### 26. Module Docstring & Example Commands

* **Description:** Documents `tools/trivy_to_findings.py` as a temporary pilot helper for testing Block B/C scripts with single Trivy JSON reports before Block A delivers the final multi-scanner pipeline, and includes example `trivy image` and converter CLI invocations.

### 27. `COLUMNS` Schema Definition

* **Description:** Defines the 7-column output schema (`image`, `digest`, `scanner`, `cve_id`, `package`, `installed_version`, `scanner_severity`) used to build the findings DataFrame.

### 28. `convert(report: dict, image: str)` Function

* **Description:** Extracts the first digest from `Metadata.RepoDigests` (splitting on `@`), iterates through `Results` and `Vulnerabilities`, tags rows with `scanner: "trivy"`, and returns a DataFrame matching `COLUMNS`.

### 29. `main()` CLI Entry Point

* **Description:** Parses positional `report` and required `--image` plus optional `--out` (defaulting to `data/findings.csv`), loads and converts the JSON report, concatenates and deduplicates with an existing output CSV if present, writes the CSV without an index, and prints the total row count.

---

| Section / Command | Title | Short Description |
| --- | --- | --- |
| `head -n 60 ... 2>/dev/null || true` | Safe 60-Line Preview | Displays the first 60 lines of the file while ignoring errors if absent. |
| Module Docstring & Examples | Pilot Helper & CLI Usage | Explains its temporary testing role and shows sample Trivy scan + conversion commands. |
| `COLUMNS` | Findings Output Schema | Lists the seven target columns for normalized Trivy vulnerability rows. |
| `convert()` | Trivy JSON-to-DataFrame Parser | Extracts repo digest and vulnerability entries into normalized rows. |
| `main()` | CLI Runner & CSV Deduplicator | Reads CLI args, appends/deduplicates rows against `--out`, saves CSV, and logs row count. |