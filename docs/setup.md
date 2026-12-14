# Setup decisions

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
  ```

### link to download sample data for scanning  "<https://mega.nz/file/PfRghYaR#iLAKuiVmAlhO9Dr6Spoy0D5TmumQUfT5QsY-q-M-hUs>"
