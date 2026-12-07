
"""Shared helpers: paths, configuration and CVE validation."""
import json
import re
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
RAW = DATA / "raw"
RESULTS = ROOT / "results"

# Strict CVE identifier format.
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")


def load_config() -> dict:
    config_path = ROOT / "config.json"
    with config_path.open(encoding="utf-8") as file:
        return json.load(file)


def valid_cve_ids(values) -> list[str]:
    """Return sorted, unique, strictly validated CVE identifiers."""
    if values is None:
        return []

    cleaned = (
        pd.Series(values, dtype="string")
        .dropna()
        .str.strip()
        .str.upper()
    )

    return sorted({
        value for value in cleaned
        if CVE_PATTERN.fullmatch(value)
    })


def load_cve_list(findings_path: Path) -> list[str]:
    """Load unique valid CVE IDs from a findings CSV."""
    findings_path = Path(findings_path)

    if not findings_path.is_file():
        raise FileNotFoundError(
            f"Findings file not found: {findings_path}"
        )

    df = pd.read_csv(findings_path, dtype=str)

    if "cve_id" not in df.columns:
        raise ValueError(
            f"Missing required 'cve_id' column in {findings_path}"
        )

    return valid_cve_ids(df["cve_id"])


def default_findings() -> Path:
    """Final Block A findings location. No silent sample fallback."""
    return DATA / "block_a" / "findings.csv"
