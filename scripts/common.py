"""Shared helpers: paths and configuration used by all pipeline scripts."""
import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
RAW = DATA / "raw"
RESULTS = ROOT / "results"


def load_config() -> dict:
    with open(ROOT / "config.json", encoding="utf-8") as f:
        return json.load(f)


def load_cve_list(findings_path: Path) -> list[str]:
    """Unique CVE IDs (only IDs starting with 'CVE-') from a findings file."""
    df = pd.read_csv(findings_path, dtype=str)
    ids = df["cve_id"].dropna().str.strip().str.upper()
    return sorted(ids[ids.str.fullmatch(r"CVE-\d{4}-\d{4,}")].unique())


def default_findings() -> Path:
    """Block A findings if they exist, otherwise the sample file."""
    for candidate in (DATA / "block_a" / "findings.csv", DATA / "findings.csv"):
        if candidate.exists():
            return candidate
    return DATA / "sample" / "findings_sample.csv"
