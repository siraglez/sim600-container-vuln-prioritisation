
from pathlib import Path
import pandas as pd
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"
FIG = RES / "figures"
FIG.mkdir(exist_ok=True)

def load(name):
    return pd.read_csv(RES / name)

counts = load("cve_counts.csv")
jaccard = load("jaccard_summary.csv")
times = load("scan_times_summary.csv")
per = load("kev_recall_summary.csv")
combined = load("combined_recall.csv")

# Per-image recall chart
fig, axes = plt.subplots(1, 3, figsize=(15, 5))
for ax, scanner in zip(axes, ["grype", "scout", "trivy"]):
    data = per[per.scanner == scanner]
    for criterion in ["cvss", "epss", "cvss7_epss"]:
        part = data[data.criterion == criterion]
        ax.plot(part.k, part.mean_recall, marker="o", label=criterion)
    ax.set_title(scanner.capitalize())
    ax.set_xlabel("Top-k")
    ax.set_ylabel("Mean per-image recall")
    ax.set_ylim(0, 1)
    ax.legend()
fig.tight_layout()
fig.savefig(FIG / "per_image_kev_recall.png", dpi=180)
plt.close(fig)

# Combined recall chart
fig, axes = plt.subplots(1, 3, figsize=(15, 5))
for ax, scanner in zip(axes, ["grype", "scout", "trivy"]):
    data = combined[combined.scanner == scanner]
    for criterion in ["cvss", "epss", "cvss7_epss"]:
        part = data[data.criterion == criterion]
        ax.plot(part.k, part.recall, marker="o", label=criterion)
    ax.set_title(scanner.capitalize())
    ax.set_xlabel("Top-k")
    ax.set_ylabel("Combined recall")
    ax.set_ylim(0, 1)
    ax.legend()
fig.tight_layout()
fig.savefig(FIG / "combined_kev_recall.png", dpi=180)
plt.close(fig)

def table(df, columns):
    rows = ["| " + " | ".join(columns) + " |",
            "| " + " | ".join(["---"] * len(columns)) + " |"]
    for _, row in df[columns].iterrows():
        rows.append("| " + " | ".join(str(row[c]) for c in columns) + " |")
    return "\n".join(rows)

report = """# Block C – Results

## 1. CVE counts

"""
report += table(counts, list(counts.columns))
report += "\n\n## 2. Pairwise Jaccard similarity\n\n"
report += table(jaccard, list(jaccard.columns))
report += "\n\n## 3. Scan times (run 1 only)\n\n"
report += table(times, list(times.columns))
report += "\n\n## 4. Per-image KEV recall\n\n"
report += table(per, list(per.columns))
report += "\n\n![Per-image KEV recall](figures/per_image_kev_recall.png)\n"
report += "\n\n## 5. Combined KEV recall\n\n"
report += table(combined, list(combined.columns))
report += "\n\n![Combined KEV recall](figures/combined_kev_recall.png)\n"
report += """
## 6. Interpretation

EPSS-based ranking generally identifies more KEV vulnerabilities near
the top of the combined rankings than CVSS-only ranking. The results
differ by scanner, and Trivy benefits from the CVSS7+EPSS criterion
at higher cut-offs.

Excluding linux-libc-dev increases mean Jaccard agreement between
Trivy and Grype, and between Trivy and Scout.

Grype's unusually low recorded scan time requires verification.

## 7. Limitations

- EPSS and KEV are not independent.
- KEV does not represent every exploited vulnerability.
- CVSS scores were not frozen to the scan snapshot date.
- The Trivy linux-libc-dev count discrepancy remains unresolved.
- Grype scan-time measurement requires clarification.
"""
(RES / "RESULTS.md").write_text(report, encoding="utf-8")
print("Created results/RESULTS.md and two KEV charts.")
