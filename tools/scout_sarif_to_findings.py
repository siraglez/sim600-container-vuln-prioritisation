import json
import re
from pathlib import Path
from urllib.parse import unquote

COLUMNS = [
    "image",
    "digest",
    "scanner",
    "cve_id",
    "package",
    "installed_version",
    "scanner_severity",
]


def load_image_digest_map(pinned_path: Path) -> dict[str, tuple[str, str]]:
    mapping: dict[str, tuple[str, str]] = {}
    if not pinned_path.exists():
        return mapping
    for entry in json.loads(pinned_path.read_text()):
        repo = entry.get("repo", "")
        tag = entry.get("tag", "")
        digest = entry.get("linux_amd64_digest", "")
        short_repo = repo.removeprefix("library/")
        image = f"{short_repo}:{tag}" if tag else short_repo
        for key in {
            image,
            f"{repo}:{tag}" if tag else repo,
            f"{short_repo}_{tag}".replace(":", "_"),
            f"{repo}_{tag}".replace("/", "_").replace(":", "_"),
        }:
            mapping[key] = (image, digest)
    return mapping


def severity_from_score(score_str: str | None) -> str:
    if not score_str:
        return "UNKNOWN"
    try:
        score = float(score_str)
    except ValueError:
        return score_str.strip().upper() or "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "UNKNOWN"


def parse_purl(purl: str) -> tuple[str, str]:
    # Example: pkg:deb/debian/krb5@1.20.1-2%2Bdeb12u2?os_distro=bookworm...
    body = purl.split("?", 1)[0]
    if "@" in body:
        name_part, ver_part = body.rsplit("@", 1)
        pkg_name = name_part.rsplit("/", 1)[-1]
        return pkg_name, unquote(ver_part)
    return body.rsplit("/", 1)[-1], ""


def scout_sarif_to_rows(sarif_path: Path, image_map: dict[str, tuple[str, str]]) -> list[dict]:
    stem = re.sub(r"_run\d+$", "", sarif_path.stem)
    image, digest = image_map.get(stem, (stem, ""))

    data = json.loads(sarif_path.read_text())
    rows: list[dict] = []

    for run in data.get("runs", []):
        rules = run.get("tool", {}).get("driver", {}).get("rules", [])
        rules_by_id = {r.get("id"): r for r in rules if r.get("id")}

        for res in run.get("results", []):
            rule_id = res.get("ruleId")
            rule_idx = res.get("ruleIndex")
            rule = rules_by_id.get(rule_id)
            if rule is None and isinstance(rule_idx, int) and 0 <= rule_idx < len(rules):
                rule = rules[rule_idx]
            if rule is None:
                rule = {}

            cve_id = (rule_id or rule.get("id") or "").strip().upper()
            props = rule.get("properties") or {}
            purls = props.get("purls") or []
            pkg, ver = parse_purl(purls[0]) if purls else ("", "")

            cvss_sev = (props.get("cvssV3_severity") or "").strip().upper()
            if cvss_sev and cvss_sev != "UNSPECIFIED":
                severity = cvss_sev
            elif props.get("security-severity"):
                severity = severity_from_score(str(props.get("security-severity")))
            else:
                severity = (res.get("level") or "UNKNOWN").strip().upper()

            rows.append(
                {
                    "image": image,
                    "digest": digest,
                    "scanner": "scout",
                    "cve_id": cve_id,
                    "package": pkg,
                    "installed_version": ver,
                    "scanner_severity": severity,
                }
            )
    return rows