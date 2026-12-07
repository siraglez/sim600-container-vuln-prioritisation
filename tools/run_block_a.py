
#!/usr/bin/env python3
"""Automated Block A scanner runner for the SIM600 project."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FINDING_COLUMNS = [
    "image", "digest", "scanner", "cve_id",
    "package", "installed_version", "scanner_severity"
]

TIMING_COLUMNS = ["image", "scanner", "run", "seconds"]

MANIFEST_COLUMNS = [
    "image", "digest", "scanner", "run", "reference",
    "platform", "started_at", "finished_at", "seconds",
    "exit_code", "status", "scanner_version",
    "raw_report", "per_run_csv", "log_file", "command"
]

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def run_capture(command, env=None):
    """Run a command and capture stdout and stderr together."""
    result = subprocess.run(
        command,
        cwd=ROOT,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        errors="replace"
    )
    return result.returncode, result.stdout.strip()


def require_program(name):
    if not shutil.which(name):
        raise RuntimeError(f"Required program not found on PATH: {name}")


def safe_slug(value):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value)


def read_inputs():
    config_path = ROOT / "config.json"
    images_path = ROOT / "data" / "images.csv"

    config = json.loads(config_path.read_text(encoding="utf-8-sig"))

    with images_path.open(encoding="utf-8-sig", newline="") as file:
        images = list(csv.DictReader(file))

    if not images:
        raise RuntimeError("data/images.csv contains no images.")

    seen = set()

    for line, row in enumerate(images, start=2):
        image = (row.get("image") or "").strip()
        digest = (row.get("digest") or "").strip()

        if not image or not DIGEST_RE.fullmatch(digest):
            raise RuntimeError(
                f"Invalid image or digest on data/images.csv line {line}"
            )

        if image in seen:
            raise RuntimeError(f"Duplicate image in inventory: {image}")

        seen.add(image)
        row["image"] = image
        row["digest"] = digest

    if config.get("platform") != "linux/amd64":
        raise RuntimeError("config.json platform must be linux/amd64.")

    expected_scanners = ["trivy", "grype", "scout"]

    if config.get("scanners") != expected_scanners:
        raise RuntimeError(
            f"Expected scanners {expected_scanners}; "
            f"found {config.get('scanners')}"
        )

    return config, images


def scanner_versions():
    commands = {
        "trivy": ["trivy", "--version"],
        "grype": ["grype", "version"],
        "scout": ["docker", "scout", "version"],
        "docker": [
            "docker", "version",
            "--format", "{{.Client.Version}} / {{.Server.Version}}"
        ]
    }

    versions = {}

    for name, command in commands.items():
        code, output = run_capture(command)
        versions[name] = (
            output if code == 0 else f"ERROR {code}: {output}"
        )

    return versions


def image_reference(image, digest):
    # Inventory images are official Docker Hub library images.
    return f"docker.io/library/{image}@{digest}"


def commands_for(scanner, reference, raw_path):
    raw = str(raw_path)

    if scanner == "trivy":
        return [
            "trivy", "image",
            "--platform", "linux/amd64",
            "--skip-db-update",
            "--skip-java-db-update",
            "--format", "json",
            "--output", raw,
            reference
        ]

    if scanner == "grype":
        return [
            "grype", reference,
            "--platform", "linux/amd64",
            "--output", "json",
            "--file", raw
        ]

    if scanner == "scout":
        local_reference = "local://" + reference

        return [
            "docker", "scout", "cves",
            "--format", "sarif",
            "--output", raw,
            "--platform", "linux/amd64",
            local_reference
        ]

    raise ValueError(f"Unknown scanner: {scanner}")


def convert_report(scanner, raw, image, digest, csv_path):
    converter = ROOT / "tools" / f"{scanner}_to_findings.py"

    if not converter.is_file():
        raise RuntimeError(f"Missing converter: {converter}")

    command = [
        sys.executable,
        str(converter),
        str(raw),
        "--image", image,
        "--digest", digest,
        "--out", str(csv_path)
    ]

    code, output = run_capture(command)

    if code != 0:
        raise RuntimeError(f"Converter failed: {output}")

    if not csv_path.is_file():
        raise RuntimeError("Converter did not create its CSV output.")

    with csv_path.open(encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        if reader.fieldnames != FINDING_COLUMNS:
            raise RuntimeError(
                f"Incorrect columns in {csv_path}: {reader.fieldnames}"
            )

        for number, row in enumerate(reader, start=1):
            if (
                row["image"] != image
                or row["digest"] != digest
                or row["scanner"] != scanner
            ):
                raise RuntimeError(
                    f"Image/digest/scanner mismatch in {csv_path}, "
                    f"row {number}: {row}"
                )

            if (
                not row["cve_id"]
                or not row["package"]
                or not row["installed_version"]
            ):
                raise RuntimeError(
                    f"Missing finding field in {csv_path}, row {number}"
                )


def write_csv(path, columns, rows):
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=columns,
            extrasaction="ignore"
        )
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)

    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate inputs and display planned scans without scanning."
    )
    mode.add_argument(
        "--execute",
        action="store_true",
        help="Execute scans."
    )

    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument(
        "--image",
        help="Limit execution to one image for a pilot."
    )
    parser.add_argument(
        "--allow-before-snapshot",
        action="store_true",
        help="Allow a one-image pilot before the snapshot date."
    )

    args = parser.parse_args()

    if args.runs < 1:
        parser.error("--runs must be at least 1.")

    if args.allow_before_snapshot and not args.image:
        parser.error("--allow-before-snapshot requires --image.")

    config, all_images = read_inputs()

    images = [
        row for row in all_images
        if not args.image or row["image"] == args.image
    ]

    if args.image and not images:
        raise RuntimeError(f"Image not found: {args.image}")

    is_pilot = bool(args.image)

    if args.execute and not is_pilot:
        today = dt.date.today().isoformat()

        if today != config["snapshot_date"]:
            raise RuntimeError(
                f"Final scans are locked to {config['snapshot_date']}. "
                f"Today is {today}."
            )

        if args.runs != 3:
            raise RuntimeError(
                "The final experiment requires exactly three runs."
            )

    if args.execute and is_pilot and not args.allow_before_snapshot:
        today = dt.date.today().isoformat()

        if today != config["snapshot_date"]:
            raise RuntimeError(
                "A pre-snapshot pilot requires --allow-before-snapshot."
            )

    if args.allow_before_snapshot and not is_pilot:
        raise RuntimeError("Pre-snapshot execution is pilot-only.")

    for program in ["docker", "trivy", "grype", "python"]:
        require_program(program)

    versions = scanner_versions()

    if args.dry_run:
        planned = len(images) * 3 * args.runs

        print(f"Snapshot date: {config['snapshot_date']}")
        print(f"Platform: {config['platform']}")
        print(f"Images: {len(images)}")
        print("Scanners: 3")
        print(f"Runs per scanner/image: {args.runs}")
        print(f"Total planned scans: {planned}")

        print("\nScanner versions:")
        for name, version in versions.items():
            print(f"{name}: {version.replace(chr(10), ' | ')}")

        print("\nPlanned commands:")

        for row in images:
            reference = image_reference(row["image"], row["digest"])

            for scanner in config["scanners"]:
                for run_number in range(1, args.runs + 1):
                    extension = (
                        "sarif.json" if scanner == "scout" else "json"
                    )

                    raw = (
                        ROOT / "data" / "raw" / scanner /
                        f"{safe_slug(row['image'])}_run{run_number}.{extension}"
                    )

                    print(
                        subprocess.list2cmdline(
                            commands_for(scanner, reference, raw)
                        )
                    )

        return 0

    # Pilot and final outputs are kept separate.
    base = ROOT / "data" / (
        "pilot_block_a" if is_pilot else "block_a"
    )

    raw_root = base / "raw"
    csv_root = base / "per_run"
    logs_root = base / "logs"

    for folder in [raw_root, csv_root, logs_root]:
        folder.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["GRYPE_DB_AUTO_UPDATE"] = "false"

    records = []
    timings = []
    failures = []

    manifest_path = base / "scan_manifest.csv"

    for row in images:
        image = row["image"]
        digest = row["digest"]
        reference = image_reference(image, digest)

        print(f"\nChecking image: {image}")

        pull_code, pull_output = run_capture([
            "docker", "pull",
            "--platform", "linux/amd64",
            reference
        ])

        if pull_code != 0:
            failures.append(f"Pull failed for {image}: {pull_output}")
            continue

        inspect_code, architecture = run_capture([
            "docker", "image", "inspect",
            reference,
            "--format", "{{.Os}}/{{.Architecture}}"
        ])

        if inspect_code != 0 or architecture.strip() != "linux/amd64":
            failures.append(
                f"Platform check failed for {image}: {architecture}"
            )
            continue

        for scanner in config["scanners"]:
            for run_number in range(1, args.runs + 1):

                extension = (
                    "sarif.json" if scanner == "scout" else "json"
                )

                raw = (
                    raw_root / scanner /
                    f"{safe_slug(image)}_run{run_number}.{extension}"
                )

                output_csv = (
                    csv_root / scanner /
                    f"{safe_slug(image)}_run{run_number}.csv"
                )

                log_file = (
                    logs_root / scanner /
                    f"{safe_slug(image)}_run{run_number}.log"
                )

                raw.parent.mkdir(parents=True, exist_ok=True)
                log_file.parent.mkdir(parents=True, exist_ok=True)

                command = commands_for(scanner, reference, raw)

                started = dt.datetime.now(dt.timezone.utc)
                timer_start = time.perf_counter()

                try:
                    code, output = run_capture(
                        command,
                        env=env if scanner == "grype" else None
                    )

                    seconds = time.perf_counter() - timer_start
                    finished = dt.datetime.now(dt.timezone.utc)

                    log_file.write_text(
                        output + "\n",
                        encoding="utf-8"
                    )

                    if code != 0:
                        raise RuntimeError(
                            f"Scanner exited with code {code}: "
                            f"{output[-2500:]}"
                        )

                    if not raw.is_file() or raw.stat().st_size == 0:
                        raise RuntimeError(
                            "Scanner report is missing or empty."
                        )

                    convert_report(
                        scanner, raw, image, digest, output_csv
                    )

                    with output_csv.open(
                        encoding="utf-8-sig", newline=""
                    ) as file:
                        row_count = sum(
                            1 for _ in csv.DictReader(file)
                        )

                    record = {
                        "image": image,
                        "digest": digest,
                        "scanner": scanner,
                        "run": run_number,
                        "reference": reference,
                        "platform": "linux/amd64",
                        "started_at": started.isoformat(),
                        "finished_at": finished.isoformat(),
                        "seconds": round(seconds, 6),
                        "exit_code": code,
                        "status": "success",
                        "scanner_version": versions.get(scanner, ""),
                        "raw_report": str(raw.relative_to(ROOT)),
                        "per_run_csv": str(output_csv.relative_to(ROOT)),
                        "log_file": str(log_file.relative_to(ROOT)),
                        "command": subprocess.list2cmdline(command)
                    }

                    records.append(record)

                    timings.append({
                        "image": image,
                        "scanner": scanner,
                        "run": run_number,
                        "seconds": round(seconds, 6)
                    })

                    print(
                        f"OK: {image} | {scanner} | "
                        f"run {run_number} | {seconds:.2f}s | "
                        f"{row_count} findings"
                    )

                except Exception as error:
                    finished = dt.datetime.now(dt.timezone.utc)
                    seconds = time.perf_counter() - timer_start

                    log_file.write_text(
                        str(error) + "\n",
                        encoding="utf-8"
                    )

                    records.append({
                        "image": image,
                        "digest": digest,
                        "scanner": scanner,
                        "run": run_number,
                        "reference": reference,
                        "platform": "linux/amd64",
                        "started_at": started.isoformat(),
                        "finished_at": finished.isoformat(),
                        "seconds": round(seconds, 6),
                        "exit_code": -1,
                        "status": "failed",
                        "scanner_version": versions.get(scanner, ""),
                        "raw_report": str(raw.relative_to(ROOT)),
                        "per_run_csv": str(output_csv.relative_to(ROOT)),
                        "log_file": str(log_file.relative_to(ROOT)),
                        "command": subprocess.list2cmdline(command)
                    })

                    failures.append(
                        f"{image}/{scanner}/run{run_number}: {error}"
                    )

                    print(
                        f"FAILED: {image} | {scanner} | "
                        f"run {run_number}: {error}",
                        file=sys.stderr
                    )

                # Save progress after each scan.
                write_csv(
                    manifest_path,
                    MANIFEST_COLUMNS,
                    records
                )

    expected_scans = len(images) * 3 * args.runs
    successful = sum(
        1 for record in records
        if record["status"] == "success"
    )

    print(f"\nCompleted: {successful}/{expected_scans} scans.")

    if failures:
        print("\nFailures:")
        for failure in failures:
            print("-", failure)

        print(
            "\nAggregate files were NOT created. "
            "Check the manifest and logs."
        )
        return 2

    # Combine per-run CSV files only after all scans succeed.
    all_findings = []

    for record in records:
        with (ROOT / record["per_run_csv"]).open(
            encoding="utf-8-sig", newline=""
        ) as file:
            all_findings.extend(
                dict(row) for row in csv.DictReader(file)
            )

    # Remove exact duplicate findings across repetitions.
    # Per-run CSVs preserve the original repetition data.
    unique = {
        tuple(row[column] for column in FINDING_COLUMNS): row
        for row in all_findings
    }

    final_findings = [
        unique[key] for key in sorted(unique)
    ]

    findings_path = base / "findings.csv"
    timings_path = base / "scan_times.csv"

    write_csv(
        findings_path,
        FINDING_COLUMNS,
        final_findings
    )

    write_csv(
        timings_path,
        TIMING_COLUMNS,
        timings
    )

    metadata = {
        "snapshot_date": config["snapshot_date"],
        "platform": config["platform"],
        "created_at_utc": dt.datetime.now(
            dt.timezone.utc
        ).isoformat(),
        "image_count": len(images),
        "runs_per_scanner_image": args.runs,
        "scan_count": expected_scans,
        "finding_rows_before_exact_deduplication": len(all_findings),
        "finding_rows_after_exact_deduplication": len(final_findings),
        "scanner_versions": versions,
        "database_note": (
            "Trivy and Grype database updates must be frozen before "
            "execution. Docker Scout vulnerability intelligence is "
            "service-managed and may not expose a pinnable snapshot."
        )
    }

    (base / "run_metadata.json").write_text(
        json.dumps(metadata, indent=2),
        encoding="utf-8"
    )

    print(f"\nCreated: {findings_path.relative_to(ROOT)}")
    print(f"Created: {timings_path.relative_to(ROOT)}")
    print(f"Created: {manifest_path.relative_to(ROOT)}")

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)
