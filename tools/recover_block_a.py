#!/usr/bin/env python3
"""Recover missing SIM600 Block A scans without rerunning successful scans."""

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
BASE = ROOT / "data" / "block_a"
MANIFEST = BASE / "scan_manifest.csv"

SCANNERS = ("trivy", "grype", "scout")
RUNS = (1, 2, 3)

FINDING_COLS = [
    "image",
    "digest",
    "scanner",
    "cve_id",
    "package",
    "installed_version",
    "scanner_severity",
]

TIME_COLS = ["image", "scanner", "run", "seconds"]

MANIFEST_COLS = [
    "image",
    "digest",
    "scanner",
    "run",
    "reference",
    "platform",
    "started_at",
    "finished_at",
    "seconds",
    "exit_code",
    "status",
    "scanner_version",
    "raw_report",
    "per_run_csv",
    "log_file",
    "command",
]


def readcsv(path):
    with open(path, encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def writecsv(path, columns, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")

    with open(temporary, "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=columns,
            extrasaction="ignore",
        )
        writer.writeheader()
        writer.writerows(rows)

    temporary.replace(path)


def run_command(command, env=None):
    process = subprocess.run(
        command,
        cwd=ROOT,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        errors="replace",
    )
    return process.returncode, process.stdout.strip()


def image_reference(image, digest):
    return f"docker.io/library/{image}@{digest}"


def build_scan_command(scanner, reference, raw_report):
    if scanner == "trivy":
        return [
            "trivy",
            "image",
            "--platform",
            "linux/amd64",
            "--skip-db-update",
            "--skip-java-db-update",
            "--format",
            "json",
            "--output",
            str(raw_report),
            reference,
        ]

    if scanner == "grype":
        return [
            "grype",
            reference,
            "--platform",
            "linux/amd64",
            "--output",
            "json",
            "--file",
            str(raw_report),
        ]

    if scanner == "scout":
        return [
            "docker",
            "scout",
            "cves",
            "--format",
            "sarif",
            "--output",
            str(raw_report),
            "--platform",
            "linux/amd64",
            "local://" + reference,
        ]

    raise ValueError(f"Unknown scanner: {scanner}")


def convert_report(scanner, raw_report, image, digest, output_csv):
    converter = ROOT / "tools" / f"{scanner}_to_findings.py"

    command = [
        sys.executable,
        str(converter),
        str(raw_report),
        "--image",
        image,
        "--digest",
        digest,
        "--out",
        str(output_csv),
    ]

    code, output = run_command(command)

    if code != 0:
        raise RuntimeError(f"Converter failed: {output}")

    if not output_csv.is_file():
        raise RuntimeError("Converter did not create its CSV file.")

    with open(output_csv, encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        rows = list(reader)
        headers = reader.fieldnames

    if headers != FINDING_COLS:
        raise RuntimeError(f"Unexpected CSV columns: {headers}")

    for number, row in enumerate(rows, start=1):
        if (
            row["image"] != image
            or row["digest"] != digest
            or row["scanner"] != scanner
        ):
            raise RuntimeError(
                f"Image/digest/scanner mismatch in row {number}: {row}"
            )

        required = ["cve_id", "package", "installed_version"]

        if not all(row[field] for field in required):
            raise RuntimeError(
                f"Required finding field missing in row {number}."
            )

    return len(rows)


def get_scanner_versions():
    commands = {
        "trivy": ["trivy", "--version"],
        "grype": ["grype", "version"],
        "scout": ["docker", "scout", "version"],
    }

    versions = {}

    for name, command in commands.items():
        code, output = run_command(command)
        versions[name] = (
            output if code == 0 else f"ERROR {code}: {output}"
        )

    return versions


def validate_inventory(inventory):
    if len(inventory) != 30:
        raise RuntimeError(
            f"Expected 30 inventory rows; found {len(inventory)}."
        )

    digests = {}

    for row in inventory:
        image = row["image"].strip()
        digest = row["digest"].strip()

        if not image:
            raise RuntimeError("An inventory image name is empty.")

        if image in digests:
            raise RuntimeError(f"Duplicate image in inventory: {image}")

        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise RuntimeError(f"Invalid digest for {image}: {digest}")

        if row.get("platform", "linux/amd64").strip() != "linux/amd64":
            raise RuntimeError(f"Unexpected platform for {image}.")

        digests[image] = digest

    return digests


def main():
    if not MANIFEST.is_file():
        raise RuntimeError("Existing Block A manifest was not found.")

    inventory = readcsv(ROOT / "data" / "images.csv")
    manifest_rows = readcsv(MANIFEST)

    digests = validate_inventory(inventory)

    expected = {
        (image, scanner, str(run_number))
        for image in digests
        for scanner in SCANNERS
        for run_number in RUNS
    }

    # Validate all existing successful manifest entries.
    successful = set()

    for row in manifest_rows:
        key = (
            row["image"],
            row["scanner"],
            str(row["run"]),
        )

        if row["status"] == "success" and str(row["exit_code"]) == "0":
            if key not in expected:
                raise RuntimeError(
                    f"Unexpected successful manifest entry: {key}"
                )

            if row["digest"] != digests[row["image"]]:
                raise RuntimeError(
                    f"Digest mismatch in manifest for {row['image']}."
                )

            successful.add(key)

    missing = sorted(expected - successful)

    print(f"Already successful: {len(successful)}/270")
    print(f"Missing combinations: {len(missing)}")

    for item in missing:
        print("  " + " | ".join(item))

    if not missing:
        print("No scans need recovery. Checking aggregate files.")

    for program in ("docker", "trivy", "grype", "python"):
        if shutil.which(program) is None:
            raise RuntimeError(
                f"Required program not found on PATH: {program}"
            )

    versions = get_scanner_versions()

    # Prevent Grype from updating its database during recovery.
    grype_env = os.environ.copy()
    grype_env["GRYPE_DB_AUTO_UPDATE"] = "false"

    timestamp = dt.datetime.now(
        dt.timezone.utc
    ).strftime("%Y%m%dT%H%M%SZ")

    backup = BASE / f"scan_manifest_before_recovery_{timestamp}.csv"
    shutil.copy2(MANIFEST, backup)

    print(f"\nManifest backup: {backup.relative_to(ROOT)}")

    recovery_root = BASE / "recovery"
    recovery_root.mkdir(parents=True, exist_ok=True)

    for image, scanner, run_text in missing:
        digest = digests[image]
        reference = image_reference(image, digest)
        run_number = int(run_text)

        prefix = f"{image}_{scanner}_run{run_number}_retry"

        log_folder = recovery_root / "logs" / scanner
        previous_attempts = []

        if log_folder.exists():
            for old_log in log_folder.glob(prefix + "*.log"):
                match = re.search(
                    r"_retry(\d+)\.log$",
                    old_log.name,
                )
                if match:
                    previous_attempts.append(int(match.group(1)))

        attempt = max(previous_attempts, default=0) + 1
        stem = prefix + str(attempt)

        extension = "sarif.json" if scanner == "scout" else "json"

        raw_report = (
            recovery_root / "raw" / scanner
            / f"{stem}.{extension}"
        )

        output_csv = (
            recovery_root / "per_run" / scanner
            / f"{stem}.csv"
        )

        log_file = (
            recovery_root / "logs" / scanner
            / f"{stem}.log"
        )

        raw_report.parent.mkdir(parents=True, exist_ok=True)
        output_csv.parent.mkdir(parents=True, exist_ok=True)
        log_file.parent.mkdir(parents=True, exist_ok=True)

        command = build_scan_command(
            scanner,
            reference,
            raw_report,
        )

        status = "failed"
        exit_code = -1
        message = ""
        finding_count = 0

        # Timing begins immediately before the scanner command.
        started = None
        timer_start = None

        try:
            pull_code, pull_output = run_command([
                "docker",
                "pull",
                "--platform",
                "linux/amd64",
                reference,
            ])

            if pull_code != 0:
                raise RuntimeError(
                    f"Image pull failed: {pull_output}"
                )

            inspect_code, architecture = run_command([
                "docker",
                "image",
                "inspect",
                reference,
                "--format",
                "{{.Os}}/{{.Architecture}}",
            ])

            if (
                inspect_code != 0
                or architecture.strip() != "linux/amd64"
            ):
                raise RuntimeError(
                    f"Platform verification failed: {architecture}"
                )

            started = dt.datetime.now(dt.timezone.utc)
            timer_start = time.perf_counter()

            exit_code, scan_output = run_command(
                command,
                grype_env if scanner == "grype" else None,
            )

            seconds = round(
                time.perf_counter() - timer_start,
                6,
            )

            if exit_code != 0:
                raise RuntimeError(
                    f"Scanner exited {exit_code}: "
                    f"{scan_output[-2500:]}"
                )

            if not raw_report.is_file() or raw_report.stat().st_size == 0:
                raise RuntimeError(
                    "Raw scanner report is missing or empty."
                )

            finding_count = convert_report(
                scanner,
                raw_report,
                image,
                digest,
                output_csv,
            )

            status = "success"
            message = scan_output

        except Exception as error:
            message = str(error)

        finished = dt.datetime.now(dt.timezone.utc)

        if started is None:
            started = finished

        if timer_start is None:
            seconds = 0.0

        log_file.write_text(
            message + "\n",
            encoding="utf-8",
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
            "seconds": seconds,
            "exit_code": exit_code,
            "status": status,
            "scanner_version": versions.get(scanner, ""),
            "raw_report": str(raw_report.relative_to(ROOT)),
            "per_run_csv": str(output_csv.relative_to(ROOT)),
            "log_file": str(log_file.relative_to(ROOT)),
            "command": subprocess.list2cmdline(command),
        }

        manifest_rows.append(record)

        writecsv(
            MANIFEST,
            MANIFEST_COLS,
            manifest_rows,
        )

        print(
            f"{status.upper()}: {image}/{scanner}/run{run_number} "
            f"| {seconds:.2f}s | {finding_count} findings"
        )

    # Reload manifest and find the successful record for every combination.
    manifest_rows = readcsv(MANIFEST)
    latest_success = {}

    for row in manifest_rows:
        key = (
            row["image"],
            row["scanner"],
            str(row["run"]),
        )

        if (
            row["status"] == "success"
            and str(row["exit_code"]) == "0"
            and key in expected
        ):
            if row["digest"] != digests[row["image"]]:
                raise RuntimeError(
                    f"Digest mismatch in successful record: {key}"
                )

            latest_success[key] = row

    still_missing = sorted(expected - set(latest_success))

    print(
        f"\nSuccessful combinations after recovery: "
        f"{len(latest_success)}/270"
    )

    if still_missing:
        print("Still missing:")

        for item in still_missing:
            print("  " + " | ".join(item))

        print(
            "\nAggregate files were NOT rebuilt. "
            "Fix the remaining failures and run this script again."
        )
        return 2

    # All 270 combinations succeeded. Build final aggregate files.
    all_findings = []
    timings = []

    for key in sorted(expected):
        row = latest_success[key]
        csv_path = ROOT / row["per_run_csv"]

        if not csv_path.is_file():
            raise RuntimeError(
                f"Missing per-run CSV: {csv_path}"
            )

        all_findings.extend(readcsv(csv_path))

        timings.append({
            "image": row["image"],
            "scanner": row["scanner"],
            "run": row["run"],
            "seconds": row["seconds"],
        })

    # Remove exact duplicate findings across repetitions.
    unique = {
        tuple(row[column] for column in FINDING_COLS): row
        for row in all_findings
    }

    final_findings = [
        unique[key] for key in sorted(unique)
    ]

    writecsv(
        BASE / "findings.csv",
        FINDING_COLS,
        final_findings,
    )

    writecsv(
        BASE / "scan_times.csv",
        TIME_COLS,
        timings,
    )

    metadata = {
        "snapshot_date": "2026-12-06",
        "platform": "linux/amd64",
        "expected_scan_combinations": 270,
        "successful_scan_combinations": 270,
        "recovery_completed_at_utc": dt.datetime.now(
            dt.timezone.utc
        ).isoformat(),
        "finding_rows_before_exact_deduplication": len(all_findings),
        "finding_rows_after_exact_deduplication": len(final_findings),
        "scanner_versions_at_recovery": versions,
        "note": (
            "Only missing or unsuccessful scans were retried. "
            "Original manifest attempts were retained. Recovery "
            "timestamps are later than initial scans. Docker Scout "
            "intelligence is service-managed and may not be historically "
            "pinnable."
        ),
    }

    (BASE / "recovery_metadata.json").write_text(
        json.dumps(metadata, indent=2),
        encoding="utf-8",
    )

    print("\nAggregate files created:")
    print("data/block_a/findings.csv")
    print("data/block_a/scan_times.csv")
    print("data/block_a/recovery_metadata.json")
    print("Exact-deduplicated finding rows:", len(final_findings))
    print("All 270 scan combinations have successful results.")

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)