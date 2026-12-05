"""
Security findings reporting module.
"""

import json
import csv
import os

def generate_json_report(results, output_path):
    os.makedirs(
        os.path.dirname(output_path),
        exist_ok=True
    )

    with open(
        output_path,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            results,
            file,
            indent=4
        )

def generate_csv_report(results, output_path):
    os.makedirs(
        os.path.dirname(output_path),
        exist_ok=True
    )

    findings = results.get("findings", [])

    fields = [
        "parameter",
        "finding",
        "detection_method",
        "severity",
        "confidence",
        "evidence",
        "http_status",
        "validation_status"
    ]

    with open(
        output_path,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fields,
            extrasaction="ignore"
        )

        writer.writeheader()

        for finding in findings:
            row = finding.copy()

            if isinstance(row.get("evidence"), list):
                row["evidence"] = "; ".join(
                    row["evidence"]
                )

            writer.writerow(row)