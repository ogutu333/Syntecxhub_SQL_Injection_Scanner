"""
SQLi Detection Scanner entry point.
"""

import argparse
import json
import logging

from scanner.scanner import SQLiScanner

from scanner.reporter import (
    generate_json_report,
    generate_csv_report
)

def setup_logging():
    logging.basicConfig(
        level=logging.INFO,

        format=(
            "%(asctime)s "
            "%(levelname)s "
            "%(message)s"
        ),

        handlers=[
            logging.FileHandler(
                "logs/scan.log"
            ),

            logging.StreamHandler()
        ]
    )

def main():
    parser = argparse.ArgumentParser(
        description="SQLi Detection Scanner"
    )

    parser.add_argument(
        "--config",
        default="config/settings.json",
        help="Scanner configuration file"
    )

    args = parser.parse_args()

    setup_logging()

    with open(
        args.config,
        "r",
        encoding="utf-8"
    ) as file:

        settings = json.load(file)

    scanner = SQLiScanner(
        target_url=settings["target_url"],
        parameters=settings["parameters"],
        workers=settings["workers"],
        delay=settings["delay"],
        timeout=settings["timeout"]
    )

    results = scanner.scan()

    generate_json_report(
        results,
        "reports/findings.json"
    )

    generate_csv_report(
        results,
        "reports/findings.csv"
    )

    print("\nScan finished.")

    print(
        f"Scan status: {results['scan_status']}"
    )

    print(
        f"Parameters assessed: {results['total_parameters']}"
    )

    print(
        f"Findings: {results['total_findings']}"
    )

    print("Reports saved to reports/")

if __name__ == "__main__":
    main()
