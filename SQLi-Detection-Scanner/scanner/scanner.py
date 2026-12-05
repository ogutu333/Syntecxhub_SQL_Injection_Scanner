"""
Main HTTP scanning engine.

Restricted to explicitly authorised loopback targets.
"""

import logging
import time
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor

import requests

from scanner.payloads import (
    get_error_payloads,
    get_boolean_payloads,
    get_error_signatures
)

from scanner.detector import (
    detect_sql_errors,
    detect_boolean_difference,
    calculate_confidence,
    classify_finding
)

from scanner.rate_limiter import RateLimiter

logger = logging.getLogger(__name__)

class SQLiScanner:
    def __init__(
        self,
        target_url,
        parameters,
        workers=3,
        delay=1.0,
        timeout=5
    ):

        self.target_url = target_url
        self.parameters = parameters
        self.workers = workers
        self.timeout = timeout

        self.rate_limiter = RateLimiter(delay)

        self.validate_target()

    def validate_target(self):
        parsed = urlsplit(self.target_url)
        allowed_hosts = {
            "localhost",
            "127.0.0.1",
            "::1"
        }

        if (
            parsed.scheme not in ("http", "https")
            or parsed.hostname not in allowed_hosts
            or parsed.username
            or parsed.password
        ):
            raise ValueError(
                "Only local loopback targets are permitted."
            )

        if parsed.port is not None and not (
            1 <= parsed.port <= 65535
        ):
            raise ValueError("Invalid target port.")

    def send_request(self, parameter, value):
        self.rate_limiter.wait()

        try:
            response = requests.get(
                self.target_url,
                params={parameter: value},
                timeout=self.timeout,
                allow_redirects=False
            )

            return response

        except requests.RequestException as error:
            logger.warning(
                "Request failed for parameter %s: %s",
                parameter,
                error
            )

            return None

    def scan_parameter(self, parameter):
        findings = []
        logger.info(
            "Scanning parameter: %s",
            parameter
        )

        # Capture normal application behaviour.
        baseline = self.send_request(parameter, "1")
        if baseline is None:
            return findings

        signatures = get_error_signatures()

        # Error-based tests.
        for payload in get_error_payloads():
            response = self.send_request(
                parameter,
                payload
            )

            if response is None:
                continue

            errors = detect_sql_errors(
                response.text,
                signatures
            )

            if errors:

                logger.warning(
                    "Database error indicator detected "
                    "in parameter %s",
                    parameter
                )

                findings.append({
                    "parameter": parameter,
                    "detection_method": "Error-based",
                    "finding": "Possible SQL Injection",
                    "severity": "High",
                    "confidence": "Medium",
                    "evidence": errors,
                    "http_status": response.status_code,
                    "validation_status":
                        "Requires manual validation"
                })

        # Boolean-based tests.
        boolean_tests = get_boolean_payloads()

        true_response = self.send_request(
            parameter,
            boolean_tests[0]["value"]
        )

        false_response = self.send_request(
            parameter,
            boolean_tests[1]["value"]
        )

        if true_response and false_response:
            detected = detect_boolean_difference(
                true_response,
                false_response
            )

            if detected:
                findings.append({
                    "parameter": parameter,
                    "detection_method": "Boolean-based",
                    "finding": "Possible SQL Injection",
                    "severity": "High",
                    "confidence": "Low",
                    "evidence":
                        "True and false test responses differ",
                    "http_status":
                        false_response.status_code,
                    "validation_status":
                        "Requires manual validation"
                })

        return findings

    def scan(self):
        logger.info("Starting SQL injection assessment")
        start_time = time.time()
        all_findings = []

        with ThreadPoolExecutor(
            max_workers=self.workers
        ) as executor:

            results = executor.map(
                self.scan_parameter,
                self.parameters
            )

            for result in results:
                all_findings.extend(result)

        duration = round(
            time.time() - start_time,
            2
        )

        logger.info(
            "Scan completed in %s seconds. Findings: %s",
            duration,
            len(all_findings)
        )

        return {
            "target": self.target_url,
            "scan_duration": duration,
            "total_parameters": len(self.parameters),
            "total_findings": len(all_findings),
            "findings": all_findings
        }