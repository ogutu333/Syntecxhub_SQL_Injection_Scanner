
"""
Main HTTP scanning engine.

Restricted to explicitly authorised loopback targets.
Uses an authenticated DVWA session.
"""

import logging
import os
import re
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
        workers=1,
        delay=1.0,
        timeout=5
    ):

        self.target_url = target_url
        self.parameters = parameters
        self.workers = workers
        self.timeout = timeout

        self.rate_limiter = RateLimiter(delay)
        self.session = requests.Session()

        parsed = urlsplit(self.target_url)
        self.base_url = f"{parsed.scheme}://{parsed.netloc}"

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

    def authenticate(self):

        username = os.getenv("DVWA_USERNAME")
        password = os.getenv("DVWA_PASSWORD")

        if not username or not password:
            raise RuntimeError(
                "Set DVWA_USERNAME and DVWA_PASSWORD "
                "environment variables first."
            )

        login_url = f"{self.base_url}/login.php"

        logger.info("Connecting to DVWA login page")

        response = self.session.get(
            login_url,
            timeout=self.timeout
        )

        response.raise_for_status()

        token_match = re.search(
            r"""name=["']user_token["']\s+value=["']([^"']+)""",
            response.text
        )

        if not token_match:
            raise RuntimeError(
                "Could not locate DVWA CSRF login token."
            )

        token = token_match.group(1)

        login_data = {
            "username": username,
            "password": password,
            "Login": "Login",
            "user_token": token
        }

        login_response = self.session.post(
            login_url,
            data=login_data,
            timeout=self.timeout
        )

        login_response.raise_for_status()

        if (
            "login.php" in login_response.url.lower()
            or "Login failed" in login_response.text
        ):
            raise RuntimeError(
                "DVWA authentication failed. "
                "Check your credentials."
            )

        logger.info("DVWA authentication successful")

        security_url = f"{self.base_url}/security.php"

        security_page = self.session.get(
            security_url,
            timeout=self.timeout
        )

        security_page.raise_for_status()

        security_token_match = re.search(
            r"""name=["']user_token["']\s+value=["']([^"']+)""",
            security_page.text
        )

        if not security_token_match:
            raise RuntimeError(
                "Could not locate DVWA security settings CSRF token."
            )

        security_token = security_token_match.group(1)

        security_response = self.session.post(
            security_url,
            data={
                "security": "low",
                "seclev_submit": "Submit",
                "user_token": security_token
            },
            timeout=self.timeout
        )

        security_response.raise_for_status()

        level_match = re.search(
            r"Security level is currently:\s*<em>(\w+)</em>",
            security_response.text,
            re.IGNORECASE
        )

        if not level_match or level_match.group(1).lower() != "low":
            raise RuntimeError(
                "Could not set DVWA security level to Low. "
                "Check the security settings."
            )

        logger.info("DVWA security level verified: Low")

    def send_request(self, parameter, value):

        self.rate_limiter.wait()

        try:

            response = self.session.get(
                self.target_url,
                params={
                    parameter: value,
                    "Submit": "Submit"
                },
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

        baseline = self.send_request(parameter, "1")

        if baseline is None:
            return findings

        signatures = get_error_signatures()

        for payload in get_error_payloads():

            response = self.send_request(
                parameter,
                payload
            )

            if response is None:
                continue

            baseline_errors = detect_sql_errors(
                baseline.text,
                signatures
            )

            tested_errors = detect_sql_errors(
                response.text,
                signatures
            )

            errors = [
                error for error in tested_errors
                if error not in baseline_errors
            ]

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
                    "severity": "Requires review",
                    "confidence": "Requires validation",
                    "evidence": errors,
                    "http_status": response.status_code,
                    "validation_status":
                        "Requires manual validation"
                })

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
                baseline,
                true_response,
                false_response
            )

            if detected:

                findings.append({
                    "parameter": parameter,
                    "detection_method": "Boolean-based",
                    "finding": "Possible SQL Injection",
                    "severity": "Requires review",
                    "confidence": "Requires validation",
                    "evidence": (
                        "Baseline and TRUE responses returned "
                        "matching SQL results, while the FALSE "
                        "response differed."
                    ),
                    "http_status":
                        false_response.status_code,
                    "validation_status":
                        "Requires manual validation"
                })

        return findings

    def scan(self):

        logger.info("Starting SQL injection assessment")

        self.authenticate()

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

