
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

        logger.info(
            "Scanning parameter: %s",
            parameter
        )

        baseline = self.send_request(parameter, "1")

        # Track failed requests separately from security findings
        failed_requests = []

        if baseline is None:
            logger.error(
                "Baseline request failed for parameter %s",
                parameter,
            )

            return {
                "parameter": parameter,
                "status": "Failed",
                "errors": ["Baseline request failed"],
                "findings": []
            }

        signatures = get_error_signatures()

        # Track whether each detection method finds an indicator.
        error_detected = False
        boolean_detected = False

        evidence = []
        error_status = None
        boolean_status = None

        # ---------------------------------
        # Error-based detection
        # ---------------------------------

        baseline_errors = detect_sql_errors(
            baseline.text,
            signatures
        )

        for payload in get_error_payloads():

            response = self.send_request(
                parameter,
                payload
            )

            if response is None:
                failed_requests.append(
                    f"Error-based test failed for payload: {payload}"
                )
                continue

            tested_errors = detect_sql_errors(
                response.text,
                signatures
            )

            new_errors = [
                error for error in tested_errors
                if error not in baseline_errors
            ]

            if new_errors:

                error_detected = True
                error_status = response.status_code

                evidence.extend([
                    f"Error-based indicator: {error}"
                    for error in new_errors
                ])

                logger.warning(
                    "Database error indicator detected "
                    "in parameter %s",
                    parameter
                )

        # -----------------------------------
        # Boolean-based detection
        # -----------------------------------

        boolean_tests = get_boolean_payloads()

        true_response = self.send_request(
            parameter,
            boolean_tests[0]["value"]
        )

        false_response = self.send_request(
            parameter,
            boolean_tests[1]["value"]
        )

        if true_response is None:
            failed_requests.append(
                "Boolean TRUE testrequest failed"
            )

        if false_response is None:
            failed_requests.append(
                "Boolean FALSE test request failed"
            )

        if true_response is not None and false_response is not None:

            boolean_detected = detect_boolean_difference(
                baseline,
                true_response,
                false_response
            )

            if boolean_detected:

               boolean_status = false_response.status_code

               evidence.append(
                  "Boolean-based indicator: Baseline and TRUE "
                  "responses returned matching SQL results, "
                  "while the FALSE response differed."
               )

               logger.warning(
                  "Boolean-based indicator detected "
                  "in parameter %s",
                  parameter
               )

        # -----------------------------------
        # Determine parameter scan status
        # -----------------------------------

        parameter_status = (
            "Incomplete" if failed_requests else "Completed"
        )

        if failed_requests:
            logger.warning(
                "Scan incomplete for parameter %s",
                parameter
            )

        
        # ---------------------------------
        # Combined Finding and confidence
        # ---------------------------------

        findings = []

        if error_detected or boolean_detected:

            classification = classify_finding(
                error_detected,
                boolean_detected
            )

            confidence = calculate_confidence(
                error_detected,
                boolean_detected
            )

            detection_methods = []

            if error_detected:
                detection_methods.append("Error-based")

            if boolean_detected:
                detection_methods.append("Boolean-based")

            http_status = (
                boolean_status
                if boolean_status is not None
                else error_status
            )

            finding = {
                "parameter": parameter,
                "detection_method": ", ".join(detection_methods),
                "finding": classification["finding"],
                "severity": classification["severity"],
                "confidence": confidence,
                "evidence": evidence,
                "http_status": http_status,
                "validation_status": classification["status"]
            }

            findings.append(finding)

        return {
            "parameter": parameter,
            "status": parameter_status,
            "errors": failed_requests,
            "findings": findings
        }

    def scan(self):

        # Reject scans without configured parameters
        if not self.parameters:
            raise ValueError(
                "At least one parameter must be configured for scanning."
            )

        logger.info("Starting SQL injection assessment")

        self.authenticate()

        start_time = time.time()

        all_findings = []
        parameter_results = []

        with ThreadPoolExecutor(
            max_workers=self.workers
        ) as executor:

            results = executor.map(
                self.scan_parameter,
                self.parameters
            )

            for result in results:
                # Collect individual parameter assessment details
                parameter_results.append({
                    "parameter": result["parameter"],
                    "status": result["status"],
                    "errors": result["errors"]
                })

                # Collect findings separately
                all_findings.extend(result["findings"])

        duration = round(
            time.time() - start_time,
            2
        )

        # Determine the overall scan status
        statuses = [
            result["status"]
            for result in parameter_results
        ]

        if all(status == "Failed" for status in statuses):
            scan_status = "Failed"

        elif any(status != "Completed" for status in statuses):
            scan_status = "Incomplete"

        else:
            scan_status = "Completed"

        logger.info(
            "Scan completed in %s seconds. Findings: %s",
            duration,
            len(all_findings)
        )

        return {
            "target": self.target_url,
            "scan_duration": duration,
            "scan_status": scan_status,
            "total_parameters": len(self.parameters),
            "total_findings": len(all_findings),
            "findings": all_findings,
            "parameter_results": parameter_results
        }

