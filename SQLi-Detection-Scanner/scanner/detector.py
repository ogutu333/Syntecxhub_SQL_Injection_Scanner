
"""
SQL injection detection logic.
"""

from scanner.response_analyzer import (
    find_error_signatures,
    compare_responses,
    extract_sql_result
)


def detect_sql_errors(response_text, signatures):
    return find_error_signatures(
        response_text,
        signatures
    )


def detect_boolean_difference(
    baseline_response,
    true_response,
    false_response
):
    """
    Detect a boolean-based response difference.

    The baseline and TRUE test should return matching SQL
    results, while the FALSE test should return a different
    result or no result section.
    """

    baseline_result = extract_sql_result(
        baseline_response.text
    )

    true_result = extract_sql_result(
        true_response.text
    )

    false_result = extract_sql_result(
        false_response.text
    )

    if baseline_result is None or true_result is None:
        return False

    return (
        baseline_result == true_result
        and false_result != baseline_result
    )


def calculate_confidence(error_detected, boolean_detected):
    if error_detected and boolean_detected:
        return "High"

    if error_detected or boolean_detected:
        return "Medium"

    return "Low"


def classify_finding(error_detected, boolean_detected):

    if error_detected or boolean_detected:

        return {
            "finding": "Possible SQL Injection",
            "severity": "Requires review",
            "status": "Requires manual validation"
        }

    return {
        "finding": "No SQL Injection indicator detected",
        "severity": "Informational",
        "status": "No indicator observed"
    }

