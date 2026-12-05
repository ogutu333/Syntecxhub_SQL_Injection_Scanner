"""
SQL injection detection logic.
"""

from scanner.response_analyzer import (
    find_error_signatures,
    compare_responses
)

def detect_sql_errors(response_text, signatures):
    return find_error_signatures(
        response_text,
        signatures
    )

def detect_boolean_difference(
    true_response,
    false_response
):

    differences = compare_responses(
        true_response,
        false_response
    )

    # A difference is only a detection indicator, not proof of SQL injection.

    return (
        differences["response_changed"]
        and differences["length_difference"] > 20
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
            "severity": "High",
            "status": "Requires manual validation"
        }

    return {
        "finding": "No SQL Injection indicator detected",
        "severity": "Informational",
        "status": "No indicator observed"
    }