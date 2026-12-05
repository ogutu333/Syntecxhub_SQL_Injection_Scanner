"""
HTTP response analysis utilities.
"""

def compare_responses(baseline, tested):
    return {
        "status_changed":
            baseline.status_code != tested.status_code,
        "length_difference":
            abs(len(baseline.text) - len(tested.text)),
        "response_changed":
            baseline.text != tested.text,
        "baseline_status":
            baseline.status_code,
        "tested_status":
            tested.status_code
    }

def find_error_signatures(response_text, signatures):
    detected = []
    response_text = response_text.lower()

    for signature in signatures:
        if signature.lower() in response_text:
            detected.append(signature)

    return detected