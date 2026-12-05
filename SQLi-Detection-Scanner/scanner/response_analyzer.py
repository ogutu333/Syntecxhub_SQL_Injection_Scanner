
"""
HTTP response analysis utilities.
"""

import re


def extract_sql_result(response_text):
    """
    Extract returned database fields from a DVWA response.

    Ignore the displayed ID because it contains the submitted input, not necessarily the returned record.
    """

    match = re.search(
        r"<pre>(.*?)</pre>",
        response_text,
        re.DOTALL | re.IGNORECASE
    )

    if not match:
        return None

    result = re.sub(
        r"<br\s*/?>",
        "\n",
        match.group(1),
        flags=re.IGNORECASE
    )

    lines = [
        line.strip()
        for line in result.splitlines()
        if line.strip()
    ]

    # Ignore the ID line because it echoes the submitted input.
    database_fields = [
        line for line in lines
        if not line.lower().startswith("id:")
    ]

    if not database_fields:
        return None

    return "\n".join(database_fields)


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

