from types import SimpleNamespace

from scanner.detector import (
    detect_sql_errors,
    detect_boolean_difference,
    calculate_confidence,
    classify_finding
)


def test_detect_mysql_error():

    response = "You have an error in your SQL syntax"

    signatures = ["sql syntax"]

    result = detect_sql_errors(
        response,
        signatures
    )

    assert "sql syntax" in result


def test_no_database_error():

    response = "Welcome to the application"

    signatures = ["sql syntax"]

    result = detect_sql_errors(
        response,
        signatures
    )

    assert result == []


def test_confidence_high():

    result = calculate_confidence(
        True,
        True
    )

    assert result == "High"


def test_confidence_medium():

    result = calculate_confidence(
        True,
        False
    )

    assert result == "Medium"


def test_classification():

    result = classify_finding(
        True,
        False
    )

    assert result["finding"] == "Possible SQL Injection"


def test_boolean_detection_true_and_false_responses():
    baseline = SimpleNamespace(
        text="<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>"
    )

    true_response = SimpleNamespace(
        text="<pre>ID: 1' AND '1'='1<br />First name: admin<br />Surname: admin</pre>"
    )

    false_response = SimpleNamespace(
        text="<div>No SQL result section</div>"
    )

    result = detect_boolean_difference(
        baseline,
        true_response,
        false_response
    )

    assert result is True


def test_boolean_detection_rejects_different_true_result():
    baseline = SimpleNamespace(
        text="<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>"
    )

    true_response = SimpleNamespace(
        text="<pre>ID: 2<br />First name: user<br />Surname: test</pre>"
    )

    false_response = SimpleNamespace(
        text="<div>No SQL result section</div>"
    )

    result = detect_boolean_difference(
        baseline,
        true_response,
        false_response
    )

    assert result is False


def test_boolean_detection_rejects_missing_baseline():
    baseline = SimpleNamespace(
        text="<div>No SQL result section</div>"
    )

    true_response = SimpleNamespace(
        text="<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>"
    )

    false_response = SimpleNamespace(
        text="<div>No SQL result section</div>"
    )

    result = detect_boolean_difference(
        baseline,
        true_response,
        false_response
    )

    assert result is False


def test_boolean_detection_rejects_matching_false_result():
    baseline = SimpleNamespace(
        text="<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>"
    )

    true_response = SimpleNamespace(
        text="<pre>ID: 1' AND '1'='1<br />First name: admin<br />Surname: admin</pre>"
    )

    false_response = SimpleNamespace(
        text="<pre>ID: 2<br />First name: admin<br />Surname: admin</pre>"
    )

    result = detect_boolean_difference(
        baseline,
        true_response,
        false_response
    )

    assert result is False
