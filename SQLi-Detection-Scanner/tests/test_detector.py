from scanner.detector import (
    detect_sql_errors,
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
