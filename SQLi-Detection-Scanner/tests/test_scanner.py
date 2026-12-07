import pytest

from types import SimpleNamespace

from scanner.scanner import SQLiScanner


def test_scan_parameter_combines_both_detection_methods(monkeypatch):

    scanner = SQLiScanner(
        target_url="http://127.0.0.1:4280/vulnerabilities/sqli/",
        parameters=["id"],
        workers=1,
        delay=0,
        timeout=5
    )

    responses = {
        "1": SimpleNamespace(
            text="<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>",
            status_code=200
        ),
        "1'": SimpleNamespace(
            text="You have an error in your SQL syntax",
            status_code=200
        ),
        '1"': SimpleNamespace(
            text="Normal response",
            status_code=200
        ),
        "1''": SimpleNamespace(
            text="Normal response",
            status_code=200
        ),
        "1' AND '1'='1": SimpleNamespace(
            text="<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>",
            status_code=200
        ),
        "1' AND '1'='2": SimpleNamespace(
            text="<div>No SQL result section</div>",
            status_code=200
        )
    }

    def mock_send_request(parameter, value):
        return responses.get(value)

    monkeypatch.setattr(
        scanner,
        "send_request",
        mock_send_request
    )

    result = scanner.scan_parameter("id")

    assert result["status"] == "Completed"
    assert result["errors"] == []
    assert len(result["findings"]) == 1

    finding = result["findings"][0]

    assert finding["parameter"] == "id"
    assert finding["finding"] == "Possible SQL Injection"
    assert finding["detection_method"] == "Error-based, Boolean-based"
    assert finding["confidence"] == "High"
    assert finding["severity"] == "Requires review"
    assert finding["validation_status"] == "Requires manual validation"


def test_scan_parameter_error_based_only(monkeypatch):

    scanner = SQLiScanner(
        target_url="http://127.0.0.1:4280/vulnerabilities/sqli/",
        parameters=["id"],
        workers=1,
        delay=0,
        timeout=5
    )

    responses = {
        "1": SimpleNamespace(
            text="<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>",
            status_code=200
        ),
        "1'": SimpleNamespace(
            text="You have an error in your SQL syntax",
            status_code=200
        ),
        '1"': SimpleNamespace(
            text="Normal response",
            status_code=200
        ),
        "1''": SimpleNamespace(
            text="Normal response",
            status_code=200
        ),
        "1' AND '1'='1": SimpleNamespace(
            text="<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>",
            status_code=200
        ),
        "1' AND '1'='2": SimpleNamespace(
            text="<pre>ID: 2<br />First name: admin<br />Surname: admin</pre>",
            status_code=200
        )
    }

    def mock_send_request(parameter, value):
        return responses.get(value)

    monkeypatch.setattr(
        scanner,
        "send_request",
        mock_send_request
    )

    result = scanner.scan_parameter("id")

    assert result["status"] == "Completed"
    assert result["errors"] == []
    assert len(result["findings"]) == 1

    finding = result["findings"][0]

    assert finding["detection_method"] == "Error-based"
    assert finding["confidence"] == "Medium"


def test_scan_parameter_boolean_based_only(monkeypatch):

    scanner = SQLiScanner(
        target_url="http://127.0.0.1:4280/vulnerabilities/sqli/",
        parameters=["id"],
        workers=1,
        delay=0,
        timeout=5
    )

    responses = {
        "1": SimpleNamespace(
            text="<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>",
            status_code=200
        ),
        "1'": SimpleNamespace(
            text="Normal response",
            status_code=200
        ),
        '1"': SimpleNamespace(
            text="Normal response",
            status_code=200
        ),
        "1''": SimpleNamespace(
            text="Normal response",
            status_code=200
        ),
        "1' AND '1'='1": SimpleNamespace(
            text="<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>",
            status_code=200
        ),
        "1' AND '1'='2": SimpleNamespace(
            text="<div>No SQL result section</div>",
            status_code=200
        )
    }

    def mock_send_request(parameter, value):
        return responses.get(value)

    monkeypatch.setattr(
        scanner,
        "send_request",
        mock_send_request
    )

    result = scanner.scan_parameter("id")

    assert result["status"] == "Completed"
    assert result["errors"] == []
    assert len(result["findings"]) == 1

    finding = result["findings"][0]

    assert finding["detection_method"] == "Boolean-based"
    assert finding["confidence"] == "Medium"


def test_scan_parameter_no_indicators(monkeypatch):

    scanner = SQLiScanner(
        target_url="http://127.0.0.1:4280/vulnerabilities/sqli/",
        parameters=["id"],
        workers=1,
        delay=0,
        timeout=5
    )

    normal_response = SimpleNamespace(
        text="<html><body>Normal application response</body></html>",
        status_code=200
    )

    responses = {
        "1": normal_response,
        "1'": normal_response,
        '1"': normal_response,
        "1''": normal_response,
        "1' AND '1'='1": normal_response,
        "1' AND '1'='2": normal_response
    }

    def mock_send_request(parameter, value):
        return responses.get(value)

    monkeypatch.setattr(
        scanner,
        "send_request",
        mock_send_request
    )

    result = scanner.scan_parameter("id")

    assert result["parameter"] == "id"
    assert result["status"] == "Completed"
    assert result["errors"] == []
    assert result["findings"] == []

def test_scan_parameter_baseline_request_fails(monkeypatch):

    scanner = SQLiScanner(
        target_url="http://127.0.0.1:4280/vulnerabilities/sqli/",
        parameters=["id"],
        workers=1,
        delay=0,
        timeout=5
    )

    def mock_send_request(parameter, value):
        return None

    monkeypatch.setattr(
        scanner,
        "send_request",
        mock_send_request
    )

    result = scanner.scan_parameter("id")

    assert result["parameter"] == "id"
    assert result["status"] == "Failed"
    assert "Baseline request failed" in result["errors"]
    assert result["findings"] == []

def test_scan_parameter_error_payload_request_fails(monkeypatch):

    scanner = SQLiScanner(
        target_url="http://127.0.0.1:4280/vulnerabilities/sqli/",
        parameters=["id"],
        workers=1,
        delay=0,
        timeout=5
    )

    normal_response = SimpleNamespace(
        text="<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>",
        status_code=200
    )

    responses = {
        "1": normal_response,
        "1'": None,
        '1"': normal_response,
        "1''": normal_response,
        "1' AND '1'='1": normal_response,
        "1' AND '1'='2": SimpleNamespace(
            text="<div>No SQL result section</div>",
            status_code=200
        )
    }

    def mock_send_request(parameter, value):
        return responses.get(value)

    monkeypatch.setattr(
        scanner,
        "send_request",
        mock_send_request
    )

    result = scanner.scan_parameter("id")

    assert result["status"] == "Incomplete"
    assert result["errors"]
    assert len(result["findings"]) == 1

    finding = result["findings"][0]

    assert finding["detection_method"] == "Boolean-based"
    assert finding["confidence"] == "Medium"

def test_scan_parameter_boolean_true_request_fails(monkeypatch):

    scanner = SQLiScanner(
        target_url="http://127.0.0.1:4280/vulnerabilities/sqli/",
        parameters=["id"],
        workers=1,
        delay=0,
        timeout=5
    )

    normal_response = SimpleNamespace(
        text="<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>",
        status_code=200
    )

    responses = {
        "1": normal_response,
        "1'": normal_response,
        '1"': normal_response,
        "1''": normal_response,
        "1' AND '1'='1": None,
        "1' AND '1'='2": SimpleNamespace(
            text="<div>No SQL result section</div>",
            status_code=200
        )
    }

    def mock_send_request(parameter, value):
        return responses.get(value)

    monkeypatch.setattr(
        scanner,
        "send_request",
        mock_send_request
    )

    result = scanner.scan_parameter("id")

    assert result["parameter"] == "id"
    assert result["status"] == "Incomplete"
    assert result["errors"]
    assert result["findings"] == []


@pytest.mark.parametrize(
    "parameter_statuses, expected_status",
    [
        (["Completed", "Completed"], "Completed"),
        (["Completed", "Incomplete"], "Incomplete"),
        (["Completed", "Failed"], "Incomplete"),
        (["Failed", "Failed"], "Failed")
    ]
)
def test_scan_overall_status(
    monkeypatch,
    parameter_statuses,
    expected_status
):

    scanner = SQLiScanner(
        target_url="http://127.0.0.1:4280/vulnerabilities/sqli/",
        parameters=["id", "username"],
        workers=1,
        delay=0,
        timeout=5
    )

    # Prevent the test from making an actual login request
    monkeypatch.setattr(
        scanner,
        "authenticate",
        lambda: None
    )

    # Return controlled results for each parameter
    def mock_scan_parameter(parameter):

        index = scanner.parameters.index(parameter)
        status = parameter_statuses[index]

        return {
            "parameter": parameter,
            "status": status,
            "errors": ["Test error"] if status != "Completed" else [],
            "findings": []
        }

    monkeypatch.setattr(
        scanner,
        "scan_parameter",
        mock_scan_parameter
    )

    result = scanner.scan()

    assert result["scan_status"] == expected_status
    assert result["total_parameters"] == 2
    assert len(result["parameter_results"]) == 2


def test_scan_rejects_empty_parameter_list():

    scanner = SQLiScanner(
        target_url="http://127.0.0.1:4280/vulnerabilities/sqli/",
        parameters=[],
        workers=1,
        delay=0,
        timeout=5
    )

    with pytest.raises(
        ValueError,
        match="At least one parameter must be configured"
    ):
        scanner.scan()
