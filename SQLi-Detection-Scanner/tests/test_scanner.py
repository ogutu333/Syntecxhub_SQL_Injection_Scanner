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

    findings = scanner.scan_parameter("id")

    assert len(findings) == 1

    finding = findings[0]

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

    findings = scanner.scan_parameter("id")

    assert len(findings) == 1

    finding = findings[0]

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

    findings = scanner.scan_parameter("id")

    assert len(findings) == 1

    finding = findings[0]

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

    findings = scanner.scan_parameter("id")

    assert findings == []
