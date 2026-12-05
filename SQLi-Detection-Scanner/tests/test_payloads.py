from scanner.payloads import (
    get_error_payloads,
    get_boolean_payloads,
    get_error_signatures
)


def test_error_payloads_exist():

    payloads = get_error_payloads()

    assert len(payloads) > 0


def test_boolean_payloads_exist():

    payloads = get_boolean_payloads()

    assert len(payloads) == 2


def test_boolean_payload_names():

    payloads = get_boolean_payloads()

    assert payloads[0]["name"] == "boolean_true"

    assert payloads[1]["name"] == "boolean_false"


def test_error_signatures_exist():

    signatures = get_error_signatures()

    assert "sql syntax" in signatures
