"""
Controlled SQL injection test cases.
Only use against explicitly authorised local targets.
"""

ERROR_PAYLOADS = [
    "1'",
    '1"',
    "1''",
]

BOOLEAN_PAYLOADS = [
    {
        "name": "boolean_true",
        "value": "1' AND '1'='1"
    },
    {
        "name": "boolean_false",
        "value": "1' AND '1'='2"
    }
]

SQL_ERROR_SIGNATURES = [
    "sql syntax",
    "mysql_fetch",
    "mysql error",
    "sqlite error",
    "sqlite3::",
    "postgresql",
    "ora-",
    "sqlstate",
]

def get_error_payloads():
    """Return controlled error-based test inputs."""
    return ERROR_PAYLOADS

def get_boolean_payloads():
    """Return boolean-based test inputs."""
    return BOOLEAN_PAYLOADS

def get_error_signatures():
    """Return known database error indicators."""
    return SQL_ERROR_SIGNATURES
