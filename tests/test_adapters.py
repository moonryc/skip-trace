import json

import requests

from skiptrace.adapters import select_adapters
from skiptrace.adapters.hibp import run_hibp
from skiptrace.models import IdentifierType, Status


class Response:
    def __init__(self, status, data=None, headers=None):
        self.status_code = status
        self.data = data
        self.headers = headers or {}

    def json(self):
        if self.data is MALFORMED:
            raise ValueError()
        return self.data


MALFORMED = object()


class Session:
    def __init__(self, responses):
        self.responses = list(responses)
        self.urls = []

    def get(self, url, **kwargs):
        self.urls.append(url)
        return self.responses.pop(0)


def test_adapter_eligibility_and_errors():
    assert [a.name for a in select_adapters(IdentifierType.PHONE)] == ["phoneinfoga"]
    try:
        select_adapters(IdentifierType.PHONE, ["sherlock"])
    except ValueError as exc:
        assert "incompatible" in str(exc)
    else:
        raise AssertionError("expected incompatible tool error")


def test_hibp_email_partial_success():
    session = Session([
        Response(200, [{"Name": "Adobe", "Title": "Adobe", "Description": "<b>Safe</b> metadata"}]),
        Response(200, [{"Source": "Pastebin", "Id": "safe-id", "Title": "notice", "Date": "2020-01-01"}]),
        Response(404, {}),
    ])
    result = run_hibp("test@example.com", "email", {"HIBP_API_KEY": "a" * 32}, 10, session)
    assert result.status == Status.SUCCESS
    assert result.breach_findings[0].description == "Safe metadata"
    assert result.breach_findings[1].record_type == "paste"
    assert "safe-id" in result.breach_findings[1].notes


def test_hibp_optional_feature_warning():
    session = Session([Response(404, {}), Response(403, {}), Response(404, {})])
    result = run_hibp("test@example.com", "email", {"HIBP_API_KEY": "a" * 32}, 10, session)
    assert result.status == Status.SUCCESS
    assert result.warnings


def test_hibp_domain_aggregates_and_discards_aliases():
    session = Session([
        Response(200, {"secret.alias": ["Adobe"], "other": ["Adobe", "Gawker"]}),
        Response(200, {"Name": "Adobe", "Title": "Adobe"}),
        Response(200, {"Name": "Gawker", "Title": "Gawker"}),
    ])
    result = run_hibp("example.com", "domain", {"HIBP_API_KEY": "a" * 32}, 10, session)
    assert result.status == Status.SUCCESS
    assert "secret.alias" not in result.raw_output
    assert "2 affected aliases" in result.breach_findings[0].notes


def test_hibp_error_paths():
    for response, text in [
        (Response(401, {}), "API key"),
        (Response(429, {}, {"retry-after": "2"}), "rate limit"),
        (Response(503, {}), "unavailable"),
        (Response(200, MALFORMED), "malformed"),
    ]:
        result = run_hibp("test@example.com", "email", {"HIBP_API_KEY": "a" * 32}, 10, Session([response]))
        assert result.status == Status.FAILED
        assert text in result.errors[0]
