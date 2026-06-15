import json

import requests

from skiptrace.adapters import select_adapters
from skiptrace.adapters.dns import run_google_dns
from skiptrace.adapters.hibp import run_hibp
from skiptrace.adapters.pdl import run_pdl_ip, run_pdl_person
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
    assert [a.name for a in select_adapters(IdentifierType.PHONE)] == ["phoneinfoga", "pdl-person"]
    assert [a.name for a in select_adapters(IdentifierType.NAME)] == ["pdl-person"]
    assert [a.name for a in select_adapters(IdentifierType.IP)] == ["pdl-ip", "google-dns"]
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


def test_pdl_person_allowlists_and_caps_records():
    records = [
        {
            "full_name": "Example Person",
            "location_name": "Chicago, Illinois",
            "phone_numbers": ["+15551234567"],
            "emails": [{"address": "person@example.com"}],
            "profiles": [{"username": "example", "url": "https://example.com/example"}],
            "password": "must-not-appear",
        }
        for _ in range(7)
    ]
    result = run_pdl_person(
        "Example Person", "name", {"PDL_API_KEY": "secret"}, 10, Session([Response(200, {"data": records})])
    )
    assert result.status == Status.SUCCESS
    assert len(result.person_findings) == 5
    assert result.person_findings[0].emails == ("person@example.com",)
    assert "must-not-appear" not in result.raw_output


def test_pdl_ip_allowlists_network_metadata():
    result = run_pdl_ip(
        "8.8.8.8", "ip", {"PDL_API_KEY": "secret"}, 10,
        Session([Response(200, {
            "ip": "8.8.8.8", "hostname": "dns.google", "network": "8.8.8.0/24",
            "location": {"locality": "Mountain View", "region": "California", "country": "United States"},
            "company": {"name": "Google"}, "credential": "must-not-appear",
        })]),
    )
    assert result.status == Status.SUCCESS
    assert result.network_findings[0].organization == "Google"
    assert "must-not-appear" not in result.raw_output


def test_google_dns_domain_and_reverse_lookups():
    forward = run_google_dns(
        "example.com", "domain", {}, 10,
        Session([Response(200, {"Answer": [{"data": "93.184.216.34"}]}), Response(200, {})]),
    )
    reverse = run_google_dns(
        "8.8.8.8", "ip", {}, 10,
        Session([Response(200, {"Answer": [{"data": "dns.google."}]})]),
    )
    assert forward.network_findings[0].record_type == "A"
    assert reverse.network_findings[0].hostname == "dns.google"


def test_pdl_and_dns_error_paths():
    for runner, value, kind, env, response, text in [
        (run_pdl_person, "person@example.com", "email", {"PDL_API_KEY": "x"}, Response(401, {}), "API key"),
        (run_pdl_ip, "8.8.8.8", "ip", {"PDL_API_KEY": "x"}, Response(429, {}), "rate limit"),
        (run_google_dns, "8.8.8.8", "ip", {}, Response(503, {}), "unavailable"),
    ]:
        result = runner(value, kind, env, 10, Session([response]))
        assert result.status == Status.FAILED
        assert text in result.errors[0]
