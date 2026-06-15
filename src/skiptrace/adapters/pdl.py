import time
from typing import Any, Dict, Iterable, List

import requests

from ..models import AdapterResult, NetworkFinding, PersonFinding, Status

BASE_URL = "https://api.peopledatalabs.com/v5"
PERSON_FIELDS = "full_name,location_name,phone_numbers,emails,profiles"


class PDLError(RuntimeError):
    pass


def _request(session, path: str, api_key: str, timeout: int, params: Dict[str, str]):
    response = session.get(
        BASE_URL + path,
        headers={"X-Api-Key": api_key, "Accept": "application/json"},
        params=params,
        timeout=timeout,
    )
    if response.status_code == 404:
        return None
    if response.status_code in (401, 403):
        raise PDLError("People Data Labs rejected the API key or request")
    if response.status_code == 429:
        raise PDLError("People Data Labs rate limit exceeded")
    if response.status_code >= 500:
        raise PDLError("People Data Labs service unavailable")
    if response.status_code != 200:
        raise PDLError("People Data Labs returned HTTP {}".format(response.status_code))
    try:
        return response.json()
    except ValueError as exc:
        raise PDLError("People Data Labs returned malformed JSON") from exc


def _strings(values: Any, keys: Iterable[str] = ()) -> List[str]:
    results = []
    for value in values or ():
        if isinstance(value, str):
            candidate = value
        elif isinstance(value, dict):
            candidate = next((str(value.get(key) or "") for key in keys if value.get(key)), "")
        else:
            candidate = ""
        if candidate and candidate not in results:
            results.append(candidate)
    return results


def _person_finding(item: Dict[str, Any]) -> PersonFinding:
    profiles = _strings(item.get("profiles"), ("url",))
    usernames = _strings(item.get("profiles"), ("username",))
    phones = _strings(item.get("phone_numbers"), ("number",))
    emails = _strings(item.get("emails"), ("address",))
    return PersonFinding(
        source="People Data Labs",
        name=str(item.get("full_name") or ""),
        location=str(item.get("location_name") or ""),
        phones=tuple(phones),
        emails=tuple(emails),
        usernames=tuple(usernames),
        profiles=tuple(profiles),
        details="allowlisted person metadata",
    )


def _person_params(value: str, identifier_type: str):
    if identifier_type == "name":
        escaped = value.replace("'", "''")
        return "/person/search", {"sql": "SELECT * FROM person WHERE full_name = '{}'".format(escaped),
                                  "size": "5", "pretty": "false", "dataset": "all",
                                  "titlecase": "false", "fields": PERSON_FIELDS}
    if identifier_type == "address":
        escaped = value.replace("'", "''")
        return "/person/search", {"sql": "SELECT * FROM person WHERE location_name = '{}'".format(escaped),
                                  "size": "5", "pretty": "false", "dataset": "all",
                                  "titlecase": "false", "fields": PERSON_FIELDS}
    parameter = {"email": "email", "phone": "phone", "username": "profile"}[identifier_type]
    return "/person/enrich", {parameter: value, "pretty": "false", "titlecase": "false"}


def run_pdl_person(value: str, identifier_type: str, env: Dict[str, str], timeout: int, session=None) -> AdapterResult:
    started = time.monotonic()
    result = AdapterResult(adapter="pdl-person", status=Status.SUCCESS)
    session = session or requests.Session()
    try:
        path, params = _person_params(value, identifier_type)
        payload = _request(session, path, env["PDL_API_KEY"], timeout, params)
        if payload is None:
            records = []
        elif path.endswith("/search"):
            records = payload.get("data", []) if isinstance(payload, dict) else []
        else:
            records = [payload] if isinstance(payload, dict) else []
        if not isinstance(records, list):
            raise PDLError("People Data Labs person response had an unexpected shape")
        result.person_findings = [_person_finding(item) for item in records[:5] if isinstance(item, dict)]
        result.raw_output = "People Data Labs person metadata: {} allowlisted records".format(
            len(result.person_findings)
        )
    except (PDLError, requests.RequestException) as exc:
        result.status = Status.FAILED
        result.errors.append(str(exc))
    except Exception as exc:
        result.status = Status.ERROR
        result.errors.append("Unexpected People Data Labs error: {}".format(exc))
    result.duration = time.monotonic() - started
    return result


def run_pdl_ip(value: str, identifier_type: str, env: Dict[str, str], timeout: int, session=None) -> AdapterResult:
    started = time.monotonic()
    result = AdapterResult(adapter="pdl-ip", status=Status.SUCCESS)
    session = session or requests.Session()
    try:
        payload = _request(session, "/ip/enrich", env["PDL_API_KEY"], timeout, {"ip": value, "pretty": "false"})
        if payload is not None and not isinstance(payload, dict):
            raise PDLError("People Data Labs IP response had an unexpected shape")
        if payload:
            location = payload.get("location") if isinstance(payload.get("location"), dict) else {}
            company = payload.get("company") if isinstance(payload.get("company"), dict) else {}
            asn = payload.get("asn") if isinstance(payload.get("asn"), dict) else {}
            result.network_findings.append(NetworkFinding(
                source="People Data Labs",
                ip=str(payload.get("ip") or value),
                hostname=str(payload.get("hostname") or ""),
                network=str(payload.get("network") or payload.get("cidr") or ""),
                location=", ".join(str(location.get(key)) for key in ("locality", "region", "country")
                                   if location.get(key)),
                organization=str(company.get("name") or asn.get("name") or ""),
                record_type="ip-enrichment",
            ))
        result.raw_output = "People Data Labs IP metadata: {} allowlisted records".format(
            len(result.network_findings)
        )
    except (PDLError, requests.RequestException) as exc:
        result.status = Status.FAILED
        result.errors.append(str(exc))
    except Exception as exc:
        result.status = Status.ERROR
        result.errors.append("Unexpected People Data Labs error: {}".format(exc))
    result.duration = time.monotonic() - started
    return result
