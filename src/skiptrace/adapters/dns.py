import ipaddress
import time
from typing import Dict

import requests

from ..models import AdapterResult, NetworkFinding, Status

BASE_URL = "https://dns.google/resolve"


class DNSError(RuntimeError):
    pass


def _reverse_name(value: str) -> str:
    return ipaddress.ip_address(value).reverse_pointer


def _query(session, name: str, record_type: str, timeout: int):
    response = session.get(
        BASE_URL,
        params={"name": name, "type": record_type, "do": "true"},
        headers={"Accept": "application/dns-json"},
        timeout=timeout,
    )
    if response.status_code == 429:
        raise DNSError("Google Public DNS rate limit exceeded")
    if response.status_code >= 500:
        raise DNSError("Google Public DNS service unavailable")
    if response.status_code != 200:
        raise DNSError("Google Public DNS returned HTTP {}".format(response.status_code))
    try:
        payload = response.json()
    except ValueError as exc:
        raise DNSError("Google Public DNS returned malformed JSON") from exc
    if not isinstance(payload, dict):
        raise DNSError("Google Public DNS response had an unexpected shape")
    return payload.get("Answer") or []


def run_google_dns(value: str, identifier_type: str, env: Dict[str, str], timeout: int, session=None) -> AdapterResult:
    started = time.monotonic()
    result = AdapterResult(adapter="google-dns", status=Status.SUCCESS)
    session = session or requests.Session()
    try:
        if identifier_type == "ip":
            for answer in _query(session, _reverse_name(value), "PTR", timeout):
                if isinstance(answer, dict) and answer.get("data"):
                    result.network_findings.append(NetworkFinding(
                        source="Google Public DNS", ip=value, hostname=str(answer["data"]).rstrip("."),
                        record_type="PTR",
                    ))
        else:
            for record_type in ("A", "AAAA"):
                for answer in _query(session, value, record_type, timeout):
                    if isinstance(answer, dict) and answer.get("data"):
                        result.network_findings.append(NetworkFinding(
                            source="Google Public DNS", ip=str(answer["data"]), hostname=value,
                            record_type=record_type,
                        ))
        result.raw_output = "Google Public DNS metadata: {} records".format(len(result.network_findings))
    except (DNSError, requests.RequestException) as exc:
        result.status = Status.FAILED
        result.errors.append(str(exc))
    except Exception as exc:
        result.status = Status.ERROR
        result.errors.append("Unexpected Google Public DNS error: {}".format(exc))
    result.duration = time.monotonic() - started
    return result
