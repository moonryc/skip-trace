import html
import re
import time
from collections import Counter
from typing import Dict, Iterable, List, Optional
from urllib.parse import quote

import requests

from ..models import AdapterResult, BreachFinding, Status

BASE_URL = "https://haveibeenpwned.com/api/v3"
TAG_RE = re.compile(r"<[^>]+>")


class HIBPError(RuntimeError):
    pass


def _clean_html(value: str) -> str:
    return " ".join(html.unescape(TAG_RE.sub(" ", value or "")).split())


def _finding(item: Dict, record_type: str = "breach", notes: str = "") -> BreachFinding:
    flags = [
        name for name, key in (
            ("verified", "IsVerified"), ("fabricated", "IsFabricated"), ("sensitive", "IsSensitive"),
            ("retired", "IsRetired"), ("spam-list", "IsSpamList"), ("malware", "IsMalware"),
            ("stealer-log", "IsStealerLog"),
        ) if item.get(key)
    ]
    return BreachFinding(
        provider="Have I Been Pwned",
        record_type=record_type,
        title=str(item.get("Title") or item.get("Name") or ""),
        domain=str(item.get("Domain") or ""),
        breach_date=str(item.get("BreachDate") or item.get("Date") or ""),
        added_date=str(item.get("AddedDate") or ""),
        affected_accounts=item.get("PwnCount"),
        data_classes=tuple(item.get("DataClasses") or ()),
        flags=tuple(flags),
        description=_clean_html(str(item.get("Description") or "")),
        notes=notes,
    )


def _paste_finding(item: Dict) -> BreachFinding:
    return BreachFinding(
        provider="Have I Been Pwned",
        record_type="paste",
        title=str(item.get("Title") or item.get("Source") or ""),
        breach_date=str(item.get("Date") or ""),
        notes="source={} id={} email_count={}".format(
            item.get("Source") or "unknown", item.get("Id") or "unknown", item.get("EmailCount") or "unknown"
        ),
    )


class HIBPClient:
    def __init__(self, api_key: str, user_agent: str, timeout: int, session=None):
        self.timeout = timeout
        self.session = session or requests.Session()
        self.headers = {"hibp-api-key": api_key, "user-agent": user_agent}

    def get(self, path: str, optional: bool = False):
        response = self.session.get(BASE_URL + path, headers=self.headers, timeout=self.timeout)
        if response.status_code == 404:
            return None
        if response.status_code == 401:
            raise HIBPError("HIBP rejected the API key")
        if response.status_code == 403:
            message = "HIBP feature unavailable or domain is not verified"
            if optional:
                raise PermissionError(message)
            raise HIBPError(message)
        if response.status_code == 429:
            raise HIBPError("HIBP rate limit exceeded; retry-after=" + response.headers.get("retry-after", "unknown"))
        if response.status_code >= 500:
            raise HIBPError("HIBP service unavailable")
        if response.status_code != 200:
            raise HIBPError("HIBP returned HTTP {}".format(response.status_code))
        try:
            return response.json()
        except ValueError as exc:
            raise HIBPError("HIBP returned malformed JSON") from exc


def run_hibp(value: str, identifier_type: str, env: Dict[str, str], timeout: int, session=None) -> AdapterResult:
    started = time.monotonic()
    result = AdapterResult(adapter="hibp", status=Status.SUCCESS)
    client = HIBPClient(env["HIBP_API_KEY"], env.get("HIBP_USER_AGENT", "local-skiptrace"), timeout, session)
    try:
        if identifier_type == "email":
            _email_search(client, value, result)
        else:
            _domain_search(client, value, result)
    except (HIBPError, requests.RequestException) as exc:
        result.status = Status.FAILED
        result.errors.append(str(exc))
    except Exception as exc:
        result.status = Status.ERROR
        result.errors.append("Unexpected HIBP error: {}".format(exc))
    result.duration = time.monotonic() - started
    return result


def _email_search(client: HIBPClient, email: str, result: AdapterResult) -> None:
    encoded = quote(email, safe="")
    breaches = client.get("/breachedAccount/{}?truncateResponse=false".format(encoded)) or []
    if not isinstance(breaches, list):
        raise HIBPError("HIBP breach response had an unexpected shape")
    result.breach_findings.extend(_finding(item) for item in breaches if isinstance(item, dict))
    for path, record_type in (
        ("/pasteAccount/{}".format(encoded), "paste"),
        ("/stealerLogsByEmail/{}".format(encoded), "stealer-log-domain"),
    ):
        try:
            records = client.get(path, optional=True) or []
            if not isinstance(records, list):
                raise HIBPError("HIBP {} response had an unexpected shape".format(record_type))
            for item in records:
                if isinstance(item, dict):
                    result.breach_findings.append(_paste_finding(item) if record_type == "paste" else _finding(item, record_type))
                elif isinstance(item, str):
                    result.breach_findings.append(BreachFinding("Have I Been Pwned", record_type, domain=item))
        except PermissionError as exc:
            result.warnings.append("{}: {}".format(record_type, exc))
    result.raw_output = "HIBP email metadata: {} safe records".format(len(result.breach_findings))


def _domain_search(client: HIBPClient, domain: str, result: AdapterResult) -> None:
    aliases = client.get("/breachedDomain/{}".format(quote(domain, safe=""))) or {}
    if not isinstance(aliases, dict):
        raise HIBPError("HIBP domain response had an unexpected shape")
    counts: Counter = Counter()
    for breach_names in aliases.values():
        if isinstance(breach_names, list):
            counts.update(str(name) for name in breach_names)
    for name, count in counts.items():
        metadata = client.get("/breach/{}".format(quote(name, safe=""))) or {"Name": name}
        if not isinstance(metadata, dict):
            metadata = {"Name": name}
        result.breach_findings.append(_finding(metadata, notes="{} affected aliases (aggregate only)".format(count)))
    result.raw_output = "HIBP verified-domain aggregate: {} breach records across {} affected aliases".format(
        len(counts), len(aliases)
    )
