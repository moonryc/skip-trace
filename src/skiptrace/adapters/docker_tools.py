import json
import re
from typing import List

from ..models import Adapter, Category, ExecutionKind, IdentifierType, PublicFinding

URL_RE = re.compile(r"https?://[^\s\]\)>,]+")


def parse_urls(source: str):
    def parser(output: str) -> List[PublicFinding]:
        findings = []
        for line in output.splitlines():
            for url in URL_RE.findall(line):
                findings.append(PublicFinding(source=source, value=url, url=url))
        return findings
    return parser


def parse_subfinder(output: str) -> List[PublicFinding]:
    findings = []
    for line in output.splitlines():
        value = line.strip().lower()
        if value and " " not in value and "." in value:
            findings.append(PublicFinding(source="subfinder", value=value))
    return findings


def parse_phoneinfoga(output: str) -> List[PublicFinding]:
    findings = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            value = str(item.get("value") or item.get("result") or item.get("url") or "")
            if value:
                findings.append(PublicFinding("phoneinfoga", value, str(item.get("url") or ""), details="metadata"))
    return findings


SHERLOCK = Adapter(
    name="sherlock",
    execution_kind=ExecutionKind.DOCKER,
    category=Category.PUBLIC,
    supported_types={IdentifierType.USERNAME},
    image="sherlock/sherlock:0.16.0",
    command_builder=lambda value, timeout: [value, "--print-found", "--no-color", "--timeout", str(min(timeout, 60))],
    parser=parse_urls("sherlock"),
)

MAIGRET = Adapter(
    name="maigret",
    execution_kind=ExecutionKind.DOCKER,
    category=Category.PUBLIC,
    supported_types={IdentifierType.USERNAME},
    image="soxoj/maigret:latest",
    command_builder=lambda value, timeout: [
        value, "--no-progressbar", "--no-color", "--no-recursion", "--no-autoupdate", "--timeout", str(min(timeout, 60))
    ],
    parser=parse_urls("maigret"),
    read_only=False,
    tmpfs={"/tmp": "rw,noexec,nosuid,size=64m"},
)

PHONEINFOGA = Adapter(
    name="phoneinfoga",
    execution_kind=ExecutionKind.DOCKER,
    category=Category.PUBLIC,
    supported_types={IdentifierType.PHONE},
    image="sundowndev/phoneinfoga:latest",
    command_builder=lambda value, timeout: ["scan", "-n", value, "--output", "json"],
    parser=parse_phoneinfoga,
)

SUBFINDER = Adapter(
    name="subfinder",
    execution_kind=ExecutionKind.DOCKER,
    category=Category.PUBLIC,
    supported_types={IdentifierType.DOMAIN},
    image="projectdiscovery/subfinder:latest",
    command_builder=lambda value, timeout: ["-d", value, "-silent", "-timeout", str(max(1, min(timeout, 60)))],
    parser=parse_subfinder,
    tmpfs={"/root/.config/subfinder": "rw,noexec,nosuid,size=16m", "/tmp": "rw,noexec,nosuid,size=32m"},
)
