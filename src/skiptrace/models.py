from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Sequence, Set


class IdentifierType(str, Enum):
    USERNAME = "username"
    PHONE = "phone"
    EMAIL = "email"
    DOMAIN = "domain"
    NAME = "name"
    ADDRESS = "address"
    IP = "ip"


class ExecutionKind(str, Enum):
    DOCKER = "docker"
    HTTP = "http"


class Category(str, Enum):
    PUBLIC = "public"
    BREACH = "breach"


class Status(str, Enum):
    SUCCESS = "success"
    FAILED = "failed"
    ERROR = "error"
    TIMEOUT = "timeout"
    SKIPPED_MISSING_ENV = "skipped_missing_env"


@dataclass(frozen=True)
class PublicFinding:
    source: str
    value: str
    url: str = ""
    details: str = ""


@dataclass(frozen=True)
class BreachFinding:
    provider: str
    record_type: str
    title: str = ""
    domain: str = ""
    breach_date: str = ""
    added_date: str = ""
    affected_accounts: Optional[int] = None
    data_classes: Sequence[str] = ()
    flags: Sequence[str] = ()
    description: str = ""
    notes: str = ""


@dataclass(frozen=True)
class PersonFinding:
    source: str
    name: str = ""
    location: str = ""
    phones: Sequence[str] = ()
    emails: Sequence[str] = ()
    usernames: Sequence[str] = ()
    profiles: Sequence[str] = ()
    details: str = ""


@dataclass(frozen=True)
class NetworkFinding:
    source: str
    ip: str = ""
    hostname: str = ""
    network: str = ""
    location: str = ""
    organization: str = ""
    record_type: str = ""


CommandBuilder = Callable[[str, int], List[str]]
Parser = Callable[[str], List[PublicFinding]]
HttpRunner = Callable[[str, str, Dict[str, str], int, Any], "AdapterResult"]


@dataclass(frozen=True)
class Adapter:
    name: str
    execution_kind: ExecutionKind
    category: Category
    supported_types: Set[IdentifierType]
    required_env: Sequence[str] = ()
    image: Optional[str] = None
    command_builder: Optional[CommandBuilder] = None
    parser: Optional[Parser] = None
    http_runner: Optional[HttpRunner] = None
    read_only: bool = True
    tmpfs: Dict[str, str] = field(default_factory=dict)


@dataclass
class AdapterResult:
    adapter: str
    status: Status
    duration: float = 0.0
    exit_code: Optional[int] = None
    missing_env: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    public_findings: List[PublicFinding] = field(default_factory=list)
    breach_findings: List[BreachFinding] = field(default_factory=list)
    person_findings: List[PersonFinding] = field(default_factory=list)
    network_findings: List[NetworkFinding] = field(default_factory=list)
    raw_output: str = ""


@dataclass
class SearchReport:
    identifier_type: IdentifierType
    value: str
    consent_confirmed: bool
    adapters_considered: int
    results: List[AdapterResult]
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SearchQuery:
    identifier_type: IdentifierType
    value: str


@dataclass
class BatchReport:
    started_at: datetime
    consent_confirmed: bool
    searches: List[SearchReport]
