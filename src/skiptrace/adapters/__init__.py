from ..models import Adapter, Category, ExecutionKind, IdentifierType
from .dns import run_google_dns
from .docker_tools import MAIGRET, PHONEINFOGA, SHERLOCK, SUBFINDER
from .hibp import run_hibp
from .pdl import run_pdl_ip, run_pdl_person

HIBP = Adapter(
    name="hibp",
    execution_kind=ExecutionKind.HTTP,
    category=Category.BREACH,
    supported_types={IdentifierType.EMAIL, IdentifierType.DOMAIN},
    required_env=("HIBP_API_KEY",),
    http_runner=run_hibp,
)

PDL_PERSON = Adapter(
    name="pdl-person",
    execution_kind=ExecutionKind.HTTP,
    category=Category.PUBLIC,
    supported_types={
        IdentifierType.USERNAME, IdentifierType.PHONE, IdentifierType.EMAIL,
        IdentifierType.NAME, IdentifierType.ADDRESS,
    },
    required_env=("PDL_API_KEY",),
    http_runner=run_pdl_person,
)

PDL_IP = Adapter(
    name="pdl-ip",
    execution_kind=ExecutionKind.HTTP,
    category=Category.PUBLIC,
    supported_types={IdentifierType.IP},
    required_env=("PDL_API_KEY",),
    http_runner=run_pdl_ip,
)

GOOGLE_DNS = Adapter(
    name="google-dns",
    execution_kind=ExecutionKind.HTTP,
    category=Category.PUBLIC,
    supported_types={IdentifierType.DOMAIN, IdentifierType.IP},
    http_runner=run_google_dns,
)

ADAPTERS = {
    adapter.name: adapter
    for adapter in (SHERLOCK, MAIGRET, PHONEINFOGA, SUBFINDER, HIBP, PDL_PERSON, PDL_IP, GOOGLE_DNS)
}


def select_adapters(identifier_type: IdentifierType, requested=None):
    compatible = [adapter for adapter in ADAPTERS.values() if identifier_type in adapter.supported_types]
    if not requested:
        return compatible
    unknown = sorted(set(requested) - set(ADAPTERS))
    if unknown:
        raise ValueError("unknown tool(s): " + ", ".join(unknown))
    incompatible = sorted(name for name in requested if identifier_type not in ADAPTERS[name].supported_types)
    if incompatible:
        raise ValueError("incompatible tool(s): " + ", ".join(incompatible))
    requested_set = set(requested)
    return [adapter for adapter in compatible if adapter.name in requested_set]


def select_batch_adapters(identifier_type: IdentifierType, requested=None):
    if requested:
        unknown = sorted(set(requested) - set(ADAPTERS))
        if unknown:
            raise ValueError("unknown tool(s): " + ", ".join(unknown))
    requested_set = set(requested or ADAPTERS)
    return [
        adapter for adapter in ADAPTERS.values()
        if identifier_type in adapter.supported_types and adapter.name in requested_set
    ]
