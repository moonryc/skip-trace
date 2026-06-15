import ipaddress
import re
from email.utils import parseaddr

from .models import IdentifierType

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
E164_RE = re.compile(r"^\+[1-9]\d{7,14}$")
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def normalize(identifier_type: IdentifierType, value: str) -> str:
    value = value.strip()
    if identifier_type == IdentifierType.USERNAME:
        if not USERNAME_RE.fullmatch(value):
            raise ValueError("username must be 1-64 safe characters")
        return value
    if identifier_type == IdentifierType.PHONE:
        if not E164_RE.fullmatch(value):
            raise ValueError("phone number must use E.164 format, for example +15551234567")
        return value
    if identifier_type == IdentifierType.EMAIL:
        value = value.lower()
        if parseaddr(value)[1] != value or value.count("@") != 1:
            raise ValueError("invalid email address")
        local, domain = value.rsplit("@", 1)
        if not local or len(value) > 254:
            raise ValueError("invalid email address")
        _validate_domain(domain)
        return value
    if identifier_type == IdentifierType.DOMAIN:
        value = value.lower().rstrip(".")
        _validate_domain(value)
        return value
    if identifier_type == IdentifierType.NAME:
        return _normalize_text(value, "name", 2, 200)
    if identifier_type == IdentifierType.ADDRESS:
        return _normalize_text(value, "address", 5, 300)
    if identifier_type == IdentifierType.IP:
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError("invalid IP address") from exc
        if not address.is_global:
            raise ValueError("IP address must be globally routable")
        return address.compressed
    raise ValueError("unsupported identifier type")


def _validate_domain(value: str) -> None:
    if len(value) > 253 or "." not in value or any(not LABEL_RE.fullmatch(label) for label in value.split(".")):
        raise ValueError("invalid domain hostname")


def _normalize_text(value: str, label: str, minimum: int, maximum: int) -> str:
    if CONTROL_RE.search(value):
        raise ValueError("{} must be {}-{} printable characters".format(label, minimum, maximum))
    value = " ".join(value.split())
    if not minimum <= len(value) <= maximum:
        raise ValueError("{} must be {}-{} printable characters".format(label, minimum, maximum))
    return value
