import pytest

from skiptrace.models import IdentifierType
from skiptrace.validation import normalize


@pytest.mark.parametrize("kind,value,expected", [
    (IdentifierType.USERNAME, "some.user", "some.user"),
    (IdentifierType.PHONE, "+15551234567", "+15551234567"),
    (IdentifierType.EMAIL, " Test@Example.COM ", "test@example.com"),
    (IdentifierType.DOMAIN, "Example.COM.", "example.com"),
])
def test_normalize(kind, value, expected):
    assert normalize(kind, value) == expected


@pytest.mark.parametrize("kind,value", [
    (IdentifierType.USERNAME, "../unsafe"),
    (IdentifierType.PHONE, "5551234567"),
    (IdentifierType.EMAIL, "not-an-email"),
    (IdentifierType.DOMAIN, "localhost"),
])
def test_reject_invalid(kind, value):
    with pytest.raises(ValueError):
        normalize(kind, value)
