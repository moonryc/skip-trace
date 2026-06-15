import json
from dataclasses import dataclass
from pathlib import Path
from typing import List

from .models import IdentifierType, SearchQuery
from .validation import normalize

PRESETS_PATH = Path("presets.json")
PRESET_KEYS = {"name", "queryParams"}
QUERY_PARAM_TYPES = {
    "usernames": IdentifierType.USERNAME,
    "phoneNumbers": IdentifierType.PHONE,
    "emails": IdentifierType.EMAIL,
    "domains": IdentifierType.DOMAIN,
    "names": IdentifierType.NAME,
    "addresses": IdentifierType.ADDRESS,
    "ipAddresses": IdentifierType.IP,
}


@dataclass(frozen=True)
class Preset:
    name: str
    queries: List[SearchQuery]


def load_presets(path: Path = PRESETS_PATH) -> List[Preset]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError("{} was not found".format(path)) from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("could not read {}: {}".format(path, exc)) from exc

    if not isinstance(data, list):
        raise ValueError("{} must contain a JSON array".format(path))

    presets = [_parse_preset(item, index) for index, item in enumerate(data)]
    names = [preset.name for preset in presets]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise ValueError("duplicate preset name(s): " + ", ".join(duplicates))
    return presets


def get_preset(name: str, path: Path = PRESETS_PATH) -> Preset:
    presets = load_presets(path)
    for preset in presets:
        if preset.name == name:
            return preset
    raise ValueError("unknown preset: {}".format(name))


def _parse_preset(value, index: int) -> Preset:
    location = "preset at index {}".format(index)
    if not isinstance(value, dict):
        raise ValueError("{} must be an object".format(location))
    _reject_unknown_keys(value, PRESET_KEYS, location)

    name = value.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("{} must have a non-empty string name".format(location))

    queries = _parse_query_params(value.get("queryParams"), name)
    if len(set((query.identifier_type, query.value) for query in queries)) != len(queries):
        raise ValueError("preset '{}' contains duplicate queries".format(name))

    return Preset(name=name, queries=queries)


def _parse_query_params(value, preset_name: str) -> List[SearchQuery]:
    location = "queryParams in preset '{}'".format(preset_name)
    if not isinstance(value, dict):
        raise ValueError("{} must be an object".format(location))
    _reject_unknown_keys(value, set(QUERY_PARAM_TYPES), location)

    queries = []
    for key, identifier_type in QUERY_PARAM_TYPES.items():
        raw_values = value.get(key, [])
        if not isinstance(raw_values, list) or any(not isinstance(item, str) for item in raw_values):
            raise ValueError("preset '{}' {} must be an array of strings".format(preset_name, key))
        for index, raw_value in enumerate(raw_values):
            try:
                normalized = normalize(identifier_type, raw_value)
            except ValueError as exc:
                raise ValueError("{} {} at index {} is invalid: {}".format(location, key, index, exc)) from exc
            queries.append(SearchQuery(identifier_type, normalized))
    if not queries:
        raise ValueError("preset '{}' must have at least one query parameter".format(preset_name))
    return queries


def _reject_unknown_keys(value, allowed, location: str) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ValueError("{} has unknown field(s): {}".format(location, ", ".join(unknown)))
