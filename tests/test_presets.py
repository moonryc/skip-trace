import json
from dataclasses import replace

import pytest
from typer.testing import CliRunner

from skiptrace.adapters import ADAPTERS
from skiptrace.cli import app
from skiptrace.models import AdapterResult, IdentifierType, Status
from skiptrace.presets import load_presets

runner = CliRunner()


def write_presets(path, presets):
    path.write_text(json.dumps(presets), encoding="utf-8")


def sample_preset(**overrides):
    preset = {
        "name": "exposure",
        "queryParams": {
            "usernames": [],
            "phoneNumbers": [],
            "emails": [" Test@Example.COM "],
            "domains": ["Example.COM."],
            "names": [" Example   Person "],
            "addresses": [" 123 Example St,  Chicago, IL "],
            "ipAddresses": ["8.8.8.8"],
        },
    }
    preset.update(overrides)
    return preset


def test_load_presets_normalizes_all_search_parameters(tmp_path):
    path = tmp_path / "presets.json"
    write_presets(path, [sample_preset()])

    preset = load_presets(path)[0]

    assert preset.name == "exposure"
    assert [(query.identifier_type, query.value) for query in preset.queries] == [
        (IdentifierType.EMAIL, "test@example.com"),
        (IdentifierType.DOMAIN, "example.com"),
        (IdentifierType.NAME, "Example Person"),
        (IdentifierType.ADDRESS, "123 Example St, Chicago, IL"),
        (IdentifierType.IP, "8.8.8.8"),
    ]


def test_presets_list_does_not_display_query_values(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write_presets(tmp_path / "presets.json", [sample_preset()])

    result = runner.invoke(app, ["presets", "list"])

    assert result.exit_code == 0
    assert "exposure" in result.stdout
    assert "test@example.com" not in result.stdout


def test_preset_run_requires_fresh_consent(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write_presets(tmp_path / "presets.json", [sample_preset()])

    result = runner.invoke(app, ["presets", "run", "exposure"])

    assert result.exit_code != 0
    assert "--confirm-consent is required" in result.stdout
    assert not (tmp_path / "preset-results").exists()


def test_preset_run_writes_one_batch_report(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HIBP_API_KEY", "")
    monkeypatch.setitem(
        ADAPTERS, "google-dns",
        replace(
            ADAPTERS["google-dns"],
            http_runner=lambda value, identifier_type, env, timeout, session: AdapterResult(
                "google-dns", Status.SUCCESS, raw_output="mocked DNS metadata"
            ),
        ),
    )
    monkeypatch.setenv("SKIPTRACE_OUTPUT_DIR", str(tmp_path / "preset-results"))
    write_presets(tmp_path / "presets.json", [sample_preset()])

    result = runner.invoke(app, ["presets", "run", "exposure", "--confirm-consent"])

    assert result.exit_code == 0
    reports = list((tmp_path / "preset-results").glob("*.md"))
    assert len(reports) == 1
    assert "| Queries | 5 |" in reports[0].read_text()


def test_interactive_can_select_preset_and_add_manual_queries(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HIBP_API_KEY", "")
    write_presets(tmp_path / "presets.json", [sample_preset()])

    result = runner.invoke(
        app,
        ["--output-dir", str(tmp_path / "results"), "--tool", "hibp"],
        input="preset\nexposure\nemail\ntest@example.com\ndone\ny\n",
    )

    assert result.exit_code == 0
    assert "Added 5 queries from preset exposure" in result.stdout
    assert "duplicate skipped" in result.stdout
    report = next((tmp_path / "results").glob("*.md"))
    assert "| Queries | 5 |" in report.read_text()


def test_interactive_preset_selection_reports_missing_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(app, input="preset\n")

    assert result.exit_code != 0
    assert "presets.json was not found" in result.stdout


@pytest.mark.parametrize(
    "contents,error",
    [
        ({}, "must contain a JSON array"),
        ([sample_preset(), sample_preset()], "duplicate preset name"),
        ([sample_preset(extra=True)], "unknown field"),
        ([sample_preset(queryParams={})], "at least one query parameter"),
        ([sample_preset(queryParams={"handles": ["example"]})], "unknown field"),
        ([sample_preset(queryParams={"emails": "test@example.com"})], "array of strings"),
        ([sample_preset(concurrency=2)], "unknown field"),
        ([sample_preset(tools=["hibp"])], "unknown field"),
    ],
)
def test_preset_validation_errors_are_reported(tmp_path, monkeypatch, contents, error):
    monkeypatch.chdir(tmp_path)
    write_presets(tmp_path / "presets.json", contents)

    result = runner.invoke(app, ["presets", "run", "exposure", "--confirm-consent"])

    assert result.exit_code != 0
    assert error in result.stdout
