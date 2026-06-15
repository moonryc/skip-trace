import os
import re
import stat
from datetime import datetime, timezone

import pytest
from typer.testing import CliRunner

from skiptrace.cli import app
from skiptrace.models import (
    AdapterResult, BatchReport, BreachFinding, IdentifierType, NetworkFinding, PersonFinding, PublicFinding,
    SearchReport, Status,
)
from skiptrace.reporting import render_report, write_report

runner = CliRunner()


def sample_report():
    result = AdapterResult(
        "one", Status.SUCCESS,
        public_findings=[PublicFinding("one", "value"), PublicFinding("one", "value")],
        raw_output="safe",
    )
    search = SearchReport(IdentifierType.USERNAME, "user", True, 1, [result], {"searched_at": "now"})
    return BatchReport(datetime(2026, 6, 15, 14, 30, 52, 123456, tzinfo=timezone.utc), True, [search])


def test_report_permissions_dedup_and_overwrite(tmp_path):
    path = write_report(sample_report(), tmp_path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert path.name == "2026-06-15T14-30-52.123456Z.md"
    text = path.read_text()
    assert "| Unique public findings | 1 |" in text
    assert "# Local Skiptrace Run Report" in text
    assert "### Public Source Findings" in text
    assert "### Adapter Statuses" in text
    assert "### Breach Exposure\n\n_None._" in text
    assert "<details>" in text
    with pytest.raises(FileExistsError):
        write_report(sample_report(), tmp_path)


def test_cli_help_and_tools_list():
    assert runner.invoke(app, ["--help"]).exit_code == 0
    result = runner.invoke(app, ["tools", "list"])
    assert result.exit_code == 0
    assert "sherlock" in result.stdout and "hibp" in result.stdout


def test_cli_requires_consent():
    result = runner.invoke(app, ["search", "email", "test@example.com"])
    assert result.exit_code != 0


def test_email_without_key_writes_report(tmp_path, monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "")
    result = runner.invoke(app, [
        "search", "email", "test@example.com", "--confirm-consent", "--output-dir", str(tmp_path)
    ])
    assert result.exit_code == 0
    path = next(tmp_path.glob("*.md"))
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}\.\d{6}Z\.md", path.name)
    assert "skipped_missing_env" in path.read_text()


def test_interactive_batch_deduplicates_and_writes_one_report(tmp_path, monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "")
    result = runner.invoke(
        app,
        ["--output-dir", str(tmp_path), "--tool", "hibp"],
        input="email\ntest@example.com\nemail\nTEST@example.com\ndomain\nexample.com\ndone\ny\n",
    )
    assert result.exit_code == 0
    assert "duplicate skipped" in result.stdout
    reports = list(tmp_path.glob("*.md"))
    assert len(reports) == 1
    text = reports[0].read_text()
    assert "| Queries | 2 |" in text
    assert text.count("`test@example.com`") == 1
    assert text.count("`example.com`") == 1


def test_interactive_invalid_retry_empty_and_declined_consent(tmp_path, monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "")
    invalid_then_valid = runner.invoke(
        app, ["--output-dir", str(tmp_path), "--tool", "hibp"],
        input="email\nbad\nemail\ntest@example.com\ndone\nn\n",
    )
    assert invalid_then_valid.exit_code != 0
    assert "Invalid email" in invalid_then_valid.stdout
    assert "Consent declined" in invalid_then_valid.stdout
    assert not list(tmp_path.glob("*.md"))

    empty = runner.invoke(app, input="done\n")
    assert empty.exit_code != 0
    assert "No queries entered" in empty.stdout


def test_interactive_rejects_unknown_tool_before_prompt():
    result = runner.invoke(app, ["--tool", "unknown"])
    assert result.exit_code != 0
    assert "unknown tool(s): unknown" in result.stdout
    assert "Select input" not in result.stdout


def test_markdown_report_escapes_tables_and_raw_output_fences():
    result = AdapterResult(
        "one<script>", Status.SUCCESS,
        public_findings=[PublicFinding("one|two", "line one\nline two", details=r"a\b")],
        breach_findings=[BreachFinding("provider", "breach", description="left|right\nnext")],
        person_findings=[PersonFinding("provider", name="Person|Name", emails=("a@example.com",))],
        network_findings=[NetworkFinding("provider", ip="8.8.8.8", hostname="dns.google")],
        raw_output="before\n```\nafter",
    )
    search = SearchReport(IdentifierType.USERNAME, "user`name", True, 1, [result], {"searched_at": "now"})
    text = render_report(BatchReport(datetime.now(timezone.utc), True, [search]))

    assert "one\\|two" in text
    assert "line one<br>line two" in text
    assert r"a\\b" in text
    assert "left\\|right<br>next" in text
    assert "Person\\|Name" in text
    assert "dns.google" in text
    assert "one&lt;script&gt;" in text
    assert "`user&#96;name`" in text
    assert "<summary>one&lt;script&gt;</summary>" in text
    assert "````text\nbefore\n```\nafter\n````" in text
