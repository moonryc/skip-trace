import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List

from .models import (
    AdapterResult, BatchReport, BreachFinding, NetworkFinding, PersonFinding, PublicFinding, SearchReport, Status,
)


def report_path(output_dir: Path, started_at: datetime) -> Path:
    utc = started_at.astimezone(timezone.utc)
    return output_dir / (utc.strftime("%Y-%m-%dT%H-%M-%S.") + "{:06d}Z.md".format(utc.microsecond))


def write_report(report: BatchReport, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = report_path(output_dir, report.started_at)
    fd, temporary = tempfile.mkstemp(prefix=".skiptrace-", dir=str(output_dir), text=True)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(render_report(report))
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, path)
        os.unlink(temporary)
        os.chmod(path, 0o600)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return path


def _dedupe_public(results: Iterable[AdapterResult]) -> List[PublicFinding]:
    unique = {}
    for result in results:
        for finding in result.public_findings:
            unique[(finding.value.lower(), finding.url.lower())] = finding
    return list(unique.values())


def _dedupe_breach(results: Iterable[AdapterResult]) -> List[BreachFinding]:
    unique = {}
    for result in results:
        for finding in result.breach_findings:
            key = (finding.provider, finding.record_type, finding.title, finding.domain, finding.notes)
            unique[key] = finding
    return list(unique.values())


def _dedupe_person(results: Iterable[AdapterResult]) -> List[PersonFinding]:
    unique = {}
    for result in results:
        for finding in result.person_findings:
            key = (
                finding.source, finding.name.lower(), finding.location.lower(), tuple(finding.phones),
                tuple(finding.emails), tuple(finding.usernames), tuple(finding.profiles),
            )
            unique[key] = finding
    return list(unique.values())


def _dedupe_network(results: Iterable[AdapterResult]) -> List[NetworkFinding]:
    unique = {}
    for result in results:
        for finding in result.network_findings:
            key = (finding.source, finding.ip.lower(), finding.hostname.lower(), finding.record_type)
            unique[key] = finding
    return list(unique.values())


def render_report(report: BatchReport) -> str:
    all_results = [result for search in report.searches for result in search.results]
    public = _dedupe_public(all_results)
    breach = _dedupe_breach(all_results)
    person = _dedupe_person(all_results)
    network = _dedupe_network(all_results)
    run = [r for r in all_results if r.status != Status.SKIPPED_MISSING_ENV]
    successful = [r for r in all_results if r.status == Status.SUCCESS]
    skipped = [r for r in all_results if r.status == Status.SKIPPED_MISSING_ENV]
    lines = [
        "# Local Skiptrace Run Report",
        "",
        "- **Run started at:** {}".format(report.started_at.astimezone(timezone.utc).isoformat()),
        "- **Consent confirmed:** yes",
        "",
        "## Run Summary",
        "",
        _summary_table([
            ("Queries", len(report.searches)),
            ("Adapter jobs considered", len(all_results)),
            ("Adapter jobs run", len(run)),
            ("Successful adapter jobs", len(successful)),
            ("Missing-environment skips", len(skipped)),
            ("Unique public findings", len(public)),
            ("Unique person findings", len(person)),
            ("Unique network findings", len(network)),
            ("Unique breach exposure records", len(breach)),
        ]),
    ]
    for index, search in enumerate(report.searches, start=1):
        lines.extend(["", render_search(search, index).rstrip()])
    return "\n".join(lines) + "\n"


def render_search(report: SearchReport, index: int = 1) -> str:
    public = _dedupe_public(report.results)
    breach = _dedupe_breach(report.results)
    person = _dedupe_person(report.results)
    network = _dedupe_network(report.results)
    run = [r for r in report.results if r.status != Status.SKIPPED_MISSING_ENV]
    successful = [r for r in report.results if r.status == Status.SUCCESS]
    skipped = [r for r in report.results if r.status == Status.SKIPPED_MISSING_ENV]
    lines = [
        "## Search {}: {} `{}`".format(index, report.identifier_type.value.title(), _inline_code(report.value)),
        "",
        "- **Searched at:** {}".format(report.metadata.get("searched_at", "")),
        "- **Consent confirmed:** yes",
        "",
        "### Summary",
        "",
        _summary_table([
            ("Adapters considered", report.adapters_considered),
            ("Adapters run", len(run)),
            ("Successful adapters", len(successful)),
            ("Missing-environment skips", len(skipped)),
            ("Public findings", len(public)),
            ("Person findings", len(person)),
            ("Network findings", len(network)),
            ("Breach exposure records", len(breach)),
        ]),
        "",
        "### Public Source Findings",
        "",
    ]
    lines.append(_public_table(public) if public else "_None._")
    lines.extend(["", "### Person Findings", ""])
    lines.append(_person_table(person) if person else "_None._")
    lines.extend(["", "### Network Findings", ""])
    lines.append(_network_table(network) if network else "_None._")
    lines.extend(["", "### Breach Exposure", ""])
    lines.append(_breach_table(breach) if breach else "_None._")
    lines.extend(["", "### Adapter Statuses", "", _status_table(report.results)])
    lines.extend(["", "### Raw Adapter Output", ""])
    for result in report.results:
        lines.extend(_raw_output_block(result.adapter, result.raw_output))
    return "\n".join(lines) + "\n"


def _summary_table(rows):
    return _table(("Metric", "Count"), rows)


def _public_table(findings):
    return _table(
        ("Source", "Value", "URL", "Details"),
        [(f.source, f.value, f.url or "None", f.details or "None") for f in findings],
    )


def _breach_table(findings):
    return _table(
        ("Provider", "Type", "Title", "Domain", "Breach Date", "Added Date", "Affected Accounts",
         "Data Classes", "Flags", "Description", "Notes"),
        [
            (
                f.provider, f.record_type, f.title or "None", f.domain or "None", f.breach_date or "None",
                f.added_date or "None", f.affected_accounts if f.affected_accounts is not None else "None",
                ", ".join(f.data_classes) or "None", ", ".join(f.flags) or "None", f.description or "None",
                f.notes or "None",
            )
            for f in findings
        ],
    )


def _person_table(findings):
    return _table(
        ("Source", "Name", "Location", "Phones", "Emails", "Usernames", "Profiles", "Details"),
        [
            (
                f.source, f.name or "None", f.location or "None", ", ".join(f.phones) or "None",
                ", ".join(f.emails) or "None", ", ".join(f.usernames) or "None",
                ", ".join(f.profiles) or "None", f.details or "None",
            )
            for f in findings
        ],
    )


def _network_table(findings):
    return _table(
        ("Source", "IP", "Hostname", "Network", "Location", "Organization", "Record Type"),
        [
            (
                f.source, f.ip or "None", f.hostname or "None", f.network or "None", f.location or "None",
                f.organization or "None", f.record_type or "None",
            )
            for f in findings
        ],
    )


def _status_table(results):
    return _table(
        ("Adapter", "Status", "Exit Code", "Duration", "Missing Environment", "Errors", "Warnings"),
        [
            (
                result.adapter, result.status.value, result.exit_code if result.exit_code is not None else "None",
                "{:.3f}s".format(result.duration), ", ".join(result.missing_env) or "None",
                " | ".join(result.errors) or "None", " | ".join(result.warnings) or "None",
            )
            for result in results
        ],
    )


def _table(headers, rows):
    lines = [
        "| {} |".format(" | ".join(_table_cell(header) for header in headers)),
        "| {} |".format(" | ".join("---" for _ in headers)),
    ]
    lines.extend("| {} |".format(" | ".join(_table_cell(value) for value in row)) for row in rows)
    return "\n".join(lines)


def _table_cell(value):
    text = str(value)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\r\n", "<br>").replace("\n", "<br>").replace("\r", "<br>")


def _inline_code(value):
    return str(value).replace("`", "&#96;")


def _raw_output_block(adapter, output):
    content = output or "(none)"
    longest = 0
    current = 0
    for character in content:
        if character == "`":
            current += 1
            longest = max(longest, current)
        else:
            current = 0
    fence = "`" * max(3, longest + 1)
    return [
        "<details>",
        "<summary>{}</summary>".format(_html_text(adapter)),
        "",
        fence + "text",
        content,
        fence,
        "",
        "</details>",
        "",
    ]


def _html_text(value):
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
