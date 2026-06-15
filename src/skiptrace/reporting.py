import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List

from .models import AdapterResult, BatchReport, BreachFinding, PublicFinding, SearchReport, Status


def report_path(output_dir: Path, started_at: datetime) -> Path:
    utc = started_at.astimezone(timezone.utc)
    return output_dir / (utc.strftime("%Y-%m-%dT%H-%M-%S.") + "{:06d}Z.log".format(utc.microsecond))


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


def render_report(report: BatchReport) -> str:
    all_results = [result for search in report.searches for result in search.results]
    public = _dedupe_public(all_results)
    breach = _dedupe_breach(all_results)
    run = [r for r in all_results if r.status != Status.SKIPPED_MISSING_ENV]
    successful = [r for r in all_results if r.status == Status.SUCCESS]
    skipped = [r for r in all_results if r.status == Status.SKIPPED_MISSING_ENV]
    lines = [
        "LOCAL SKIPTRACE RUN REPORT",
        "Run started at: {}".format(report.started_at.astimezone(timezone.utc).isoformat()),
        "Consent confirmation: yes",
        "",
        "RUN SUMMARY",
        "- Queries: {}".format(len(report.searches)),
        "- Adapter jobs considered: {}".format(len(all_results)),
        "- Adapter jobs run: {}".format(len(run)),
        "- Successful adapter jobs: {}".format(len(successful)),
        "- Missing-environment skips: {}".format(len(skipped)),
        "- Unique public finding count: {}".format(len(public)),
        "- Unique breach exposure record count: {}".format(len(breach)),
    ]
    for search in report.searches:
        lines.extend(["", "=" * 72, render_search(search).rstrip()])
    return "\n".join(lines) + "\n"


def render_search(report: SearchReport) -> str:
    public = _dedupe_public(report.results)
    breach = _dedupe_breach(report.results)
    run = [r for r in report.results if r.status != Status.SKIPPED_MISSING_ENV]
    successful = [r for r in report.results if r.status == Status.SUCCESS]
    skipped = [r for r in report.results if r.status == Status.SKIPPED_MISSING_ENV]
    lines = [
        "LOCAL SKIPTRACE REPORT",
        "Search type: {}".format(report.identifier_type.value),
        "Search value: {}".format(report.value),
        "Searched at: {}".format(report.metadata.get("searched_at", "")),
        "Consent confirmation: yes",
        "",
        "COLLECTIVE SUMMARY",
        "- Adapters considered: {}".format(report.adapters_considered),
        "- Adapters run: {}".format(len(run)),
        "- Successful adapters: {}".format(len(successful)),
        "- Missing-environment skips: {}".format(len(skipped)),
        "- Public finding count: {}".format(len(public)),
        "- Breach exposure record count: {}".format(len(breach)),
        "",
        "PUBLIC SOURCE FINDINGS",
    ]
    lines.extend(_public_lines(public) or ["- None"])
    lines.extend(["", "BREACH EXPOSURE"])
    lines.extend(_breach_lines(breach) or ["- None"])
    lines.extend(["", "TOOL STATUSES"])
    for result in report.results:
        lines.append("- {}: status={} exit_code={} duration={:.3f}s missing_env={} errors={} warnings={}".format(
            result.adapter, result.status.value, result.exit_code, result.duration,
            ",".join(result.missing_env) or "none", " | ".join(result.errors) or "none",
            " | ".join(result.warnings) or "none",
        ))
    lines.extend(["", "RAW TOOL OUTPUT"])
    for result in report.results:
        lines.extend(["--- {} ---".format(result.adapter), result.raw_output or "(none)"])
    return "\n".join(lines) + "\n"


def _public_lines(findings):
    return ["- source={} value={} url={} details={}".format(f.source, f.value, f.url or "none", f.details or "none") for f in findings]


def _breach_lines(findings):
    return [
        "- provider={} type={} title={} domain={} breach_date={} added_date={} affected_accounts={} data_classes={} flags={} description={} notes={}".format(
            f.provider, f.record_type, f.title or "none", f.domain or "none", f.breach_date or "none",
            f.added_date or "none", f.affected_accounts if f.affected_accounts is not None else "none",
            ",".join(f.data_classes) or "none", ",".join(f.flags) or "none", f.description or "none", f.notes or "none",
        ) for f in findings
    ]
