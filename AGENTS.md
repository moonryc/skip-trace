# Agent Guide

## Architecture

- `cli.py` owns Typer commands and process exit behavior.
- `adapters/` is the reviewed adapter registry and provider-specific parsing.
- `docker_runner.py` is the only place containers may be started.
- `orchestrator.py` flattens every query-adapter pair into one bounded pool and
  handles eligibility, missing credentials, failure isolation, and redaction.
- `reporting.py` normalizes findings and atomically creates one timestamped
  `0600` report per run.

## Safety Rules

- Require consent before any adapter execution.
- Never add arbitrary image configuration or user-supplied container commands.
- Never collect credentials, passwords, hashes, paste contents, raw breach
  records, HIBP domain aliases, or stealer-log email addresses.
- Keep provider API keys out of logs, errors, and reports.
- HTTP adapters may call only documented first-party APIs.

## Adapter Conventions

Adapters declare supported identifier types, required environment variables,
execution kind, category, and parsers. Docker adapters must use a reviewed
hard-coded image and the shared restricted runner. Missing credentials skip an
adapter without failing the search. Optional provider features become warnings
after a successful core lookup.

## Development And Testing

```bash
python -m pip install -e '.[dev]'
pytest
skiptrace tools list
```

Mock Docker and HTTP by default. Cover status paths, cleanup, parsing,
redaction, privacy boundaries, and report permissions. Real checks must be
opt-in, marked `integration`, and use harmless identifiers.
