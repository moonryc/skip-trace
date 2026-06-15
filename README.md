# Local Skiptrace CLI

`skiptrace` is a consent-based local CLI that runs reviewed public OSINT tools in
restricted Docker containers and queries provider-sanctioned Have I Been Pwned
(HIBP) metadata. It never tests credentials, bypasses access controls, downloads
breach datasets, or records passwords, hashes, paste contents, raw breach
records, domain email aliases, or stealer-log email addresses.

## Install

Python 3.9+ and a running Docker engine are required.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
cp .env.example .env
```

Configure `HIBP_API_KEY` in `.env` using a key from
<https://haveibeenpwned.com/API/Key>. Without it, HIBP is safely marked
`skipped_missing_env`; the search still completes and writes a report. Endpoint
availability depends on the HIBP subscription. Domain searches only return HIBP
metadata for domains already verified in the HIBP dashboard.

## Commands

```bash
skiptrace
skiptrace search username USER --confirm-consent
skiptrace search phone +15551234567 --confirm-consent
skiptrace search email person@example.com --confirm-consent
skiptrace search domain example.com --confirm-consent
skiptrace search name "Example Person" --confirm-consent
skiptrace search address "123 Example St, Chicago, IL" --confirm-consent
skiptrace search ip 8.8.8.8 --confirm-consent
skiptrace presets list
skiptrace presets run work-check --confirm-consent
skiptrace tools list
skiptrace images pull
```

Running bare `skiptrace` starts an interactive query collector. Choose a query
type and enter a value, or choose `preset` and select a named preset from
`presets.json`. You can combine preset and manually entered queries before
selecting `done`. The CLI shows the complete deduplicated batch and asks for one
consent confirmation before running all compatible query-adapter jobs
concurrently.

Interactive options are `--concurrency`, `--timeout`, `--output-dir`, and
repeated `--tool`. The explicit `search` commands support the same options and
remain useful for automation. Every run requires explicit confirmation that the
operator has authorization and consent.

### Presets

Create a git-ignored `presets.json` file in the directory where you run
`skiptrace`. The file must be a JSON array, so it can contain multiple named
presets:

```json
[
  {
    "name": "work-check",
    "queryParams": {
      "usernames": ["example.user"],
      "phoneNumbers": ["+15551234567"],
      "emails": ["person@example.com"],
      "domains": ["example.com"]
    }
  }
]
```

Only `name` and `queryParams` are required. `queryParams` groups the supported
identifier types into the `usernames`, `phoneNumbers`, `emails`, `domains`,
`names`, `addresses`, and `ipAddresses` arrays, and at least one value is
required across them. Presets cannot store
execution settings, consent, or credentials. Preset runs use the normal
configured defaults and all compatible tools. Every `presets run` invocation
still requires `--confirm-consent`.

Set `PDL_API_KEY` to enable People Data Labs person and public-IP enrichment.
Each adapter declares its own required environment variables. An adapter with a
missing variable is recorded as `skipped_missing_env`; all other configured or
credential-free adapters continue running and the report is still written.

Each run writes one polished Markdown report named
`YYYY-MM-DDTHH-MM-SS.ffffffZ.md` containing all queries and results. Raw adapter
output is preserved in collapsible sections. Reports contain sensitive metadata,
are created atomically with owner-only `0600` permissions, and should be handled
accordingly.

Only hard-coded reviewed images can run. Containers drop all capabilities, use
`no-new-privileges`, have resource limits, receive no host mounts, and are
automatically removed. On ARM64, PhoneInfoga's image may require Docker's AMD64
emulation; configure that in Docker Desktop rather than changing the image.

## Development

```bash
pytest
python -m skiptrace.cli --help
```

Default tests mock Docker and HTTP. Tests marked `integration` are optional and
must use harmless identifiers.
