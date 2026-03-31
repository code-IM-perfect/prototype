# QPSS

QPSS is a FastAPI-based post-quantum cryptography scanner with a web UI, persistent scan history, and a deep-research workflow for recursive web asset discovery.

## What It Does

- Scans TLS, SSH, and related services for PQC readiness
- Generates SRS CBOM and CycloneDX outputs
- Stores scan history in SQLite
- Streams scan progress to the UI with SSE
- Runs deep research for subdomain enumeration and recursive web discovery

## Main Components

- [backend/main.py](backend/main.py): FastAPI app, routes, SSE, auth, scan orchestration
- [backend/scanner.py](backend/scanner.py): scan helpers and web-first deep-research scanning
- [backend/researcher.py](backend/researcher.py): deep-research mission worker
- [backend/db.py](backend/db.py): SQLAlchemy models and DB helpers
- [qpss.py](qpss.py): core scan pipeline
- `templates/`: Jinja templates for the dashboard, jobs, history, and research graph

## Running Locally

Install Python dependencies with `uv`:

```bash
uv sync
```

That will create or update the local virtual environment from [`pyproject.toml`](/home/rdksupe/qpss/pyproject.toml) and [`uv.lock`](/home/rdksupe/qpss/uv.lock).

If you change dependencies later, update the lock file with:

```bash
uv add <package>
```

or:

```bash
uv lock
```

Then start the app with:

```bash
./run_server.sh
```

That launches:

```bash
.venv/bin/uvicorn backend.main:app --host 0.0.0.0 --port 8000
```

Logs go to `app.log`.

If you want live reload during development:

```bash
uv run python backend/main.py
```

## Default Login

- Username: `admin`
- Password: `qpss2026`

Created automatically on first startup if no users exist.

## Core Workflows

### Standard Scan

- Start a scan from `/`
- Track running jobs on `/jobs`
- Open saved results from `/history`

### Deep Research

- Open `/research`
- Enter a root domain
- Choose recursion depth
- Optionally enable slow Nmap web-port enumeration
- Watch discovered nodes render in the graph in real time

By default deep research is web-first:

- scans discovered web targets directly
- does not run Nmap unless explicitly enabled

## Data Storage

SQLite database:

- `qpss.db`

Stored data includes:

- assets and latest scan state
- scan history
- CBOM-derived dependencies
- background scan jobs
- deep-research missions and graph nodes

## Important Docs

- [DETAILS.md](DETAILS.md): previous long-form project documentation
- [DIAGRAMS.md](DIAGRAMS.md): architecture and flow diagrams
- [DEEP_RESEARCH_REMEDIATION_PLAN.md](DEEP_RESEARCH_REMEDIATION_PLAN.md): deep-research repair notes

## Operational Notes

- The app relies on external tooling such as `nmap`, `openssl`, `testssl`, `subfinder`, and PQC scan binaries already present in the environment.
- Deep research can become slow on large domains, especially if Nmap web-port enumeration is enabled.
- `run_server.sh` force-kills existing backend processes before restarting.
