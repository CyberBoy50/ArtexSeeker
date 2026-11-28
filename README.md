# ArtexSeeker

**ArtexSeeker** is an autonomous penetration-testing platform CLI, written
in Python (standard library only, no dependencies to install).

Point it at a system you own (or have written permission to test) with an
explicit scope file, and it plans an engagement, runs safe evidence-based
checks through an egress governor, stores every finding with evidence in a
local SQLite database, and generates a report.

## ⚠️ Authorized use only

**Only test systems you own or have written permission to test.**
ArtexSeeker refuses to run without an explicit scope file listing the
authorised targets and ports, and without `--confirm-authorized` on every
run. Its checks are read-only (TCP connect, plain GET / OPTIONS). It sends
**no real exploit payloads, does no brute-force, and never modifies,
deletes, or exfiltrates data** on the target.

## Origin & license

ArtexSeeker is **100% original code**, written from scratch for this
project. It is **inspired by the public concept** of an autonomous
penetration-testing platform, as popularised by
[sresarehumantoo/ARTEX-CC](https://github.com/sresarehumantoo/ARTEX-CC) —
"Autonomous penetration testing platform for Claude Code. 65 MCP tools,
dual-graph architecture, multi-instance coordination, web UI, recording
proxy, and evidence capture." (License verified live 2026-11-28: GNU
Affero General Public License v3.0, AGPL-3.0.)

**ArtexSeeker is NOT a copy, port, or derivative of ARTEX-CC.** ARTEX-CC
is licensed under the GNU Affero General Public License v3.0 (AGPL-3.0),
which is copyleft, and written in Go/React — so no ARTEX-CC code, text, or
design was copied, ported, or adapted here. Only the general concept was
used as inspiration — a planner that splits a goal into ordered tasks,
workers that run real checks, a traffic proxy / egress governor, a
findings database, and report generation — and this tool was built
independently in Python from that concept. ArtexSeeker is released under
the **MIT License** (see `LICENSE`).

This is a **different implementation** from BaaRai/ARTEX (covered by
AutoSeeker) — ArtexSeeker is built from the ARTEX-CC concept as its own
distinct tool.

## How it works

```
scope file (authorised targets + ports)
        │
        ▼
  ┌──────────┐
  │  plan    │  goal → ordered task list
  │          │  recon → enumeration → vulnerability → validation → report
  └────┬─────┘
       ▼
  ┌──────────┐     ┌──────────────┐
  │  run     │────▶│  governor    │  only in-scope host:port allowed;
  │  workers │     │  (egress)    │  everything else blocked + logged
  └────┬─────┘     └──────────────┘
       ▼
  ┌──────────┐
  │ findings │  local SQLite database (findings, tasks, traffic log)
  │ database │
  └────┬─────┘
       ▼
  ┌──────────┐
  │  report  │  Markdown or JSON, evidence attached to every finding
  └──────────┘
```

### Goals

| Goal    | What it does |
|---------|--------------|
| `quick` | Fast smoke test: DNS, open ports, HTTP headers. |
| `web`   | Web app assessment: recon, HTTP/TLS/cookie/method checks. |
| `api`   | API assessment: recon, HTTP methods, headers, TLS, common API paths. |
| `full`  | Full assessment: everything above, plus validation re-checks that confirm each finding is reproducible before it is reported. |

### Checks (workers)

All safe, read-only, evidence-based:

- `dns_resolve` — resolves the target, records its addresses.
- `port_banner` — TCP-connects to each in-scope port, grabs any banner
  (a banner disclosing product/version is flagged low).
- `http_enumerate` — fetches `/`, records status, `Server` disclosure,
  and HTTPS→HTTP downgrade redirects.
- `http_headers` — checks HSTS, CSP, X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy, Permissions-Policy; flags a
  wildcard CSP.
- `cookie_flags` — checks `Set-Cookie` for Secure, HttpOnly, SameSite.
- `http_methods` — OPTIONS; flags TRACE and state-changing methods.
- `tls_certificate` — reads the TLS certificate: expiry, issuer, days
  remaining (expired / ≤30 days = high, ≤90 days = medium).
- `api_paths` — read-only GETs against a small list of common API paths
  (`/api`, `/api/v1`, `/api/health`, `/api/docs`, …); 200/401/403
  responses are recorded as discovered surface. No auth is attempted.

### Egress governor

Before any network access, the governor checks the destination against
the scope file. Out-of-scope hosts and ports are **blocked** — the check
is skipped, the block is recorded in the findings database and (with
`--governor-log`) in a JSONL audit log. Test a destination any time:

```bash
python3 artexseeker.py govern --scope scope.json --check example.com:443
# example.com:443 -> BLOCKED (scope: lab-01)
```

## Installation

Requires Python 3.10+. No dependencies — standard library only.

```bash
git clone https://github.com/CyberBoy50/ArtexSeeker.git
cd ArtexSeeker
python3 artexseeker.py --version
```

## Usage

### 1. Create a scope file

No run works without one. It lists exactly what you are authorised to
test, and it expires (default 30 days).

```bash
python3 artexseeker.py init-scope --host 127.0.0.1 --ports 80,443,8000 \
    --engagement lab-01 --out scope.json
```

Or write one by hand — see `examples/scope.example.json`:

```json
{
  "engagement": "lab-01",
  "owner": "Jahanzaib Yousaf",
  "purpose": "CEH lab -- authorised targets only",
  "expires": "2026-12-28",
  "targets": [
    {"host": "127.0.0.1", "ports": [80, 443, 8000], "note": "Kali lab VM"},
    {"host": "*.staging.example.com", "ports": [443], "note": "Staging, written permission on file"}
  ]
}
```

Hosts match exactly (case-insensitive) or with a `*.example.com`
wildcard for subdomains. Ports are explicit numbers, or ranges
(`{"from": 8000, "to": 8010}`).

### 2. Plan

```bash
python3 artexseeker.py plan --scope scope.json --target 127.0.0.1 --goal web
python3 artexseeker.py plan --scope scope.json --target 127.0.0.1 --goal full --out plan.json
```

### 3. Run

```bash
python3 artexseeker.py run --scope scope.json --target 127.0.0.1 \
    --goal web --db findings.db --confirm-authorized
```

`--confirm-authorized` confirms you own the targets or have written
permission to test them. The run stores findings, task results and the
traffic audit log in the SQLite database.

### 4. Report

```bash
python3 artexseeker.py report --db findings.db --engagement lab-01
python3 artexseeker.py report --db findings.db --engagement lab-01 \
    --format json --out report.json
python3 artexseeker.py status --db findings.db --engagement lab-01
```

### 5. Check the governor

```bash
python3 artexseeker.py govern --scope scope.json            # show policy
python3 artexseeker.py govern --scope scope.json --check 127.0.0.1:22
# 127.0.0.1:22 -> BLOCKED (scope: lab-01)
```

## Example (local lab)

```bash
# A throwaway lab web server on 127.0.0.1:18080
python3 -m http.server 18080 --bind 127.0.0.1 &

python3 artexseeker.py init-scope --host 127.0.0.1 --ports 18080 --out scope.json
python3 artexseeker.py run --scope scope.json --target 127.0.0.1 \
    --goal quick --db findings.db --confirm-authorized
python3 artexseeker.py report --db findings.db --engagement lab-01
```

## Files

| File | What it is |
|------|-----------|
| `artexseeker.py` | The whole tool: scope, governor, planner, workers, findings DB, reports, CLI. |
| `test_artexseeker.py` | 81 offline tests (mocked network, fixture responses). |
| `examples/scope.example.json` | Example scope file. |
| `LICENSE` | MIT License. |

## Tests

```bash
python3 -m unittest test_artexseeker -v
# Ran 81 tests -- OK
```

All tests run offline with mocked sockets/HTTP/TLS — no network access
and no live target needed.

## Limits (by design)

- No exploit payloads, no brute-force, no authenticated checks, no
  crawling beyond the listed paths — this is a safe-checks platform, not
  a full exploit framework.
- Scope is the only authority: a host or port not listed in the scope
  file is never touched, and the attempt is logged as blocked.
- Findings are evidence-based observations (headers, banners,
  certificates); severity is a starting point, not a verdict — confirm
  each finding (the `full` goal re-checks them) before acting on it.
