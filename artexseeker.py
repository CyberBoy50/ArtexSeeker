#!/usr/bin/env python3
"""ArtexSeeker -- an autonomous penetration-testing platform CLI (lab use).

100% ORIGINAL code, written from scratch in Python (standard library only).

Inspired by the *public concept* of ARTEX-CC
(https://github.com/sresarehumantoo/ARTEX-CC) -- "Autonomous penetration
testing platform for Claude Code. 65 MCP tools, dual-graph architecture,
multi-instance coordination, web UI, recording proxy, and evidence capture."
(verified live 2026-11-28: licensed under the GNU Affero General Public
License v3.0, AGPL-3.0).

ArtexSeeker is NOT a copy, port, or derivative of ARTEX-CC. ARTEX-CC is
licensed AGPL-3.0 (copyleft) and written in Go/React, so no ARTEX-CC code,
text, or design was copied, ported, or adapted here. Only the general
concept was used as inspiration -- an autonomous pentest platform in which
a planner splits a goal into ordered tasks, workers run real checks, an
egress governor confines all traffic to authorised scope, and findings are
stored with evidence and turned into a report -- and this tool was built
independently in Python from that concept. ArtexSeeker is released under
the MIT License (see LICENSE).

What it does
------------
Given a target you own or have written permission to test, and a scope
file that lists exactly what is authorised, ArtexSeeker:

* ``plan``   -- turns a target + goal into an ordered task list
  (recon -> enumeration -> vulnerability checks -> validation -> report);
* ``run``    -- workers execute safe, evidence-based checks: TCP port /
  banner checks, HTTP security-header checks, cookie-flag checks, TLS
  certificate checks, HTTP-method checks, redirect checks and DNS
  resolution. NO real exploit payloads, NO brute-force, NO data
  modification or exfiltration;
* ``govern`` -- an egress governor: only targets and ports listed in the
  scope file are reachable; every other destination is blocked and
  logged, and the block is recorded in the findings database;
* ``report`` -- a findings database (local SQLite) plus a generated
  report (Markdown or JSON) with evidence attached to every finding.

AUTHORIZED USE ONLY -- test only systems you own or have written
permission to test. ArtexSeeker refuses to run without an explicit scope
file and --confirm-authorized. All checks are read-only.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import http.client
import ipaddress
import json
import os
import socket
import sqlite3
import ssl
import sys
import urllib.parse
from dataclasses import dataclass, field

__version__ = "1.0.0"

AUTHORIZED_USE_NOTICE = (
    "AUTHORIZED USE ONLY -- test only systems you own or have written "
    "permission to test."
)

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}

DEFAULT_TIMEOUT = 5.0

# Security headers ArtexSeeker checks for on HTTP(S) responses.
EXPECTED_HEADERS = {
    "strict-transport-security": ("high", "Missing Strict-Transport-Security (HSTS) header",
                                  "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to HTTPS responses."),
    "content-security-policy": ("medium", "Missing Content-Security-Policy header",
                                "Add a Content-Security-Policy header that only allows trusted sources."),
    "x-frame-options": ("medium", "Missing X-Frame-Options header",
                        "Add `X-Frame-Options: DENY` (or SAMEORIGIN) to prevent clickjacking."),
    "x-content-type-options": ("low", "Missing X-Content-Type-Options header",
                               "Add `X-Content-Type-Options: nosniff`."),
    "referrer-policy": ("low", "Missing Referrer-Policy header",
                        "Add a Referrer-Policy header, e.g. `no-referrer` or `strict-origin-when-cross-origin`."),
    "permissions-policy": ("info", "Missing Permissions-Policy header",
                           "Add a Permissions-Policy header to disable unneeded browser features."),
}

# Ports the planner considers for the recon phase, filtered by scope.
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995,
                1723, 3306, 3389, 5432, 5900, 8000, 8080, 8443, 9000]


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class ArtexError(Exception):
    """Base error for ArtexSeeker."""


class ScopeError(ArtexError):
    """The scope file is missing, invalid, or does not authorise the target."""


class BlockedByGovernor(ArtexError):
    """The egress governor refused a destination (not in scope)."""


class AuthorizationError(ArtexError):
    """The user did not confirm authorisation for this run."""


# ---------------------------------------------------------------------------
# Scope file
# ---------------------------------------------------------------------------

@dataclass
class ScopeTarget:
    host: str
    ports: set = field(default_factory=set)
    note: str = ""

    def allows_port(self, port: int) -> bool:
        return int(port) in self.ports


def _expand_ports(raw) -> set:
    """Expand a ports value: list of ints and/or {"from": a, "to": b} ranges."""
    ports: set = set()
    if raw is None:
        return ports
    if isinstance(raw, int):
        ports.add(raw)
        return ports
    for item in raw:
        if isinstance(item, int):
            ports.add(item)
        elif isinstance(item, dict) and "from" in item and "to" in item:
            lo, hi = int(item["from"]), int(item["to"])
            if lo > hi or lo < 1 or hi > 65535:
                raise ScopeError(f"Invalid port range: {item!r}")
            ports.update(range(lo, hi + 1))
        else:
            raise ScopeError(f"Invalid port entry: {item!r}")
    for port in ports:
        if port < 1 or port > 65535:
            raise ScopeError(f"Port out of range: {port}")
    return ports


def _normalise_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def _host_matches(pattern: str, host: str) -> bool:
    """Match a scope host pattern against a host.

    Exact match (case-insensitive), or a ``*.example.com`` wildcard that
    matches any subdomain of example.com.
    """
    pattern = _normalise_host(pattern)
    host = _normalise_host(host)
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        return host.endswith(suffix) and len(host) > len(suffix)
    return False


@dataclass
class Scope:
    engagement: str
    owner: str
    purpose: str
    expires: str  # ISO date, e.g. "2026-12-31"; "" means no expiry set
    targets: list = field(default_factory=list)

    @classmethod
    def load(cls, path: str) -> "Scope":
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            raise ScopeError(f"Scope file not found: {path}")
        except json.JSONDecodeError as exc:
            raise ScopeError(f"Scope file is not valid JSON: {path}: {exc}")
        if not isinstance(data, dict):
            raise ScopeError("Scope file must contain a JSON object.")
        targets = []
        for entry in data.get("targets", []):
            if not isinstance(entry, dict) or "host" not in entry:
                raise ScopeError(f"Invalid target entry in scope file: {entry!r}")
            targets.append(ScopeTarget(
                host=_normalise_host(str(entry["host"])),
                ports=_expand_ports(entry.get("ports", [])),
                note=str(entry.get("note", "")),
            ))
        if not targets:
            raise ScopeError("Scope file lists no targets -- nothing is authorised.")
        return cls(
            engagement=str(data.get("engagement", "unnamed")),
            owner=str(data.get("owner", "")),
            purpose=str(data.get("purpose", "")),
            expires=str(data.get("expires", "")),
            targets=targets,
        )

    def match_target(self, host: str):
        for target in self.targets:
            if _host_matches(target.host, host):
                return target
        return None

    def allows(self, host: str, port: int) -> bool:
        target = self.match_target(host)
        return bool(target) and target.allows_port(port)

    def allowed_ports(self, host: str) -> list:
        target = self.match_target(host)
        return sorted(target.ports) if target else []

    def is_expired(self, today=None) -> bool:
        if not self.expires:
            return False
        today = today or _dt.date.today()
        try:
            expiry = _dt.date.fromisoformat(self.expires)
        except ValueError:
            raise ScopeError(f"Scope 'expires' is not an ISO date: {self.expires!r}")
        return today > expiry

    def require_valid(self, today=None) -> None:
        if self.is_expired(today):
            raise ScopeError(
                f"Scope file expired on {self.expires} -- renew the scope "
                "before running any checks."
            )


def build_scope_template(host: str, ports: list, out_path: str,
                         engagement: str = "lab-01") -> dict:
    """Write a starter scope file and return its contents as a dict."""
    expires = (_dt.date.today() + _dt.timedelta(days=30)).isoformat()
    data = {
        "engagement": engagement,
        "owner": "",
        "purpose": "Lab penetration test -- authorised targets only",
        "expires": expires,
        "targets": [{"host": host, "ports": sorted(set(int(p) for p in ports)),
                     "note": "Lab system I own / have written permission to test"}],
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")
    return data


# ---------------------------------------------------------------------------
# Egress governor
# ---------------------------------------------------------------------------

class Governor:
    """Allows traffic only to scope-listed hosts/ports; blocks and logs the rest.

    Every check -- allowed or blocked -- is recorded so an engagement has
    a complete audit trail of where traffic was attempted.
    """

    def __init__(self, scope: Scope, db=None, log_path: str | None = None):
        self.scope = scope
        self.db = db
        self.log_path = log_path
        self.decisions: list = []

    def check(self, host: str, port: int, purpose: str = "") -> bool:
        """Return True if host:port is in scope; log the decision either way."""
        allowed = self.scope.allows(host, port)
        record = {
            "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "host": host,
            "port": int(port),
            "allowed": allowed,
            "purpose": purpose,
        }
        self.decisions.append(record)
        if self.db is not None:
            self.db.log_traffic(record)
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
        return allowed

    def check_host(self, host: str, purpose: str = "") -> bool:
        """Return True if the host itself is listed in scope (any port).

        Used for name resolution, which is not traffic to a port.
        Logged with port 0.
        """
        allowed = self.scope.match_target(host) is not None
        record = {
            "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "host": host,
            "port": 0,
            "allowed": allowed,
            "purpose": purpose,
        }
        self.decisions.append(record)
        if self.db is not None:
            self.db.log_traffic(record)
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
        return allowed

    def require_host(self, host: str, purpose: str = "") -> None:
        if not self.check_host(host, purpose):
            raise BlockedByGovernor(
                f"BLOCKED by egress governor: {host} is not in the "
                f"authorised scope ({purpose or 'no purpose given'}). "
                "Add it to the scope file first -- or stop, this target "
                "is not authorised."
            )

    def require(self, host: str, port: int, purpose: str = "") -> None:
        """Raise BlockedByGovernor unless host:port is in scope."""
        if not self.check(host, port, purpose):
            raise BlockedByGovernor(
                f"BLOCKED by egress governor: {host}:{port} is not in the "
                f"authorised scope ({purpose or 'no purpose given'}). "
                "Add it to the scope file first -- or stop, this target "
                "is not authorised."
            )

    def blocked_attempts(self) -> list:
        return [d for d in self.decisions if not d["allowed"]]

    def allowed_attempts(self) -> list:
        return [d for d in self.decisions if d["allowed"]]


def parse_host_port(text: str):
    """Parse 'host:port' (host may be a name, IP, or [IPv6]:port)."""
    text = text.strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        rest = rest.lstrip(":")
        if not rest.isdigit():
            raise ArtexError(f"Cannot parse host:port: {text!r}")
        return host, int(rest)
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        if not port.isdigit():
            raise ArtexError(f"Cannot parse host:port: {text!r}")
        return host, int(port)
    # Bare host, or bare IPv6 without a port.
    try:
        ipaddress.ip_address(text)
        raise ArtexError(f"No port given for {text!r} -- use host:port.")
    except ValueError:
        pass
    raise ArtexError(f"Cannot parse host:port: {text!r} -- use host:port.")

# ---------------------------------------------------------------------------
# Findings, tasks and the planner
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    check_id: str
    target: str
    title: str
    severity: str  # critical | high | medium | low | info
    description: str
    evidence: str
    recommendation: str

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError(f"Unknown severity: {self.severity!r}")

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "target": self.target,
            "title": self.title,
            "severity": self.severity,
            "description": self.description,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
        }


@dataclass
class Task:
    task_id: str
    phase: str
    name: str
    description: str
    check: str  # worker key, e.g. "http_headers"
    target: str
    port: int | None = None
    params: dict = field(default_factory=dict)
    status: str = "pending"  # pending | done | blocked | failed | skipped
    result: str = ""

    def to_dict(self) -> dict:
        return {
            "task_id": self.task_id,
            "phase": self.phase,
            "name": self.name,
            "description": self.description,
            "check": self.check,
            "target": self.target,
            "port": self.port,
            "params": self.params,
            "status": self.status,
            "result": self.result,
        }


GOALS = ("quick", "web", "api", "full")

GOAL_DESCRIPTIONS = {
    "quick": "Fast smoke test: DNS, open ports, HTTP headers.",
    "web": "Web application assessment: recon, HTTP/TLS/cookie checks.",
    "api": "API assessment: recon, HTTP methods, headers, TLS checks.",
    "full": "Full assessment: recon, enumeration, vulnerability checks, "
            "validation and reporting.",
}

# Phase order -- the planner always emits tasks in this order.
PHASES = ("recon", "enumeration", "vulnerability", "validation", "report")


def _is_web_port(port: int) -> bool:
    return port in (80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443,
                    8888, 9000, 18080)


def _is_tls_port(port: int) -> bool:
    return port in (443, 8443)


def build_plan(target: str, goal: str, scope: Scope) -> list:
    """Turn a target + goal into an ordered task list.

    Only ports listed for this target in the scope file are planned;
    anything else is never even attempted (the governor would block it).
    """
    if goal not in GOALS:
        raise ArtexError(f"Unknown goal {goal!r} -- choose one of: {', '.join(GOALS)}")
    if scope.match_target(target) is None:
        raise ScopeError(f"Target {target!r} is not listed in the scope file.")
    allowed_ports = scope.allowed_ports(target)
    web_ports = [p for p in allowed_ports if _is_web_port(p)]
    tls_ports = [p for p in allowed_ports if _is_tls_port(p)]
    tasks: list = []
    n = [0]

    def add(phase, name, description, check, port=None, params=None):
        n[0] += 1
        tasks.append(Task(
            task_id=f"{phase[:4]}-{n[0]:02d}",
            phase=phase, name=name, description=description,
            check=check, target=target, port=port, params=params or {},
        ))

    # -- recon ---------------------------------------------------------------
    add("recon", "Resolve target",
        f"Resolve {target} to an IP address (DNS / local resolution).",
        "dns_resolve")
    for port in allowed_ports:
        add("recon", f"Probe port {port}",
            f"TCP-connect to {target}:{port} and grab any banner.",
            "port_banner", port=port)

    if goal == "quick":
        if web_ports:
            add("vulnerability", "Check HTTP security headers",
                f"Fetch http(s)://{target}:{web_ports[0]} and check security headers.",
                "http_headers", port=web_ports[0])
        add("report", "Generate report",
            "Write findings from this run into the findings database and report.",
            "generate_report")
        return tasks

    # -- enumeration ---------------------------------------------------------
    for port in web_ports:
        scheme = "https" if _is_tls_port(port) else "http"
        add("enumeration", f"Enumerate {scheme} service on port {port}",
            f"Fetch {scheme}://{target}:{port}/ and record status, server "
            "header, redirects and cookies.",
            "http_enumerate", port=port)
        add("enumeration", f"Check HTTP methods on port {port}",
            f"Send OPTIONS to {scheme}://{target}:{port}/ and note risky "
            "methods (TRACE, PUT, DELETE).",
            "http_methods", port=port)

    # -- vulnerability -------------------------------------------------------
    for port in web_ports:
        add("vulnerability", f"Check HTTP security headers on port {port}",
            "Check for HSTS, CSP, X-Frame-Options, X-Content-Type-Options, "
            "Referrer-Policy and Permissions-Policy.",
            "http_headers", port=port)
        add("vulnerability", f"Check cookie flags on port {port}",
            "Check Set-Cookie flags: Secure, HttpOnly, SameSite.",
            "cookie_flags", port=port)
    for port in tls_ports:
        add("vulnerability", f"Check TLS certificate on port {port}",
            "Read the TLS certificate: expiry, issuer, days remaining.",
            "tls_certificate", port=port)
    if goal in ("api", "full"):
        for port in web_ports:
            scheme = "https" if _is_tls_port(port) else "http"
            add("vulnerability", f"Probe common API paths on port {port}",
                f"Request a small list of common API paths on "
                f"{scheme}://{target}:{port} (read-only GET, no auth).",
                "api_paths", port=port)

    # -- validation ----------------------------------------------------------
    if goal == "full":
        for port in web_ports:
            add("validation", f"Re-verify headers on port {port}",
                "Repeat the header check to confirm each finding is "
                "reproducible before it is reported.",
                "http_headers", port=port, params={"validation_pass": True})
        for port in tls_ports:
            add("validation", f"Re-verify TLS on port {port}",
                "Repeat the TLS check to confirm certificate findings.",
                "tls_certificate", port=port, params={"validation_pass": True})

    # -- report --------------------------------------------------------------
    add("report", "Generate report",
        "Write findings from this run into the findings database and report.",
        "generate_report")
    return tasks


# ---------------------------------------------------------------------------
# Findings database (local SQLite)
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement TEXT NOT NULL,
    target TEXT NOT NULL,
    check_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement TEXT NOT NULL,
    task_id TEXT NOT NULL,
    phase TEXT NOT NULL,
    name TEXT NOT NULL,
    check_name TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    result TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS traffic_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement TEXT NOT NULL,
    ts TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    allowed INTEGER NOT NULL,
    purpose TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target);
"""


class FindingsDB:
    """Local SQLite store: findings, task runs and the traffic audit log."""

    def __init__(self, path: str, engagement: str = "lab-01"):
        self.path = path
        self.engagement = engagement
        self.conn = sqlite3.connect(path)
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    @staticmethod
    def _now() -> str:
        return _dt.datetime.now(_dt.timezone.utc).isoformat()

    def add_finding(self, finding: Finding) -> int:
        cur = self.conn.execute(
            "INSERT INTO findings (engagement, target, check_id, title, "
            "severity, description, evidence, recommendation, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (self.engagement, finding.target, finding.check_id, finding.title,
             finding.severity, finding.description, finding.evidence,
             finding.recommendation, self._now()),
        )
        self.conn.commit()
        return cur.lastrowid

    def list_findings(self, severity: str | None = None) -> list:
        if severity is not None:
            if severity not in SEVERITIES:
                raise ArtexError(f"Unknown severity: {severity!r}")
            rows = self.conn.execute(
                "SELECT target, check_id, title, severity, description, "
                "evidence, recommendation FROM findings "
                "WHERE engagement = ? AND severity = ? ORDER BY created_at",
                (self.engagement, severity),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT target, check_id, title, severity, description, "
                "evidence, recommendation FROM findings "
                "WHERE engagement = ? ORDER BY created_at",
                (self.engagement,),
            ).fetchall()
        return [Finding(check_id=r[1], target=r[0], title=r[2], severity=r[3],
                        description=r[4], evidence=r[5], recommendation=r[6])
                for r in rows]

    def counts_by_severity(self) -> dict:
        counts = {sev: 0 for sev in SEVERITIES}
        for severity, count in self.conn.execute(
                "SELECT severity, COUNT(*) FROM findings "
                "WHERE engagement = ? GROUP BY severity",
                (self.engagement,)).fetchall():
            counts[severity] = count
        return counts

    def add_task(self, task: Task) -> int:
        cur = self.conn.execute(
            "INSERT INTO tasks (engagement, task_id, phase, name, check_name, "
            "target, status, result, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (self.engagement, task.task_id, task.phase, task.name, task.check,
             task.target, task.status, task.result, self._now()),
        )
        self.conn.commit()
        return cur.lastrowid

    def log_traffic(self, record: dict) -> None:
        self.conn.execute(
            "INSERT INTO traffic_log (engagement, ts, host, port, allowed, "
            "purpose) VALUES (?, ?, ?, ?, ?, ?)",
            (self.engagement, record["ts"], record["host"], record["port"],
             1 if record["allowed"] else 0, record["purpose"]),
        )
        self.conn.commit()

    def blocked_attempts(self) -> list:
        rows = self.conn.execute(
            "SELECT ts, host, port, purpose FROM traffic_log "
            "WHERE engagement = ? AND allowed = 0 ORDER BY ts",
            (self.engagement,)).fetchall()
        return [{"ts": r[0], "host": r[1], "port": r[2], "purpose": r[3]}
                for r in rows]

    def task_summary(self) -> dict:
        counts = {}
        for status, count in self.conn.execute(
                "SELECT status, COUNT(*) FROM tasks "
                "WHERE engagement = ? GROUP BY status",
                (self.engagement,)).fetchall():
            counts[status] = count
        return counts

    def summary(self) -> dict:
        return {
            "engagement": self.engagement,
            "findings_by_severity": self.counts_by_severity(),
            "total_findings": sum(self.counts_by_severity().values()),
            "tasks": self.task_summary(),
            "blocked_attempts": len(self.blocked_attempts()),
        }

# ---------------------------------------------------------------------------
# Workers -- safe, evidence-based checks
#
# Every worker takes the governor and refuses to touch a destination the
# governor has not allowed. Transport functions are injectable so the
# checks can be tested offline with mocks. No worker sends exploit
# payloads, brute-forces credentials, or modifies anything on the target:
# all probes are read-only (TCP connect, plain GET / OPTIONS).
# ---------------------------------------------------------------------------

def default_resolver(host: str):
    """Resolve a hostname to a list of IP addresses (stdlib only)."""
    infos = socket.getaddrinfo(host, None)
    return sorted({info[4][0] for info in infos})


def default_connector(host: str, port: int, timeout: float = DEFAULT_TIMEOUT):
    """Open a TCP connection; returns a connected socket."""
    return socket.create_connection((host, port), timeout=timeout)


def default_http_fetch(url: str, method: str = "GET",
                       timeout: float = DEFAULT_TIMEOUT):
    """One plain HTTP(S) request. Returns a dict with status/headers/body.

    Only GET and OPTIONS are ever used. No credentials, no cookies sent,
    no request body.
    """
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" \
        else http.client.HTTPConnection
    conn = conn_cls(host, port, timeout=timeout)
    try:
        conn.request(method, path, headers={"User-Agent": "ArtexSeeker/1.0 (lab scan)"})
        resp = conn.getresponse()
        raw_body = resp.read(4096)
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return {
            "status": resp.status,
            "headers": headers,
            "body": raw_body.decode("utf-8", errors="replace"),
            "final_url": url,
        }
    finally:
        conn.close()


def default_tls_info(host: str, port: int,
                     timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Fetch the TLS certificate presented by host:port (no data sent)."""
    context = ssl.create_default_context()
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        with context.wrap_socket(raw, server_hostname=host) as sock:
            cert = sock.getpeercert()
            cipher = sock.cipher()
    finally:
        raw.close()
    return {"cert": cert, "cipher": cipher}


def _finding(check_id, target, title, severity, description, evidence,
             recommendation):
    return Finding(check_id=check_id, target=target, title=title,
                   severity=severity, description=description,
                   evidence=evidence, recommendation=recommendation)


def worker_dns_resolve(host: str, governor: Governor,
                       resolver=None) -> list:
    governor.require_host(host, "dns_resolve")
    resolver = resolver or default_resolver
    try:
        addresses = resolver(host)
    except (socket.gaierror, OSError) as exc:
        return [_finding("dns_resolve", host, "Target does not resolve",
                         "info", f"{host} could not be resolved.",
                         f"resolver error: {exc}",
                         "Check the hostname/IP in the scope file.")]
    if not addresses:
        return [_finding("dns_resolve", host, "Target does not resolve",
                         "info", f"{host} resolved to no addresses.",
                         "resolver returned an empty list.",
                         "Check the hostname/IP in the scope file.")]
    return [_finding("dns_resolve", host, "Target resolves",
                     "info", f"{host} resolves to {', '.join(addresses)}.",
                     f"addresses: {', '.join(addresses)}",
                     "No action needed -- informational only.")]


def worker_port_banner(host: str, port: int, governor: Governor,
                       connector=None) -> list:
    governor.require(host, port, "port_banner")
    connector = connector or default_connector
    sock = None
    try:
        sock = connector(host, port, timeout=DEFAULT_TIMEOUT)
        sock.settimeout(2.0)
        try:
            banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
        except (socket.timeout, OSError):
            banner = ""
    except (ConnectionRefusedError, socket.timeout, OSError):
        return []
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    evidence = f"{host}:{port} is open (TCP connect succeeded)."
    if banner:
        evidence += f" Banner: {banner[:200]!r}"
    severity = "info"
    title = f"Port {port} open"
    description = f"TCP port {port} on {host} accepts connections."
    recommendation = "Confirm this port needs to be exposed; close it if not."
    if banner:
        # A banner that discloses a product/version is a (low) finding.
        title = f"Port {port} open, banner discloses service"
        description = (f"TCP port {port} on {host} accepts connections and "
                       f"its banner discloses service details.")
        severity = "low"
        recommendation = ("Suppress or genericise service banners so they do "
                          "not disclose product/version details.")
    return [_finding("port_banner", f"{host}:{port}", title, severity,
                     description, evidence, recommendation)]


def _http_target(host: str, port: int) -> str:
    scheme = "https" if _is_tls_port(port) else "http"
    return f"{scheme}://{host}:{port}"


def worker_http_enumerate(host: str, port: int, governor: Governor,
                          fetcher=None) -> list:
    url = _http_target(host, port)
    governor.require(host, port, "http_enumerate")
    fetcher = fetcher or default_http_fetch
    try:
        resp = fetcher(url, method="GET")
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return [_finding("http_enumerate", url, "HTTP service did not respond",
                         "info", f"GET {url}/ returned no usable response.",
                         f"error: {exc}",
                         "Check the service is running and in scope.")]
    findings = []
    status = resp["status"]
    server = resp["headers"].get("server", "")
    evidence = f"GET {url}/ -> HTTP {status}"
    if server:
        evidence += f"; Server: {server}"
    findings.append(_finding(
        "http_enumerate", url, f"HTTP service responds ({status})", "info",
        f"{url}/ responds with HTTP {status}.",
        evidence, "No action needed -- informational only."))
    if server:
        findings.append(_finding(
            "http_enumerate", url, "Server header discloses software/version",
            "low", f"The Server header reveals {server!r}.",
            f"Server: {server}",
            "Return a generic Server header (or none) to avoid disclosing "
            "software and version details."))
    location = resp["headers"].get("location", "")
    if location.startswith("http://") and url.startswith("https://"):
        findings.append(_finding(
            "http_enumerate", url, "HTTPS redirects down to plain HTTP",
            "high", "An HTTPS response redirects to a plain-HTTP URL.",
            f"Location: {location}",
            "Never redirect HTTPS traffic to HTTP; keep all traffic on HTTPS."))
    return findings


def worker_http_headers(host: str, port: int, governor: Governor,
                        fetcher=None, validation_pass: bool = False) -> list:
    url = _http_target(host, port)
    governor.require(host, port, "http_headers")
    fetcher = fetcher or default_http_fetch
    try:
        resp = fetcher(url, method="GET")
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return [_finding("http_headers", url, "HTTP service did not respond",
                         "info", f"GET {url}/ returned no usable response.",
                         f"error: {exc}",
                         "Check the service is running and in scope.")]
    headers = resp["headers"]
    findings = []
    prefix = "CONFIRMED (validation re-check): " if validation_pass else ""
    for header, (severity, title, recommendation) in EXPECTED_HEADERS.items():
        if header not in headers:
            is_https = url.startswith("https://")
            # HSTS is only meaningful over HTTPS; skip it on plain HTTP.
            if header == "strict-transport-security" and not is_https:
                continue
            findings.append(_finding(
                "http_headers", url, prefix + title, severity,
                f"Response from {url}/ is missing the {header} header.",
                f"GET {url}/ -> HTTP {resp['status']}; headers present: "
                f"{', '.join(sorted(headers)) or '(none)'}",
                recommendation))
    if "content-security-policy" in headers and \
            "*" in headers["content-security-policy"]:
        findings.append(_finding(
            "http_headers", url, prefix + "Content-Security-Policy allows any source",
            "medium",
            "The Content-Security-Policy contains a wildcard source, which "
            "largely defeats the policy.",
            f"CSP: {headers['content-security-policy']}",
            "Remove wildcard sources from the Content-Security-Policy."))
    if not findings:
        findings.append(_finding(
            "http_headers", url, prefix + "All checked security headers present",
            "info", "All checked security headers are present.",
            f"GET {url}/ -> HTTP {resp['status']}; headers present: "
            f"{', '.join(sorted(headers))}",
            "No action needed."))
    return findings


def _parse_set_cookie(header_value: str) -> dict:
    parts = [p.strip() for p in header_value.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts else ""
    flags = {p.lower() for p in parts[1:]}
    return {"name": name, "flags": flags, "raw": header_value}


def worker_cookie_flags(host: str, port: int, governor: Governor,
                        fetcher=None) -> list:
    url = _http_target(host, port)
    governor.require(host, port, "cookie_flags")
    fetcher = fetcher or default_http_fetch
    try:
        resp = fetcher(url, method="GET")
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return [_finding("cookie_flags", url, "HTTP service did not respond",
                         "info", f"GET {url}/ returned no usable response.",
                         f"error: {exc}",
                         "Check the service is running and in scope.")]
    raw_cookies = resp["headers"].get("set-cookie", "")
    # http.client collapses repeated headers; also accept a list.
    values = raw_cookies if isinstance(raw_cookies, list) else (
        [raw_cookies] if raw_cookies else [])
    if not values:
        return [_finding("cookie_flags", url, "No cookies set",
                         "info", "The response sets no cookies.",
                         f"GET {url}/ -> HTTP {resp['status']}; no Set-Cookie header.",
                         "No action needed -- informational only.")]
    findings = []
    is_https = url.startswith("https://")
    for value in values:
        cookie = _parse_set_cookie(value)
        missing = []
        if is_https and "secure" not in cookie["flags"]:
            missing.append("Secure")
        if "httponly" not in cookie["flags"]:
            missing.append("HttpOnly")
        if not any(f.startswith("samesite") for f in cookie["flags"]):
            missing.append("SameSite")
        if missing:
            findings.append(_finding(
                "cookie_flags", url,
                f"Cookie {cookie['name'] or '(unnamed)'} missing flag(s): {', '.join(missing)}",
                "medium",
                f"Cookie {cookie['name'] or '(unnamed)'} is set without "
                f"{', '.join(missing)}.",
                f"Set-Cookie: {value}",
                "Set cookies with Secure (HTTPS only), HttpOnly and "
                "SameSite=Lax (or Strict)."))
    if not findings:
        findings.append(_finding(
            "cookie_flags", url, "All cookies carry Secure/HttpOnly/SameSite",
            "info", "Every Set-Cookie header carries the expected flags.",
            f"Set-Cookie headers: {values}",
            "No action needed."))
    return findings


def worker_http_methods(host: str, port: int, governor: Governor,
                        fetcher=None) -> list:
    url = _http_target(host, port)
    governor.require(host, port, "http_methods")
    fetcher = fetcher or default_http_fetch
    try:
        resp = fetcher(url, method="OPTIONS")
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return [_finding("http_methods", url, "OPTIONS request failed",
                         "info", f"OPTIONS {url}/ returned no usable response.",
                         f"error: {exc}",
                         "Check the service is running and in scope.")]
    allow = resp["headers"].get("allow", "")
    methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
    if not methods:
        return [_finding("http_methods", url, "Server does not advertise methods",
                         "info", "OPTIONS returned no Allow header.",
                         f"OPTIONS {url}/ -> HTTP {resp['status']}",
                         "No action needed -- informational only.")]
    findings = [_finding(
        "http_methods", url, f"Allowed methods: {', '.join(sorted(methods))}",
        "info", f"The server advertises these methods: {', '.join(sorted(methods))}.",
        f"Allow: {allow}", "No action needed -- informational only.")]
    risky = methods & {"TRACE", "PUT", "DELETE", "CONNECT"}
    if "TRACE" in risky:
        findings.append(_finding(
            "http_methods", url, "TRACE method enabled", "medium",
            "The TRACE method is enabled, which can aid cross-site tracing.",
            f"Allow: {allow}", "Disable the TRACE method on the server."))
    other_risky = risky - {"TRACE"}
    if other_risky:
        findings.append(_finding(
            "http_methods", url,
            f"State-changing methods enabled: {', '.join(sorted(other_risky))}",
            "low",
            f"Methods {', '.join(sorted(other_risky))} are enabled; they "
            "should only be exposed where the application needs them.",
            f"Allow: {allow}",
            "Disable PUT/DELETE/CONNECT unless the application requires them."))
    return findings


def _parse_cert_dates(cert: dict):
    """Return (not_after_datetime, not_before_datetime) from a cert dict."""
    fmt = "%b %d %H:%M:%S %Y %Z"
    not_after = _dt.datetime.strptime(cert["notAfter"], fmt).replace(
        tzinfo=_dt.timezone.utc)
    not_before = _dt.datetime.strptime(cert["notBefore"], fmt).replace(
        tzinfo=_dt.timezone.utc)
    return not_after, not_before


def worker_tls_certificate(host: str, port: int, governor: Governor,
                           tls_info_fn=None, now=None,
                           validation_pass: bool = False) -> list:
    governor.require(host, port, "tls_certificate")
    tls_info_fn = tls_info_fn or default_tls_info
    now = now or _dt.datetime.now(_dt.timezone.utc)
    try:
        info = tls_info_fn(host, port)
    except (OSError, ssl.SSLError) as exc:
        return [_finding("tls_certificate", f"{host}:{port}",
                         "TLS handshake failed", "info",
                         f"Could not complete a TLS handshake with {host}:{port}.",
                         f"error: {exc}",
                         "Check the service is running with TLS on this port.")]
    cert = info.get("cert") or {}
    if not cert:
        return [_finding("tls_certificate", f"{host}:{port}",
                         "No certificate presented", "high",
                         f"{host}:{port} presented no certificate.",
                         "getpeercert() returned an empty certificate.",
                         "Configure a valid TLS certificate for this service.")]
    prefix = "CONFIRMED (validation re-check): " if validation_pass else ""
    try:
        not_after, _ = _parse_cert_dates(cert)
    except (KeyError, ValueError) as exc:
        return [_finding("tls_certificate", f"{host}:{port}",
                         "Certificate dates unreadable", "medium",
                         "The certificate dates could not be parsed.",
                         f"cert: {cert!r}; error: {exc}",
                         "Replace the certificate with a valid one.")]
    days_left = (not_after - now).days
    issuer = cert.get("issuer", ())
    issuer_str = ", ".join("=".join(pair) for part in issuer for pair in part)
    cipher = info.get("cipher") or ("unknown", "unknown", 0)
    evidence = (f"notAfter={cert['notAfter']}; days remaining={days_left}; "
                f"issuer={issuer_str or 'unknown'}; "
                f"cipher={cipher[0]} {cipher[1]}")
    if days_left < 0:
        return [_finding("tls_certificate", f"{host}:{port}",
                         prefix + "TLS certificate EXPIRED", "high",
                         f"The TLS certificate expired {-days_left} day(s) ago.",
                         evidence, "Renew the TLS certificate immediately.")]
    if days_left <= 30:
        return [_finding("tls_certificate", f"{host}:{port}",
                         prefix + f"TLS certificate expires in {days_left} day(s)",
                         "high",
                         f"The TLS certificate expires in {days_left} day(s).",
                         evidence, "Renew the TLS certificate now.")]
    if days_left <= 90:
        return [_finding("tls_certificate", f"{host}:{port}",
                         prefix + f"TLS certificate expires in {days_left} day(s)",
                         "medium",
                         f"The TLS certificate expires in {days_left} day(s).",
                         evidence, "Plan a certificate renewal soon.")]
    return [_finding("tls_certificate", f"{host}:{port}",
                     prefix + "TLS certificate valid", "info",
                     f"The TLS certificate is valid for {days_left} more day(s).",
                     evidence, "No action needed.")]


COMMON_API_PATHS = [
    "/api", "/api/v1", "/api/v2", "/api/health", "/api/status",
    "/api/docs", "/api/openapi.json", "/swagger.json", "/.well-known",
    "/health", "/status", "/metrics",
]


def worker_api_paths(host: str, port: int, governor: Governor,
                     fetcher=None, paths=None) -> list:
    """Read-only GETs against a small list of common API paths.

    A path that answers 200 is reported as info (discovered surface);
    nothing is submitted, no auth is attempted, no body is sent.
    """
    base = _http_target(host, port)
    governor.require(host, port, "api_paths")
    fetcher = fetcher or default_http_fetch
    findings = []
    for path in (paths if paths is not None else COMMON_API_PATHS):
        url = base + path
        try:
            resp = fetcher(url, method="GET")
        except (OSError, http.client.HTTPException, ssl.SSLError):
            continue
        if resp["status"] == 200:
            findings.append(_finding(
                "api_paths", url, f"API path responds: {path}", "info",
                f"GET {url} returns HTTP 200 -- part of the exposed API surface.",
                f"GET {url} -> HTTP 200",
                "Confirm this endpoint is meant to be public; restrict it if not."))
        elif resp["status"] in (401, 403):
            findings.append(_finding(
                "api_paths", url, f"API path requires auth: {path}", "info",
                f"GET {url} returns HTTP {resp['status']} -- endpoint exists "
                "but requires authentication (not attempted).",
                f"GET {url} -> HTTP {resp['status']}",
                "No action needed -- informational only."))
    if not findings:
        findings.append(_finding(
            "api_paths", base, "No common API paths responded", "info",
            "None of the common API paths returned 200/401/403.",
            f"Probed {len(paths if paths is not None else COMMON_API_PATHS)} "
            "common API paths with plain GET requests.",
            "No action needed -- informational only."))
    return findings


# Worker dispatch table: check key -> function signature.
WORKERS = {
    "dns_resolve": lambda host, port, gov, **kw: worker_dns_resolve(host, gov, **kw),
    "port_banner": lambda host, port, gov, **kw: worker_port_banner(host, port, gov, **kw),
    "http_enumerate": lambda host, port, gov, **kw: worker_http_enumerate(host, port, gov, **kw),
    "http_headers": lambda host, port, gov, **kw: worker_http_headers(
        host, port, gov, validation_pass=kw.pop("validation_pass", False), **kw),
    "cookie_flags": lambda host, port, gov, **kw: worker_cookie_flags(host, port, gov, **kw),
    "http_methods": lambda host, port, gov, **kw: worker_http_methods(host, port, gov, **kw),
    "tls_certificate": lambda host, port, gov, **kw: worker_tls_certificate(
        host, port, gov, validation_pass=kw.pop("validation_pass", False), **kw),
    "api_paths": lambda host, port, gov, **kw: worker_api_paths(host, port, gov, **kw),
    "generate_report": None,  # handled by the runner, not a network worker
}

# ---------------------------------------------------------------------------
# Runner + report generation
# ---------------------------------------------------------------------------

def run_plan(tasks: list, governor: Governor, db: FindingsDB,
             transports: dict | None = None) -> dict:
    """Execute a task list through the workers, storing findings + tasks.

    ``transports`` lets tests inject mock resolvers/fetchers:
    keys: resolver, connector, fetcher, tls_info_fn.
    Returns a summary dict.
    """
    transports = transports or {}
    counts = {"done": 0, "blocked": 0, "failed": 0, "skipped": 0}
    for task in tasks:
        if task.check == "generate_report":
            task.status = "done"
            task.result = "Report task: findings already stored in the database."
            db.add_task(task)
            counts["done"] += 1
            continue
        worker = WORKERS.get(task.check)
        if worker is None:
            task.status = "failed"
            task.result = f"Unknown check: {task.check}"
            db.add_task(task)
            counts["failed"] += 1
            continue
        kwargs = dict(task.params)
        if task.check == "dns_resolve":
            kwargs.setdefault("resolver", transports.get("resolver"))
            kwargs = {k: v for k, v in kwargs.items() if v is not None}
            call = lambda: worker(task.target, task.port, governor, **kwargs)
        elif task.check == "port_banner":
            kwargs.setdefault("connector", transports.get("connector"))
            kwargs = {k: v for k, v in kwargs.items() if v is not None}
            call = lambda: worker(task.target, task.port, governor, **kwargs)
        elif task.check == "tls_certificate":
            kwargs.setdefault("tls_info_fn", transports.get("tls_info_fn"))
            kwargs = {k: v for k, v in kwargs.items() if v is not None}
            call = lambda: worker(task.target, task.port, governor, **kwargs)
        else:
            kwargs.setdefault("fetcher", transports.get("fetcher"))
            kwargs = {k: v for k, v in kwargs.items() if v is not None}
            call = lambda: worker(task.target, task.port, governor, **kwargs)
        try:
            findings = call()
        except BlockedByGovernor as exc:
            task.status = "blocked"
            task.result = str(exc)
            db.add_task(task)
            counts["blocked"] += 1
            continue
        except Exception as exc:  # worker-level failure, never fatal
            task.status = "failed"
            task.result = f"{type(exc).__name__}: {exc}"
            db.add_task(task)
            counts["failed"] += 1
            continue
        for finding in findings:
            db.add_finding(finding)
        task.status = "done"
        task.result = f"{len(findings)} finding(s) recorded."
        db.add_task(task)
        counts["done"] += 1
    counts["findings"] = db.counts_by_severity()
    counts["blocked_attempts"] = len(db.blocked_attempts())
    return counts


def generate_report_markdown(db: FindingsDB, title: str = "ArtexSeeker Report") -> str:
    summary = db.summary()
    findings = db.list_findings()
    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.target, f.title))
    lines = [
        f"# {title}",
        "",
        f"Engagement: **{summary['engagement']}**",
        "",
        "> " + AUTHORIZED_USE_NOTICE,
        "",
        "## Summary",
        "",
        f"- Total findings: **{summary['total_findings']}**",
    ]
    for sev in SEVERITIES:
        lines.append(f"- {sev.capitalize()}: {summary['findings_by_severity'][sev]}")
    lines.append(f"- Tasks: {summary['tasks']}")
    lines.append(f"- Blocked (out-of-scope) attempts: {summary['blocked_attempts']}")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not findings:
        lines.append("No findings recorded.")
    for finding in findings:
        lines.append(f"### [{finding.severity.upper()}] {finding.title}")
        lines.append("")
        lines.append(f"- **Target:** `{finding.target}`")
        lines.append(f"- **Check:** `{finding.check_id}`")
        lines.append(f"- **Description:** {finding.description}")
        lines.append(f"- **Evidence:** {finding.evidence}")
        lines.append(f"- **Recommendation:** {finding.recommendation}")
        lines.append("")
    blocked = db.blocked_attempts()
    if blocked:
        lines.append("## Blocked attempts (egress governor)")
        lines.append("")
        lines.append("The following destinations were blocked because they "
                     "were not in the authorised scope:")
        lines.append("")
        for entry in blocked:
            lines.append(f"- {entry['ts']} -- {entry['host']}:{entry['port']} "
                         f"({entry['purpose']})")
        lines.append("")
    lines.append(f"_Generated by ArtexSeeker {__version__} -- "
                 "100% original code, MIT licensed._")
    return "\n".join(lines)


def generate_report_json(db: FindingsDB) -> dict:
    summary = db.summary()
    return {
        "tool": "ArtexSeeker",
        "version": __version__,
        "engagement": summary["engagement"],
        "authorized_use_only": AUTHORIZED_USE_NOTICE,
        "summary": summary,
        "findings": [f.to_dict() for f in db.list_findings()],
        "blocked_attempts": db.blocked_attempts(),
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _require_authorization(args) -> None:
    if not getattr(args, "confirm_authorized", False):
        raise AuthorizationError(
            "Refusing to run: pass --confirm-authorized to confirm you own "
            "the targets or have written permission to test them. "
            + AUTHORIZED_USE_NOTICE
        )


def _load_scope_or_die(path: str) -> Scope:
    try:
        return Scope.load(path)
    except ScopeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)


def cmd_init_scope(args) -> int:
    ports = []
    for chunk in args.ports.split(","):
        chunk = chunk.strip()
        if chunk:
            try:
                ports.append(int(chunk))
            except ValueError:
                print(f"error: not a port number: {chunk!r}", file=sys.stderr)
                return 2
    if not ports:
        print("error: give at least one port, e.g. --ports 80,443", file=sys.stderr)
        return 2
    data = build_scope_template(args.host, ports, args.out,
                                engagement=args.engagement)
    print(f"Scope file written to {args.out} (expires {data['expires']}).")
    print("Edit owner/purpose, add every target you are authorised to test,")
    print("and keep this file with the engagement -- no run works without it.")
    return 0


def cmd_plan(args) -> int:
    scope = _load_scope_or_die(args.scope)
    try:
        scope.require_valid()
        tasks = build_plan(args.target, args.goal, scope)
    except ArtexError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump([t.to_dict() for t in tasks], fh, indent=2)
        print(f"Plan written to {args.out} ({len(tasks)} tasks).")
    print(f"Plan for {args.target} -- goal: {args.goal} "
          f"({GOAL_DESCRIPTIONS[args.goal]})")
    print(f"Engagement: {scope.engagement} | scope expires: "
          f"{scope.expires or 'no expiry set'}")
    current_phase = None
    for task in tasks:
        if task.phase != current_phase:
            current_phase = task.phase
            print(f"\n[{current_phase.upper()}]")
        port = f":{task.port}" if task.port else ""
        print(f"  {task.task_id}  {task.name} ({task.check}{port})")
    print(f"\n{len(tasks)} task(s). Run with: artexseeker.py run "
          f"--scope {args.scope} --target {args.target} --goal {args.goal} "
          "--confirm-authorized")
    return 0


def cmd_run(args) -> int:
    _require_authorization(args)
    scope = _load_scope_or_die(args.scope)
    try:
        scope.require_valid()
        tasks = build_plan(args.target, args.goal, scope)
    except ArtexError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    db_path = args.db or f"artexseeker-{scope.engagement}.db"
    with FindingsDB(db_path, engagement=scope.engagement) as db:
        governor = Governor(scope, db=db, log_path=args.governor_log)
        print(f"ArtexSeeker {__version__} -- {AUTHORIZED_USE_NOTICE}")
        print(f"Engagement: {scope.engagement} | target: {args.target} | "
              f"goal: {args.goal} | {len(tasks)} task(s)")
        counts = run_plan(tasks, governor, db)
        summary = db.summary()
    print(f"\nDone: {counts['done']} done, {counts['blocked']} blocked, "
          f"{counts['failed']} failed.")
    print("Findings by severity: " +
          ", ".join(f"{sev}={summary['findings_by_severity'][sev]}"
                    for sev in SEVERITIES))
    print(f"Blocked out-of-scope attempts: {summary['blocked_attempts']}")
    print(f"Findings database: {db_path}")
    print(f"Report with: artexseeker.py report --db {db_path}")
    return 0


def cmd_govern(args) -> int:
    scope = _load_scope_or_die(args.scope)
    if args.check:
        try:
            host, port = parse_host_port(args.check)
        except ArtexError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        governor = Governor(scope)
        allowed = governor.check(host, port, purpose="govern --check")
        print(f"{host}:{port} -> {'ALLOWED' if allowed else 'BLOCKED'} "
              f"(scope: {scope.engagement})")
        if not allowed:
            print("This destination is not authorised. Add it to the scope "
                  "file first -- or do not test it.")
        return 0 if allowed else 1
    print(f"Egress policy for engagement {scope.engagement} "
          f"(expires: {scope.expires or 'no expiry set'}):")
    for target in scope.targets:
        ports = ", ".join(str(p) for p in sorted(target.ports))
        print(f"  {target.host}: ports {ports}"
              + (f"  # {target.note}" if target.note else ""))
    print("Everything else is BLOCKED and logged.")
    return 0


def cmd_report(args) -> int:
    if not os.path.exists(args.db):
        print(f"error: findings database not found: {args.db}", file=sys.stderr)
        return 2
    engagement = args.engagement or "lab-01"
    with FindingsDB(args.db, engagement=engagement) as db:
        if args.format == "json":
            text = json.dumps(generate_report_json(db), indent=2)
        else:
            text = generate_report_markdown(db)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"Report written to {args.out}")
    else:
        print(text)
    return 0


def cmd_status(args) -> int:
    if not os.path.exists(args.db):
        print(f"error: findings database not found: {args.db}", file=sys.stderr)
        return 2
    with FindingsDB(args.db, engagement=args.engagement or "lab-01") as db:
        summary = db.summary()
    print(f"Engagement: {summary['engagement']}")
    print(f"Total findings: {summary['total_findings']}")
    for sev in SEVERITIES:
        print(f"  {sev}: {summary['findings_by_severity'][sev]}")
    print(f"Tasks: {summary['tasks']}")
    print(f"Blocked out-of-scope attempts: {summary['blocked_attempts']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="artexseeker",
        description="ArtexSeeker -- autonomous pentest platform CLI (lab use). "
                    + AUTHORIZED_USE_NOTICE)
    parser.add_argument("--version", action="version",
                        version=f"ArtexSeeker {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init-scope", help="Create a starter scope file.")
    p.add_argument("--host", required=True, help="Authorised target host/IP.")
    p.add_argument("--ports", required=True,
                   help="Comma-separated authorised ports, e.g. 80,443,8000.")
    p.add_argument("--engagement", default="lab-01")
    p.add_argument("--out", default="scope.json")
    p.set_defaults(func=cmd_init_scope)

    p = sub.add_parser("plan", help="Plan tasks for a target + goal.")
    p.add_argument("--scope", required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--goal", default="web", choices=GOALS)
    p.add_argument("--out", help="Write the plan as JSON to this file.")
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("run", help="Run the plan (safe checks only).")
    p.add_argument("--scope", required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--goal", default="web", choices=GOALS)
    p.add_argument("--db", help="Findings database path (default: artexseeker-<engagement>.db).")
    p.add_argument("--governor-log", help="Append governor decisions as JSONL here.")
    p.add_argument("--confirm-authorized", action="store_true",
                   help="Confirm you own the targets or have written permission to test them.")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("govern", help="Show the egress policy or test a destination.")
    p.add_argument("--scope", required=True)
    p.add_argument("--check", help="Test a destination, e.g. example.com:443.")
    p.set_defaults(func=cmd_govern)

    p = sub.add_parser("report", help="Generate a report from the findings DB.")
    p.add_argument("--db", required=True)
    p.add_argument("--engagement", help="Engagement name stored in the DB.")
    p.add_argument("--format", default="markdown", choices=("markdown", "json"))
    p.add_argument("--out", help="Write the report to this file.")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("status", help="Show engagement summary from the findings DB.")
    p.add_argument("--db", required=True)
    p.add_argument("--engagement", help="Engagement name stored in the DB.")
    p.set_defaults(func=cmd_status)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except AuthorizationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except ArtexError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
