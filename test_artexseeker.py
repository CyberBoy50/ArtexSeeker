#!/usr/bin/env python3
"""Tests for ArtexSeeker -- offline, mocked network, fixture responses.

Run: python3 -m unittest test_artexseeker -v
"""

import datetime as dt
import io
import json
import os
import socket
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import artexseeker as ax


def make_scope(tmpdir, targets=None, expires="2099-12-31", engagement="test-eng"):
    data = {
        "engagement": engagement,
        "owner": "tester",
        "purpose": "unit test lab",
        "expires": expires,
        "targets": targets or [{"host": "lab.example", "ports": [80, 443, 8000],
                                "note": "lab host"}],
    }
    path = os.path.join(tmpdir, "scope.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    return path, ax.Scope.load(path)


def fake_http(status=200, headers=None, body=""):
    def fetch(url, method="GET", timeout=5.0):
        return {"status": status, "headers": headers or {},
                "body": body, "final_url": url}
    return fetch


class TestScope(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_load_valid_scope(self):
        _, scope = make_scope(self.tmp.name)
        self.assertEqual(scope.engagement, "test-eng")
        self.assertEqual(scope.allowed_ports("lab.example"), [80, 443, 8000])

    def test_missing_file_raises(self):
        with self.assertRaises(ax.ScopeError):
            ax.Scope.load(os.path.join(self.tmp.name, "nope.json"))

    def test_invalid_json_raises(self):
        path = os.path.join(self.tmp.name, "bad.json")
        with open(path, "w") as fh:
            fh.write("{not json")
        with self.assertRaises(ax.ScopeError):
            ax.Scope.load(path)

    def test_no_targets_raises(self):
        path = os.path.join(self.tmp.name, "empty.json")
        with open(path, "w") as fh:
            json.dump({"engagement": "x", "targets": []}, fh)
        with self.assertRaises(ax.ScopeError):
            ax.Scope.load(path)

    def test_allows_exact_host_and_port(self):
        _, scope = make_scope(self.tmp.name)
        self.assertTrue(scope.allows("lab.example", 80))
        self.assertFalse(scope.allows("lab.example", 22))
        self.assertFalse(scope.allows("other.example", 80))

    def test_host_matching_case_insensitive(self):
        _, scope = make_scope(self.tmp.name)
        self.assertTrue(scope.allows("LAB.EXAMPLE", 443))

    def test_wildcard_host(self):
        _, scope = make_scope(self.tmp.name, targets=[
            {"host": "*.example", "ports": [443]}])
        self.assertTrue(scope.allows("api.example", 443))
        self.assertTrue(scope.allows("deep.api.example", 443))
        self.assertFalse(scope.allows("example", 443))
        self.assertFalse(scope.allows("evil-example", 443))

    def test_port_range_expansion(self):
        _, scope = make_scope(self.tmp.name, targets=[
            {"host": "lab.example", "ports": [{"from": 8000, "to": 8002}]}])
        self.assertEqual(scope.allowed_ports("lab.example"), [8000, 8001, 8002])

    def test_invalid_port_range_raises(self):
        with self.assertRaises(ax.ScopeError):
            ax._expand_ports([{"from": 9000, "to": 8000}])

    def test_port_out_of_range_raises(self):
        with self.assertRaises(ax.ScopeError):
            ax._expand_ports([70000])

    def test_expired_scope(self):
        _, scope = make_scope(self.tmp.name, expires="2020-01-01")
        self.assertTrue(scope.is_expired())
        with self.assertRaises(ax.ScopeError):
            scope.require_valid()

    def test_unexpired_scope_ok(self):
        _, scope = make_scope(self.tmp.name, expires="2099-01-01")
        self.assertFalse(scope.is_expired())
        scope.require_valid()  # no raise

    def test_bad_expiry_date_raises(self):
        _, scope = make_scope(self.tmp.name, expires="not-a-date")
        with self.assertRaises(ax.ScopeError):
            scope.is_expired()

    def test_build_scope_template(self):
        out = os.path.join(self.tmp.name, "scope2.json")
        data = ax.build_scope_template("127.0.0.1", [80, 443], out)
        self.assertEqual(data["targets"][0]["host"], "127.0.0.1")
        self.assertEqual(data["targets"][0]["ports"], [80, 443])
        loaded = ax.Scope.load(out)
        self.assertTrue(loaded.allows("127.0.0.1", 80))


class TestGovernor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        _, self.scope = make_scope(self.tmp.name)
        self.gov = ax.Governor(self.scope)

    def test_allows_in_scope(self):
        self.assertTrue(self.gov.check("lab.example", 80, "test"))

    def test_blocks_out_of_scope_port(self):
        self.assertFalse(self.gov.check("lab.example", 22, "test"))

    def test_blocks_out_of_scope_host(self):
        self.assertFalse(self.gov.check("evil.example", 80, "test"))

    def test_require_raises_on_block(self):
        with self.assertRaises(ax.BlockedByGovernor):
            self.gov.require("evil.example", 80, "test")

    def test_require_passes_in_scope(self):
        self.gov.require("lab.example", 443, "test")  # no raise

    def test_decisions_logged(self):
        self.gov.check("lab.example", 80, "a")
        self.gov.check("evil.example", 80, "b")
        self.assertEqual(len(self.gov.decisions), 2)
        self.assertEqual(len(self.gov.blocked_attempts()), 1)
        self.assertEqual(len(self.gov.allowed_attempts()), 1)

    def test_governor_jsonl_log(self):
        log = os.path.join(self.tmp.name, "gov.jsonl")
        gov = ax.Governor(self.scope, log_path=log)
        gov.check("evil.example", 443, "probe")
        with open(log) as fh:
            record = json.loads(fh.readline())
        self.assertEqual(record["host"], "evil.example")
        self.assertFalse(record["allowed"])


class TestParseHostPort(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(ax.parse_host_port("example.com:443"),
                         ("example.com", 443))

    def test_ipv6_brackets(self):
        self.assertEqual(ax.parse_host_port("[::1]:8080"), ("::1", 8080))

    def test_no_port_raises(self):
        with self.assertRaises(ax.ArtexError):
            ax.parse_host_port("example.com")

    def test_bad_port_raises(self):
        with self.assertRaises(ax.ArtexError):
            ax.parse_host_port("example.com:abc")


class TestPlanner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        _, self.scope = make_scope(self.tmp.name)

    def _plan(self, goal, target="lab.example"):
        return ax.build_plan(target, goal, self.scope)

    def test_quick_plan_is_short(self):
        tasks = self._plan("quick")
        self.assertLessEqual(len(tasks), 8)
        self.assertEqual(tasks[0].phase, "recon")
        self.assertEqual(tasks[-1].phase, "report")

    def test_plan_phase_order(self):
        tasks = self._plan("full")
        phases = [t.phase for t in tasks]
        order = [ax.PHASES.index(p) for p in phases]
        self.assertEqual(order, sorted(order))

    def test_full_plan_has_all_phases(self):
        tasks = self._plan("full")
        found = {t.phase for t in tasks}
        self.assertEqual(found, {"recon", "enumeration", "vulnerability",
                                 "validation", "report"})

    def test_web_plan_has_tls_tasks(self):
        tasks = self._plan("web")
        checks = {t.check for t in tasks}
        self.assertIn("tls_certificate", checks)
        self.assertIn("http_headers", checks)
        self.assertIn("cookie_flags", checks)

    def test_api_plan_has_api_paths(self):
        tasks = self._plan("api")
        self.assertIn("api_paths", {t.check for t in tasks})

    def test_unknown_goal_raises(self):
        with self.assertRaises(ax.ArtexError):
            self._plan("nonsense")

    def test_out_of_scope_target_raises(self):
        with self.assertRaises(ax.ScopeError):
            self._plan("web", target="not-in-scope.example")

    def test_plan_only_uses_scoped_ports(self):
        tasks = self._plan("full")
        for task in tasks:
            if task.port is not None:
                self.assertIn(task.port, [80, 443, 8000])

    def test_task_ids_unique(self):
        tasks = self._plan("full")
        ids = [t.task_id for t in tasks]
        self.assertEqual(len(ids), len(set(ids)))

    def test_validation_tasks_only_in_full(self):
        self.assertFalse(any(t.phase == "validation" for t in self._plan("web")))
        self.assertTrue(any(t.phase == "validation" for t in self._plan("full")))


class TestWorkers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        _, self.scope = make_scope(self.tmp.name)
        self.gov = ax.Governor(self.scope)

    def test_dns_resolve_reports_addresses(self):
        findings = ax.worker_dns_resolve("lab.example", self.gov,
                                         resolver=lambda h: ["10.0.0.5"])
        self.assertEqual(len(findings), 1)
        self.assertIn("10.0.0.5", findings[0].evidence)

    def test_dns_resolve_failure_is_info_finding(self):
        def boom(host):
            raise socket.gaierror("no such host")
        findings = ax.worker_dns_resolve("lab.example", self.gov, resolver=boom)
        self.assertEqual(findings[0].severity, "info")
        self.assertIn("does not resolve", findings[0].title)

    def test_dns_blocked_by_governor(self):
        with self.assertRaises(ax.BlockedByGovernor):
            ax.worker_dns_resolve("evil.example", self.gov,
                                  resolver=lambda h: ["1.2.3.4"])

    def test_port_open_with_banner(self):
        class FakeSock:
            def recv(self, n):
                return b"SSH-2.0-OpenSSH_8.9\r\n"
            def settimeout(self, t):
                pass
            def close(self):
                pass
        findings = ax.worker_port_banner("lab.example", 80, self.gov,
                                         connector=lambda h, p, timeout=5: FakeSock())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "low")
        self.assertIn("OpenSSH", findings[0].evidence)

    def test_port_closed_returns_no_findings(self):
        def refused(host, port, timeout=5):
            raise ConnectionRefusedError()
        findings = ax.worker_port_banner("lab.example", 80, self.gov,
                                         connector=refused)
        self.assertEqual(findings, [])

    def test_port_open_no_banner_is_info(self):
        class FakeSock:
            def recv(self, n):
                raise socket.timeout()
            def settimeout(self, t):
                pass
            def close(self):
                pass
        findings = ax.worker_port_banner("lab.example", 8000, self.gov,
                                         connector=lambda h, p, timeout=5: FakeSock())
        self.assertEqual(findings[0].severity, "info")

    def test_http_headers_all_missing(self):
        findings = ax.worker_http_headers("lab.example", 443, self.gov,
                                          fetcher=fake_http(200, {}))
        titles = [f.title for f in findings]
        self.assertTrue(any("Strict-Transport-Security" in t for t in titles))
        self.assertTrue(any("Content-Security-Policy" in t for t in titles))
        self.assertTrue(any(f.severity == "high" for f in findings))

    def test_http_headers_all_present(self):
        headers = {"strict-transport-security": "max-age=31536000",
                   "content-security-policy": "default-src 'self'",
                   "x-frame-options": "DENY",
                   "x-content-type-options": "nosniff",
                   "referrer-policy": "no-referrer",
                   "permissions-policy": "camera=()"}
        findings = ax.worker_http_headers("lab.example", 443, self.gov,
                                          fetcher=fake_http(200, headers))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "info")

    def test_hsts_not_required_on_plain_http(self):
        findings = ax.worker_http_headers("lab.example", 80, self.gov,
                                          fetcher=fake_http(200, {}))
        titles = [f.title for f in findings]
        self.assertFalse(any("Strict-Transport-Security" in t for t in titles))
        self.assertTrue(any("Content-Security-Policy" in t for t in titles))

    def test_wildcard_csp_flagged(self):
        headers = {"content-security-policy": "default-src *",
                   "strict-transport-security": "max-age=31536000",
                   "x-frame-options": "DENY",
                   "x-content-type-options": "nosniff",
                   "referrer-policy": "no-referrer",
                   "permissions-policy": "camera=()"}
        findings = ax.worker_http_headers("lab.example", 443, self.gov,
                                          fetcher=fake_http(200, headers))
        self.assertTrue(any("allows any source" in f.title for f in findings))

    def test_http_enumerate_server_disclosure(self):
        headers = {"server": "nginx/1.18.0"}
        findings = ax.worker_http_enumerate("lab.example", 80, self.gov,
                                            fetcher=fake_http(200, headers))
        self.assertTrue(any("Server header" in f.title for f in findings))
        self.assertTrue(any(f.severity == "low" for f in findings))

    def test_http_enumerate_https_downgrade(self):
        headers = {"location": "http://lab.example/login"}
        findings = ax.worker_http_enumerate("lab.example", 443, self.gov,
                                            fetcher=fake_http(301, headers))
        self.assertTrue(any(f.severity == "high" for f in findings))

    def test_cookie_flags_missing(self):
        headers = {"set-cookie": "session=abc123; Path=/"}
        findings = ax.worker_cookie_flags("lab.example", 443, self.gov,
                                          fetcher=fake_http(200, headers))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")
        self.assertIn("Secure", findings[0].title)

    def test_cookie_flags_all_present(self):
        headers = {"set-cookie": "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"}
        findings = ax.worker_cookie_flags("lab.example", 443, self.gov,
                                          fetcher=fake_http(200, headers))
        self.assertEqual(findings[0].severity, "info")

    def test_cookie_no_cookies_is_info(self):
        findings = ax.worker_cookie_flags("lab.example", 80, self.gov,
                                          fetcher=fake_http(200, {}))
        self.assertEqual(findings[0].title, "No cookies set")

    def test_http_methods_trace_flagged(self):
        findings = ax.worker_http_methods("lab.example", 80, self.gov,
                                          fetcher=fake_http(200, {"allow": "GET, HEAD, TRACE"}))
        self.assertTrue(any("TRACE" in f.title for f in findings))
        self.assertTrue(any(f.severity == "medium" for f in findings))

    def test_http_methods_safe_only(self):
        findings = ax.worker_http_methods("lab.example", 80, self.gov,
                                          fetcher=fake_http(200, {"allow": "GET, HEAD, OPTIONS"}))
        self.assertTrue(all(f.severity == "info" for f in findings))

    def _tls_fn(self, not_after, issuer=((("CN", "Test CA"),),)):
        def fn(host, port):
            return {"cert": {"notAfter": not_after, "notBefore": "Jan  1 00:00:00 2026 GMT",
                             "issuer": issuer},
                    "cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)}
        return fn

    def test_tls_valid_long(self):
        now = dt.datetime(2026, 11, 28, tzinfo=dt.timezone.utc)
        findings = ax.worker_tls_certificate("lab.example", 443, self.gov,
                                             tls_info_fn=self._tls_fn("Dec 31 23:59:59 2027 GMT"),
                                             now=now)
        self.assertEqual(findings[0].severity, "info")

    def test_tls_expiring_soon_high(self):
        now = dt.datetime(2026, 11, 28, tzinfo=dt.timezone.utc)
        findings = ax.worker_tls_certificate("lab.example", 443, self.gov,
                                             tls_info_fn=self._tls_fn("Dec 10 00:00:00 2026 GMT"),
                                             now=now)
        self.assertEqual(findings[0].severity, "high")

    def test_tls_expired_high(self):
        now = dt.datetime(2026, 11, 28, tzinfo=dt.timezone.utc)
        findings = ax.worker_tls_certificate("lab.example", 443, self.gov,
                                             tls_info_fn=self._tls_fn("Nov  1 00:00:00 2026 GMT"),
                                             now=now)
        self.assertIn("EXPIRED", findings[0].title)
        self.assertEqual(findings[0].severity, "high")

    def test_tls_no_cert_high(self):
        findings = ax.worker_tls_certificate("lab.example", 443, self.gov,
                                             tls_info_fn=lambda h, p: {"cert": {}})
        self.assertEqual(findings[0].severity, "high")

    def test_api_paths_discovers_200(self):
        def fetch(url, method="GET", timeout=5.0):
            return {"status": 200 if url.endswith("/api/health") else 404,
                    "headers": {}, "body": "", "final_url": url}
        findings = ax.worker_api_paths("lab.example", 80, self.gov,
                                       fetcher=fetch, paths=["/api/health", "/api/nope"])
        self.assertEqual(len(findings), 1)
        self.assertIn("/api/health", findings[0].title)

    def test_api_paths_auth_response_is_info(self):
        findings = ax.worker_api_paths("lab.example", 80, self.gov,
                                       fetcher=fake_http(401, {}),
                                       paths=["/api/v1"])
        self.assertEqual(findings[0].severity, "info")
        self.assertIn("requires auth", findings[0].title)

    def test_worker_fetch_error_is_info_finding(self):
        def boom(url, method="GET", timeout=5.0):
            raise ConnectionError("down")
        findings = ax.worker_http_headers("lab.example", 80, self.gov, fetcher=boom)
        self.assertEqual(findings[0].severity, "info")


class TestFindingsDB(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "findings.db")
        self.db = ax.FindingsDB(self.db_path, engagement="test-eng")
        self.addCleanup(self.db.close)

    def _finding(self, severity="medium", title="T"):
        return ax.Finding(check_id="http_headers", target="lab.example:443",
                          title=title, severity=severity, description="d",
                          evidence="e", recommendation="r")

    def test_add_and_list_findings(self):
        self.db.add_finding(self._finding("high", "H1"))
        self.db.add_finding(self._finding("low", "L1"))
        self.assertEqual(len(self.db.list_findings()), 2)
        self.assertEqual(len(self.db.list_findings(severity="high")), 1)

    def test_counts_by_severity(self):
        self.db.add_finding(self._finding("high"))
        self.db.add_finding(self._finding("high"))
        self.db.add_finding(self._finding("info"))
        counts = self.db.counts_by_severity()
        self.assertEqual(counts["high"], 2)
        self.assertEqual(counts["info"], 1)
        self.assertEqual(counts["low"], 0)

    def test_invalid_severity_rejected(self):
        with self.assertRaises(ValueError):
            ax.Finding(check_id="x", target="t", title="t",
                       severity="catastrophic", description="d",
                       evidence="e", recommendation="r")

    def test_traffic_log_and_blocked(self):
        self.db.log_traffic({"ts": "2026-11-28T00:00:00+00:00", "host": "evil.example",
                             "port": 443, "allowed": False, "purpose": "x"})
        self.db.log_traffic({"ts": "2026-11-28T00:01:00+00:00", "host": "lab.example",
                             "port": 443, "allowed": True, "purpose": "x"})
        blocked = self.db.blocked_attempts()
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0]["host"], "evil.example")

    def test_summary(self):
        self.db.add_finding(self._finding("medium"))
        summary = self.db.summary()
        self.assertEqual(summary["total_findings"], 1)
        self.assertEqual(summary["engagement"], "test-eng")

    def test_task_recording(self):
        task = ax.Task(task_id="recon-01", phase="recon", name="Resolve",
                       description="d", check="dns_resolve", target="lab.example",
                       status="done", result="ok")
        self.db.add_task(task)
        self.assertEqual(self.db.task_summary(), {"done": 1})


class TestRunner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        _, self.scope = make_scope(self.tmp.name)
        self.db = ax.FindingsDB(os.path.join(self.tmp.name, "f.db"),
                                engagement="test-eng")
        self.addCleanup(self.db.close)
        self.gov = ax.Governor(self.scope, db=self.db)

    def test_run_plan_stores_findings(self):
        tasks = ax.build_plan("lab.example", "quick", self.scope)
        transports = {
            "resolver": lambda h: ["10.0.0.5"],
            "connector": lambda h, p, timeout=5: (_ for _ in ()).throw(
                ConnectionRefusedError()),
            "fetcher": fake_http(200, {}),
        }
        counts = ax.run_plan(tasks, self.gov, self.db, transports=transports)
        self.assertEqual(counts["done"], len(tasks))
        self.assertEqual(counts["blocked"], 0)
        self.assertGreater(self.db.summary()["total_findings"], 0)

    def test_run_plan_records_blocked_task(self):
        task = ax.Task(task_id="x-01", phase="recon", name="Bad",
                       description="d", check="dns_resolve",
                       target="evil.example")
        counts = ax.run_plan([task], self.gov, self.db)
        self.assertEqual(counts["blocked"], 1)
        self.assertEqual(self.db.task_summary(), {"blocked": 1})

    def test_run_plan_unknown_check_fails_gracefully(self):
        task = ax.Task(task_id="x-01", phase="recon", name="Bad",
                       description="d", check="nope_check",
                       target="lab.example")
        counts = ax.run_plan([task], self.gov, self.db)
        self.assertEqual(counts["failed"], 1)


class TestReport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = ax.FindingsDB(os.path.join(self.tmp.name, "f.db"),
                                engagement="test-eng")
        self.addCleanup(self.db.close)
        self.db.add_finding(ax.Finding(
            check_id="http_headers", target="lab.example:443",
            title="Missing Content-Security-Policy header", severity="medium",
            description="d", evidence="GET -> 200, no CSP",
            recommendation="Add CSP."))

    def test_markdown_report_contents(self):
        text = ax.generate_report_markdown(self.db)
        self.assertIn("# ArtexSeeker Report", text)
        self.assertIn("Missing Content-Security-Policy", text)
        self.assertIn("GET -> 200, no CSP", text)
        self.assertIn("Medium: 1", text)
        self.assertIn(ax.AUTHORIZED_USE_NOTICE, text)

    def test_json_report_contents(self):
        data = ax.generate_report_json(self.db)
        self.assertEqual(data["tool"], "ArtexSeeker")
        self.assertEqual(len(data["findings"]), 1)
        self.assertEqual(data["summary"]["total_findings"], 1)

    def test_empty_report(self):
        empty = ax.FindingsDB(os.path.join(self.tmp.name, "e.db"),
                              engagement="empty-eng")
        try:
            text = ax.generate_report_markdown(empty)
            self.assertIn("No findings recorded.", text)
        finally:
            empty.close()


class TestCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.scope_path, self.scope = make_scope(self.tmp.name)

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ax.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as ctx:
            ax.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_init_scope_cli(self):
        out = os.path.join(self.tmp.name, "s.json")
        code, stdout, _ = self._run_cli(
            ["init-scope", "--host", "127.0.0.1", "--ports", "80,443",
             "--out", out])
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(out))

    def test_plan_cli(self):
        code, stdout, _ = self._run_cli(
            ["plan", "--scope", self.scope_path, "--target", "lab.example",
             "--goal", "web"])
        self.assertEqual(code, 0)
        self.assertIn("Plan for lab.example", stdout)

    def test_plan_cli_out_of_scope(self):
        code, _, err = self._run_cli(
            ["plan", "--scope", self.scope_path, "--target", "nope.example",
             "--goal", "web"])
        self.assertEqual(code, 2)

    def test_run_cli_requires_confirmation(self):
        code, _, err = self._run_cli(
            ["run", "--scope", self.scope_path, "--target", "lab.example",
             "--goal", "quick"])
        self.assertEqual(code, 2)
        self.assertIn("confirm-authorized", err)

    def test_govern_check_allowed(self):
        code, stdout, _ = self._run_cli(
            ["govern", "--scope", self.scope_path, "--check", "lab.example:443"])
        self.assertEqual(code, 0)
        self.assertIn("ALLOWED", stdout)

    def test_govern_check_blocked(self):
        code, stdout, _ = self._run_cli(
            ["govern", "--scope", self.scope_path, "--check", "evil.example:443"])
        self.assertEqual(code, 1)
        self.assertIn("BLOCKED", stdout)

    def test_govern_policy_listing(self):
        code, stdout, _ = self._run_cli(["govern", "--scope", self.scope_path])
        self.assertEqual(code, 0)
        self.assertIn("lab.example", stdout)

    def test_report_cli_missing_db(self):
        code, _, err = self._run_cli(
            ["report", "--db", os.path.join(self.tmp.name, "no.db")])
        self.assertEqual(code, 2)

    def test_report_and_status_cli_roundtrip(self):
        db_path = os.path.join(self.tmp.name, "f.db")
        with ax.FindingsDB(db_path, engagement="test-eng") as db:
            db.add_finding(ax.Finding(
                check_id="http_headers", target="lab.example:443",
                title="Missing X-Frame-Options header", severity="medium",
                description="d", evidence="e", recommendation="r"))
        code, stdout, _ = self._run_cli(
            ["report", "--db", db_path, "--engagement", "test-eng"])
        self.assertEqual(code, 0)
        self.assertIn("Missing X-Frame-Options", stdout)
        code, stdout, _ = self._run_cli(
            ["status", "--db", db_path, "--engagement", "test-eng"])
        self.assertEqual(code, 0)
        self.assertIn("Total findings: 1", stdout)


if __name__ == "__main__":
    unittest.main()
