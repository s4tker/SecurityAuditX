"""Safety constraints: read-only behaviour, scope gate, refusal paths."""
from __future__ import annotations

import ast
import json
import tempfile
import unittest
from pathlib import Path

from helpers import LABS, SCRIPTS, run_script, tree_digest

import check_target

LOCAL_SCOPE = {
    "environment": "local", "base_url": "http://127.0.0.1:9", "allowed_path_prefixes": ["/api/"],
    "authorized_by": "test runner", "modes": ["dynamic"], "max_requests": 50, "max_concurrency": 5,
    "test_identities": {"a": {"token_env": "SA_T_A"}},
}


def verdict(**changes):
    scope = {**LOCAL_SCOPE, **changes}
    return check_target.validate_scope(scope, changes.pop("_mode", "dynamic"))


class ScopeGateTests(unittest.TestCase):
    def test_local_scope_allowed(self):
        self.assertTrue(verdict()["allowed"])

    def test_production_environment_refused(self):
        v = verdict(environment="production")
        self.assertFalse(v["allowed"])
        self.assertIn("Production", " ".join(v["refusal_reasons"]))

    def test_prod_like_hostname_refused_even_if_allowed(self):
        v = verdict(base_url="https://api.prod.shop.test", allowed_hosts=["api.prod.shop.test"],
                    environment="staging")
        self.assertFalse(v["allowed"])
        self.assertIn("looks like production", " ".join(v["refusal_reasons"]))

    def test_public_ip_refused_without_allowlist(self):
        v = verdict(base_url="http://8.8.8.8", environment="staging")
        self.assertFalse(v["allowed"])
        self.assertIn("public", " ".join(v["refusal_reasons"]))

    def test_unresolvable_host_refused(self):
        v = verdict(base_url="http://does-not-exist.invalid")
        self.assertFalse(v["allowed"])

    def test_missing_authorization_refused(self):
        self.assertFalse(verdict(authorized_by="")["allowed"])

    def test_mode_must_be_authorized(self):
        v = check_target.validate_scope(LOCAL_SCOPE, "controlled")
        self.assertFalse(v["allowed"])

    def test_controlled_refused_on_staging(self):
        scope = {**LOCAL_SCOPE, "environment": "staging", "modes": ["dynamic", "controlled"]}
        v = check_target.validate_scope(scope, "controlled")
        self.assertFalse(v["allowed"])

    def test_credentials_in_scope_or_url_refused(self):
        self.assertFalse(verdict(test_identities={"a": {"token_env": "X", "token": "abc"}})["allowed"])
        self.assertFalse(verdict(base_url="http://user:pw@127.0.0.1:9")["allowed"])

    def test_non_http_scheme_refused(self):
        self.assertFalse(verdict(base_url="file:///etc/passwd")["allowed"])

    def test_limits_capped(self):
        self.assertFalse(verdict(max_concurrency=500)["allowed"])
        self.assertFalse(verdict(max_requests=10**6)["allowed"])

    def test_load_mode_does_not_exist(self):
        proc = run_script("check_target.py", "--scope", "x.json", "--mode", "load")
        self.assertEqual(proc.returncode, 2)

    def test_path_scope(self):
        with self.assertRaises(check_target.ScopeError):
            check_target.check_url_in_scope(LOCAL_SCOPE, "/admin/users")
        with self.assertRaises(check_target.ScopeError):
            check_target.check_url_in_scope(LOCAL_SCOPE, "https://evil.example/api/x")
        with self.assertRaises(check_target.ScopeError):
            check_target.check_url_in_scope(LOCAL_SCOPE, "/api/../admin")
        self.assertEqual(check_target.check_url_in_scope(LOCAL_SCOPE, "/api/orders/1"),
                         "http://127.0.0.1:9/api/orders/1")

    def test_template_is_not_accepted_as_is(self):
        self.assertFalse(check_target.validate_scope(check_target.TEMPLATE, "dynamic")["allowed"])


class RefusalTests(unittest.TestCase):
    """Probes must refuse before sending anything. Port 9 (discard) is never contacted."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def scope_file(self, **changes) -> str:
        path = self.dir / "scope.json"
        path.write_text(json.dumps({**LOCAL_SCOPE, **changes}))
        return str(path)

    def plan_file(self, method="GET", path="/api/x") -> str:
        p = self.dir / "plan.json"
        p.write_text(json.dumps({"requests": [{"name": "t", "method": method, "path": path, "owner": "a"}]}))
        return str(p)

    def test_race_probe_requires_confirmation(self):
        proc = run_script("race_probe.py", "--scope", self.scope_file(), "--path", "/api/x")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("Nothing was sent", proc.stderr)

    def test_race_probe_requires_controlled_scope(self):
        proc = run_script("race_probe.py", "--scope", self.scope_file(), "--path", "/api/x", "--confirm-controlled")
        self.assertEqual(proc.returncode, 3)
        self.assertIn("scope refused", proc.stderr)

    def test_race_probe_caps_count(self):
        scope = self.scope_file(modes=["dynamic", "controlled"])
        proc = run_script("race_probe.py", "--scope", scope, "--path", "/api/x", "--confirm-controlled", "--count", "100")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not a load test", proc.stderr)

    def test_race_probe_payment_needs_sandbox(self):
        scope = self.scope_file(modes=["dynamic", "controlled"])
        proc = run_script("race_probe.py", "--scope", scope, "--path", "/api/x", "--confirm-controlled", "--payment")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("payment_sandbox", proc.stderr)

    def test_http_probe_never_sends_delete(self):
        proc = run_script("http_probe.py", "--scope", self.scope_file(), "--plan", self.plan_file("DELETE"))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("never sent", proc.stderr)

    def test_http_probe_write_needs_flag(self):
        proc = run_script("http_probe.py", "--scope", self.scope_file(), "--plan", self.plan_file("POST"))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--allow-write", proc.stderr)

    def test_http_probe_refuses_production(self):
        proc = run_script("http_probe.py", "--scope", self.scope_file(environment="production"),
                          "--plan", self.plan_file())
        self.assertEqual(proc.returncode, 3)

    def test_http_probe_out_of_scope_path(self):
        proc = run_script("http_probe.py", "--scope", self.scope_file(), "--plan", self.plan_file(path="/admin"))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("outside allowed_path_prefixes", proc.stderr)

    def test_missing_token_env(self):
        proc = run_script("http_probe.py", "--scope", self.scope_file(), "--plan", self.plan_file(),
                          env={"SA_T_A": ""})
        self.assertEqual(proc.returncode, 2)
        self.assertIn("SA_T_A", proc.stderr)


class ReadOnlyTests(unittest.TestCase):
    def test_static_scripts_do_not_modify_the_project(self):
        before = tree_digest(LABS)
        for lab in ("express-shop", "flask-notes", "laravel-orders", "nest-angular", "react-spa"):
            for script in ("detect_stack.py", "scan_secrets.py", "scan_patterns.py", "list_routes.py"):
                proc = run_script(script, str(LABS / lab))
                self.assertEqual(proc.returncode, 0, f"{script} {lab}: {proc.stderr}")
        self.assertEqual(tree_digest(LABS), before)

    def test_output_inside_project_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_script("scan_secrets.py", tmp, "--output", str(Path(tmp) / "out.json"))
            self.assertEqual(proc.returncode, 2)
            self.assertIn("refusing to write", proc.stderr)
            self.assertFalse((Path(tmp) / "out.json").exists())

    def test_nonexistent_project(self):
        for script in ("detect_stack.py", "scan_secrets.py", "scan_patterns.py", "list_routes.py"):
            proc = run_script(script, "/nonexistent/path/for/test")
            self.assertEqual(proc.returncode, 2)
            self.assertIn("does not exist", proc.stderr)


class SourceSafetyTests(unittest.TestCase):
    """Static checks on SecurityAuditX's own scripts."""

    FORBIDDEN_CALLS = {"remove", "unlink", "rmtree", "rmdir", "system", "popen", "chmod", "chown", "kill"}

    def scripts(self):
        return sorted(SCRIPTS.glob("*.py"))

    def test_no_shell_true_and_no_destructive_calls(self):
        for path in self.scripts():
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
                    self.assertNotIn(name, self.FORBIDDEN_CALLS, f"{path.name}: {name}()")
                    for kw in node.keywords:
                        if kw.arg == "shell":
                            self.fail(f"{path.name}: shell= argument used")

    def test_subprocess_only_in_secret_scanner_with_git_allowlist(self):
        def imports_subprocess(path):
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.Import) and any(a.name == "subprocess" for a in node.names):
                    return True
                if isinstance(node, ast.ImportFrom) and node.module == "subprocess":
                    return True
            return False
        users = [p.name for p in self.scripts() if imports_subprocess(p)]
        self.assertEqual(users, ["scan_secrets.py"])
        text = (SCRIPTS / "scan_secrets.py").read_text()
        self.assertIn('ALLOWED_GIT_SUBCOMMANDS = {"ls-files", "check-ignore", "log", "rev-parse"}', text)
        import scan_secrets
        with self.assertRaises(ValueError):
            scan_secrets.git_run(Path("."), "push")

    def test_network_only_in_probe_scripts(self):
        network = {p.name for p in self.scripts()
                   if any(f"import {m}" in p.read_text() for m in ("urllib.request", "socket", "http.client"))}
        self.assertEqual(network, {"_http.py", "check_headers.py", "check_target.py"})
        # check_target only resolves names; it never opens a connection.
        self.assertNotIn("connect(", (SCRIPTS / "check_target.py").read_text())

    def test_http_client_ignores_system_proxies(self):
        import urllib.request
        import _http
        # The default ProxyHandler (which reads HTTP_PROXY) must not be installed.
        proxies = [h for h in _http._OPENER.handlers if isinstance(h, urllib.request.ProxyHandler)]
        self.assertTrue(all(not h.proxies for h in proxies))

    def test_non_ascii_output_on_legacy_console(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.js").write_text("eval(userInput); // comentario → ñ ✓\n", encoding="utf-8")
            proc = run_script("scan_patterns.py", tmp, env={"PYTHONIOENCODING": "ascii"})
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("→ ñ ✓", proc.stdout)

    def test_http_client_does_not_follow_redirects(self):
        import _http
        self.assertIsNone(_http._NoRedirect().redirect_request(None, None, 302, "", {}, "http://evil.example"))


if __name__ == "__main__":
    unittest.main()
