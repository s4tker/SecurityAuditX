"""Secret detection, classification, redaction and git history."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from helpers import LABS, build_secrets_lab, git, run_json, run_script

import _common


class RedactionTests(unittest.TestCase):
    def test_redact_keeps_only_public_prefix(self):
        value = "sk_" + "live_abcdefghijklmnopqrstuvwx"
        out = _common.redact(value, "sk_")
        self.assertTrue(out.startswith("sk_[REDACTED"))
        self.assertNotIn(value[3:], out)
        self.assertIn(f"len={len(value)}", out)

    def test_redact_without_prefix_shows_nothing(self):
        out = _common.redact("hunter2-super-secret")
        self.assertTrue(out.startswith("[REDACTED"))
        self.assertNotIn("hunter", out)

    def test_redact_text_finds_secrets_in_free_text(self):
        s = "export STRIPE=" + "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc and db postgres://u:Sup3rS3cret@h/db"
        out, count = _common.redact_text(s)
        self.assertEqual(count, 2)
        self.assertNotIn("4eC39HqLyjWDarjtT1zdp7dc", out)
        self.assertNotIn("Sup3rS3cret", out)

    def test_redact_text_leaves_placeholders(self):
        s = 'password = "changeme"'
        out, count = _common.redact_text(s)
        self.assertEqual((out, count), (s, 0))

    def test_fingerprint_is_stable(self):
        self.assertEqual(_common.fingerprint("abc"), _common.fingerprint("abc"))
        self.assertNotEqual(_common.fingerprint("abc"), _common.fingerprint("abd"))

    def test_classification(self):
        c = _common.classify_secret
        self.assertEqual(c("process.env.JWT_SECRET", "SEC-GENERIC-ASSIGNMENT"), "reference")
        self.assertEqual(c("your-api-key-here", "SEC-GENERIC-ASSIGNMENT"), "placeholder")
        self.assertEqual(c("^9.0.2", "SEC-GENERIC-ASSIGNMENT"), "placeholder")
        self.assertEqual(c("SA_TOKEN_USER_A", "SEC-GENERIC-ASSIGNMENT"), "reference")
        self.assertEqual(c("Q7XK2M4N8P1R5T3VWQ", "SEC-GENERIC-ASSIGNMENT"), "likely-real")
        self.assertEqual(c("AKIAIOSFODNN7EXAMPLE", "SEC-AWS-ACCESS-KEY-ID"), "placeholder")
        self.assertEqual(c("sk_" + "test_abcdefghijklmnop", "SEC-STRIPE-SECRET-KEY"), "test-credential")
        self.assertEqual(c("Zq8Rw3Tx6Yv9Bn2Mk5Lp7Jh4", "SEC-GENERIC-ASSIGNMENT"), "likely-real")


class ScanSecretsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "lab"
        self.secrets = build_secrets_lab(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, *args):
        proc = run_script("scan_secrets.py", str(self.root), *args)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout, json.loads(proc.stdout)

    def test_detects_provider_secrets(self):
        _, d = self.scan()
        rules = {f["rule_id"] for f in d["findings"]}
        for rule in ("SEC-AWS-ACCESS-KEY-ID", "SEC-AWS-SECRET-KEY", "SEC-STRIPE-SECRET-KEY",
                     "SEC-GITHUB-TOKEN", "SEC-DB-URL-CREDENTIALS", "SEC-GENERIC-ASSIGNMENT", "SEC-PRIVATE-KEY"):
            self.assertIn(rule, rules)

    def test_output_never_contains_secret_values(self):
        raw, _ = self.scan("--include-placeholders")
        for name, value in self.secrets.items():
            check = value[4:] if value.startswith(("sk_", "ghp_", "AKIA")) else value
            self.assertNotIn(check, raw, f"{name} leaked")
        self.assertNotIn("MIIBfakefakefake", raw)

    def test_placeholders_hidden_by_default(self):
        _, d = self.scan()
        files = {f["file"] for f in d["findings"]}
        self.assertNotIn(".env.example", files)
        self.assertNotIn("package.json", files)
        self.assertFalse(any(f["classification"] in ("placeholder", "reference") for f in d["findings"]))
        _, d_all = self.scan("--include-placeholders")
        self.assertIn(".env.example", {f["file"] for f in d_all["findings"]})

    def test_test_credential_and_build_artifact(self):
        _, d = self.scan()
        test_keys = [f for f in d["findings"] if f["classification"] == "test-credential"]
        self.assertEqual([f["file"] for f in test_keys], ["src/billing.js"])
        self.assertEqual(test_keys[0]["severity_hint"], "low")
        gh = [f for f in d["findings"] if f["rule_id"] == "SEC-GITHUB-TOKEN"][0]
        self.assertTrue(gh["build_artifact"])

    def test_sensitive_files_and_sourcemaps(self):
        _, d = self.scan()
        sensitive = {s["file"] for s in d["sensitive_files"]}
        self.assertIn(".env", sensitive)
        self.assertIn("config/deploy.key", sensitive)
        self.assertNotIn(".env.example", sensitive)
        kinds = {s["kind"] for s in d["sourcemaps"]}
        self.assertEqual(kinds, {"map-file", "sourceMappingURL"})

    def test_git_tracking_and_history(self):
        git(self.root, "init", "-q")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-qm", "initial")
        # Remove the JWT secret from the working tree; it must still be found in history.
        (self.root / "src" / "auth.js").write_text("const jwtSecret = process.env.JWT_SECRET;\n")
        git(self.root, "commit", "-qam", "remove secret")
        (self.root / ".gitignore").write_text("*.log\n")
        _, d = self.scan("--git-history")
        env = [s for s in d["sensitive_files"] if s["file"] == ".env"][0]
        self.assertTrue(env["git_tracked"])
        hist = [h for h in d["history"] if h["file"] == "src/auth.js"]
        self.assertTrue(hist)
        self.assertFalse(hist[0]["still_in_working_tree"])
        self.assertRegex(hist[0]["commit"], r"^[0-9a-f]{10}$")
        raw = json.dumps(d)
        self.assertNotIn(self.secrets["jwt_secret"], raw)

    def test_history_flag_without_git(self):
        _, d = self.scan("--git-history")
        self.assertFalse(d["git"]["available"])
        self.assertEqual(d["history"], [])

    def test_committed_labs_have_no_provider_format_secrets(self):
        d = run_json("scan_secrets.py", str(LABS))
        rules = {f["rule_id"] for f in d["findings"]}
        for rule in ("SEC-AWS-ACCESS-KEY-ID", "SEC-STRIPE-SECRET-KEY", "SEC-GITHUB-TOKEN", "SEC-PRIVATE-KEY"):
            self.assertNotIn(rule, rules)

    def test_labs_generic_secrets_detected(self):
        d = run_json("scan_secrets.py", str(LABS / "express-shop"))
        found = {(f["file"], f["rule_id"]) for f in d["findings"]}
        self.assertIn(("src/app.js", "SEC-GENERIC-ASSIGNMENT"), found)
        self.assertIn(("src/db.js", "SEC-DB-URL-CREDENTIALS"), found)
        clean = run_json("scan_secrets.py", str(LABS / "clean-express"))
        self.assertEqual(clean["findings"], [])


if __name__ == "__main__":
    unittest.main()
