"""Technology detection, module selection, route listing and pattern rules."""
from __future__ import annotations

import unittest

from helpers import LABS, run_json

EXPECTED_PATTERNS = {
    "express-shop": {
        "AC-OBJECT-BY-REQUEST-ID", "AC-MASS-ASSIGNMENT", "AC-ROLE-FROM-CLIENT", "AUTH-JWT-NO-VERIFY",
        "AUTH-HARDCODED-JWT-SECRET", "AUTH-INSECURE-COOKIE", "AUTH-PLAINTEXT-PASSWORD-COMPARE",
        "INJ-SQL-STRING-BUILD", "INJ-COMMAND", "INJ-PATH-TRAVERSAL", "CFG-CORS-PERMISSIVE",
        "CFG-ERROR-DETAILS-LEAK", "CFG-NO-SECURITY-HEADERS-LIB", "CFG-NO-RATE-LIMIT-LIB",
        "PAY-NO-IDEMPOTENCY-KEY", "PAY-WEBHOOK-NO-SIGNATURE", "PAY-AMOUNT-FROM-CLIENT", "PAY-STATE-NOT-CHECKED",
    },
    "flask-notes": {
        "INJ-SQL-STRING-BUILD", "INJ-COMMAND", "INJ-PATH-TRAVERSAL", "INJ-DESERIALIZATION",
        "INJ-XSS-RAW-HTML", "CFG-DEBUG-ENABLED", "CFG-CORS-PERMISSIVE", "CFG-ERROR-DETAILS-LEAK",
        "AUTH-INSECURE-COOKIE",
    },
    "laravel-orders": {
        "AC-OBJECT-BY-REQUEST-ID", "AC-MASS-ASSIGNMENT", "INJ-SQL-STRING-BUILD", "INJ-COMMAND",
        "INJ-DESERIALIZATION", "INJ-XSS-RAW-HTML", "CFG-CORS-PERMISSIVE", "PAY-NO-IDEMPOTENCY-KEY",
        "PAY-WEBHOOK-NO-SIGNATURE", "PAY-AMOUNT-FROM-CLIENT",
    },
    "nest-angular": {
        "AC-OBJECT-BY-REQUEST-ID", "AC-MASS-ASSIGNMENT", "AC-CLIENT-SIDE-ONLY-GUARD", "AUTH-JWT-NO-VERIFY",
        "AUTH-TOKEN-IN-LOCALSTORAGE", "INJ-XSS-RAW-HTML", "CFG-SOURCEMAP-PRODUCTION",
    },
    "react-spa": {
        "INJ-XSS-RAW-HTML", "AUTH-TOKEN-IN-LOCALSTORAGE", "AUTH-INSECURE-RANDOM-TOKEN", "AC-CLIENT-SIDE-ONLY-GUARD",
    },
}


class StackDetectionTests(unittest.TestCase):
    def detect(self, lab):
        return run_json("detect_stack.py", str(LABS / lab))

    def test_express(self):
        d = self.detect("express-shop")
        self.assertIn("Express", d["frameworks"])
        self.assertIn("MySQL", d["databases"])
        self.assertIn("Stripe", d["payments"])
        self.assertIn("Node.js", d["languages"])
        self.assertEqual(d["backend"], ["Express"])

    def test_flask(self):
        d = self.detect("flask-notes")
        self.assertEqual(d["frameworks"], ["Flask"])
        self.assertIn("Python", d["languages"])
        self.assertIn("Flask-Login", d["auth"])

    def test_laravel(self):
        d = self.detect("laravel-orders")
        self.assertIn("Laravel", d["frameworks"])
        self.assertIn("PHP", d["languages"])
        self.assertIn("Laravel Sanctum", d["auth"])

    def test_nest_angular_components(self):
        d = self.detect("nest-angular")
        roles = {c["path"]: c["role"] for c in d["components"]}
        self.assertEqual(roles.get("backend"), "backend")
        self.assertEqual(roles.get("frontend"), "frontend")
        self.assertEqual(d["frontend"], ["Angular"])
        self.assertEqual(d["backend"], ["NestJS"])
        self.assertIn("PostgreSQL", d["databases"])

    def test_react(self):
        d = self.detect("react-spa")
        self.assertEqual(d["frontend"], ["React"])
        self.assertEqual(d["backend"], [])

    def test_payment_module_not_applicable_without_payment_code(self):
        mods = {m["id"]: m for m in self.detect("react-spa")["modules"]}
        self.assertFalse(mods["payment-integrity"]["applicable"])
        self.assertTrue(mods["payment-integrity"]["reason"])
        self.assertTrue(mods["secrets-exposure"]["applicable"])

    def test_payment_module_applicable_with_sdk(self):
        mods = {m["id"]: m for m in self.detect("express-shop")["modules"]}
        self.assertTrue(mods["payment-integrity"]["applicable"])

    def test_only_the_six_security_modules(self):
        ids = {m["id"] for m in self.detect("express-shop")["modules"]}
        self.assertEqual(ids, {"access-control", "secrets-exposure", "payment-integrity", "authentication",
                               "injection-testing", "configuration"})

    def test_empty_project(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            d = run_json("detect_stack.py", tmp)
            self.assertEqual(d["frameworks"], [])
            mods = {m["id"]: m["applicable"] for m in d["modules"]}
            self.assertTrue(mods["secrets-exposure"])
            self.assertFalse(mods["injection-testing"])


class PatternTests(unittest.TestCase):
    def test_expected_rules_fire_on_each_lab(self):
        for lab, expected in EXPECTED_PATTERNS.items():
            with self.subTest(lab=lab):
                found = {f["rule_id"] for f in run_json("scan_patterns.py", str(LABS / lab))["findings"]}
                self.assertEqual(expected - found, set(), f"missed in {lab}")

    def test_sql_lines_detected(self):
        """Regression: a single quote inside a double-quoted SQL string must not hide concatenation."""
        cases = {"express-shop": {("src/app.js", 24), ("src/app.js", 65)},
                 "flask-notes": {("app.py", 27), ("app.py", 35)},
                 "laravel-orders": {("app/Http/Controllers/OrderController.php", 26)}}
        for lab, expected in cases.items():
            with self.subTest(lab=lab):
                found = {(f["file"], f["line"]) for f in run_json("scan_patterns.py", str(LABS / lab))["findings"]
                         if f["rule_id"] == "INJ-SQL-STRING-BUILD"}
                self.assertEqual(expected - found, set())

    def test_every_finding_is_only_potential(self):
        d = run_json("scan_patterns.py", str(LABS / "express-shop"))
        self.assertTrue(d["findings"])
        self.assertEqual({f["status"] for f in d["findings"]}, {"potential"})

    def test_clean_control_project_has_no_findings(self):
        d = run_json("scan_patterns.py", str(LABS / "clean-express"))
        self.assertEqual([f["rule_id"] for f in d["findings"]], [])

    def test_module_filter(self):
        d = run_json("scan_patterns.py", str(LABS / "express-shop"), "--module", "payment-integrity")
        self.assertEqual({f["module"] for f in d["findings"]}, {"payment-integrity"})

    def test_findings_have_location_and_advice(self):
        for f in run_json("scan_patterns.py", str(LABS / "flask-notes"))["findings"]:
            self.assertTrue(f["advice"])
            self.assertTrue(f["cwe"].startswith("CWE-"))
            if f["file"]:
                self.assertIsInstance(f["line"], int)

    def test_rule_catalogue(self):
        catalogue = run_json("scan_patterns.py", "--list-rules")
        self.assertGreaterEqual(len(catalogue), 25)
        self.assertEqual({r["module"] for r in catalogue.values()},
                         {"access-control", "authentication", "injection-testing", "configuration",
                          "payment-integrity"})


class RouteTests(unittest.TestCase):
    def routes(self, lab):
        return run_json("list_routes.py", str(LABS / lab))["routes"]

    def test_express_routes_and_tags(self):
        routes = {(r["method"], r["path"]): r for r in self.routes("express-shop")}
        self.assertIn(("GET", "/api/orders/:id"), routes)
        self.assertIn("object-id", routes[("GET", "/api/orders/:id")]["tags"])
        self.assertIn("webhook", routes[("POST", "/api/payments/webhook")]["tags"])
        self.assertEqual(routes[("POST", "/api/payments/webhook")]["auth_hint"], "none-seen")

    def test_nest_controller_prefix(self):
        paths = {(r["method"], r["path"]) for r in self.routes("nest-angular") if r["framework"] == "NestJS"}
        self.assertIn(("GET", "/users/:id"), paths)
        self.assertIn(("PATCH", "/users/:id"), paths)

    def test_flask_methods_and_login_required(self):
        routes = {(r["method"], r["path"]): r for r in self.routes("flask-notes")}
        self.assertIn(("POST", "/admin/backup"), routes)
        self.assertEqual(routes[("GET", "/notes/<int:note_id>")]["auth_hint"], "on-route")
        self.assertEqual(routes[("GET", "/search")]["auth_hint"], "none-seen")

    def test_laravel_middleware(self):
        routes = {(r["method"], r["path"]): r for r in self.routes("laravel-orders")}
        self.assertEqual(routes[("PUT", "/orders/{id}")]["auth_hint"], "on-route")

    def test_client_routes(self):
        kinds = {(r["framework"], r["path"]) for r in self.routes("react-spa")}
        self.assertIn(("React Router", "/admin"), kinds)
        angular = {(r["framework"], r["path"]) for r in self.routes("nest-angular")}
        self.assertIn(("Angular", "/admin"), angular)


if __name__ == "__main__":
    unittest.main()
