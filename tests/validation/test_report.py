"""Findings validation, classification rules, redaction and report rendering."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from helpers import fake_secrets, run_script

import render_report


def base_findings(project_path: str) -> dict:
    data = copy.deepcopy(render_report.EXAMPLE)
    data["project"]["path"] = project_path
    return data


class ValidationTests(unittest.TestCase):
    def errors(self, data):
        return render_report.validate(data)[0]

    def test_example_is_valid(self):
        self.assertEqual(self.errors(render_report.EXAMPLE), [])

    def test_unknown_status_and_severity(self):
        d = base_findings("/x")
        d["findings"][0]["status"] = "maybe"
        d["findings"][0]["severity"] = "urgent"
        errs = " ".join(self.errors(d))
        self.assertIn("status must be one of", errs)
        self.assertIn("unknown severity", errs)

    def test_confirmed_requires_evidence_verification_reproduction(self):
        d = base_findings("/x")
        f = d["findings"][0]
        f.update(status="confirmed", evidence=[], verification="", reproduction=[])
        errs = " ".join(self.errors(d))
        self.assertIn("needs evidence", errs)
        self.assertIn("needs 'verification'", errs)
        self.assertIn("reproduction", errs)

    def test_static_confirmation_of_access_control_warns(self):
        d = base_findings("/x")
        d["findings"][0].update(status="confirmed", verification="Read the full code path",
                                evidence=["x"], reproduction=["y"])
        errors, warnings = render_report.validate(d)
        self.assertEqual(errors, [])
        self.assertTrue(any("static audit" in w for w in warnings))

    def test_severity_rationale_required(self):
        d = base_findings("/x")
        d["findings"][0]["severity_rationale"] = ""
        self.assertIn("severity_rationale", " ".join(self.errors(d)))

    def test_false_positive_needs_explanation(self):
        d = base_findings("/x")
        d["findings"].append({"id": "SA-002", "title": "t", "module": "injection-testing",
                              "status": "false-positive"})
        self.assertIn("explain the status", " ".join(self.errors(d)))
        d["findings"][-1]["notes"] = "Input is cast to int before the query."
        self.assertEqual(self.errors(d), [])

    def test_duplicate_ids(self):
        d = base_findings("/x")
        d["findings"].append(copy.deepcopy(d["findings"][0]))
        self.assertIn("duplicate id", " ".join(self.errors(d)))

    def test_module_reason_and_limitations_required(self):
        d = base_findings("/x")
        d["modules"].append({"id": "payment-integrity", "status": "not-applicable"})
        d["limitations"] = []
        errs = " ".join(self.errors(d))
        self.assertIn("a reason is required", errs)
        self.assertIn("limitations", errs)

    def test_bad_date_and_mode(self):
        d = base_findings("/x")
        d["audit"]["date"] = "15/01/2026"
        d["audit"]["mode"] = "aggressive"
        errs = " ".join(self.errors(d))
        self.assertIn("YYYY-MM-DD", errs)
        self.assertIn("audit.mode", errs)


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.project = Path(self.tmp.name) / "project"
        self.project.mkdir()
        self.work = Path(self.tmp.name) / "work"
        self.work.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, data) -> Path:
        path = self.work / "findings.json"
        path.write_text(json.dumps(data))
        return path

    def test_render_writes_report_with_all_sections(self):
        proc = run_script("render_report.py", str(self.write(base_findings(str(self.project)))))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = (self.project / "SECURITY-AUDIT.md").read_text()
        for heading in ("# Security Audit Report: example-shop", "## 1. Summary", "## 2. Technologies detected",
                        "## 3. Modules", "## 4. Findings", "## 5. Tests performed and pending",
                        "## 6. Limitations", "### SA-001", "**Why this severity:**",
                        "`src/orders/orders.controller.ts:42`", "**Pending**", "**Performed**"):
            self.assertIn(heading, report)
        self.assertNotIn("{{", report)
        self.assertNotIn("Performance", report)

    def test_render_redacts_secrets_in_evidence(self):
        s = fake_secrets()
        data = base_findings(str(self.project))
        data["findings"][0]["evidence"] = [f"Found {s['stripe_live']} in config.js",
                                           f"DATABASE_URL=postgres://app:{s['db_password']}@db/app"]
        proc = run_script("render_report.py", str(self.write(data)))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("redacted 2", proc.stderr)
        report = (self.project / "SECURITY-AUDIT.md").read_text()
        self.assertNotIn(s["stripe_live"][3:], report)
        self.assertNotIn(s["db_password"], report)
        self.assertIn("[REDACTED", report)

    def test_existing_report_is_not_overwritten(self):
        (self.project / "SECURITY-AUDIT.md").write_text("previous report")
        path = self.write(base_findings(str(self.project)))
        proc = run_script("render_report.py", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("already exists", proc.stderr)
        self.assertEqual((self.project / "SECURITY-AUDIT.md").read_text(), "previous report")
        proc = run_script("render_report.py", str(path), "--overwrite")
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_invalid_findings_write_nothing(self):
        data = base_findings(str(self.project))
        data["findings"][0]["status"] = "confirmed"
        data["findings"][0]["verification"] = ""
        proc = run_script("render_report.py", str(self.write(data)))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("validation error", proc.stderr)
        self.assertFalse((self.project / "SECURITY-AUDIT.md").exists())

    def test_sorting_confirmed_first_then_severity(self):
        data = base_findings(str(self.project))
        data["findings"] = [
            {"id": "SA-1", "title": "low potential", "module": "configuration", "status": "potential",
             "severity": "low", "severity_rationale": "r", "recommendation": "r", "locations": [{"file": "a"}]},
            {"id": "SA-2", "title": "high confirmed", "module": "configuration", "status": "confirmed",
             "severity": "high", "severity_rationale": "r", "recommendation": "r", "evidence": ["e"],
             "verification": "v", "reproduction": ["s"], "locations": [{"file": "b"}]},
        ]
        proc = run_script("render_report.py", str(self.write(data)), "--stdout")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertLess(proc.stdout.index("### SA-2"), proc.stdout.index("### SA-1"))

    def test_error_handling(self):
        proc = run_script("render_report.py", str(self.work / "missing.json"))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not found", proc.stderr)
        bad = self.work / "bad.json"
        bad.write_text("{not json")
        proc = run_script("render_report.py", str(bad))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not valid JSON", proc.stderr)


if __name__ == "__main__":
    unittest.main()
