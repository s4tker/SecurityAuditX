#!/usr/bin/env python3
"""Validate an audit findings file and render SECURITY-AUDIT.md.

The findings file is JSON written by Claude during the audit (schema in
references/report-format.md). This script:
  1. validates statuses, severities and required fields,
  2. refuses "confirmed" findings without evidence and verification,
  3. redacts anything that looks like a secret in every text field,
  4. renders templates/audit-report.md.

SECURITY-AUDIT.md is the only file SecurityAuditX writes inside the audited
project. An existing report is never overwritten without --overwrite.

Usage:
    python3 render_report.py findings.json [--out PATH] [--overwrite]
    python3 render_report.py findings.json --validate-only
    python3 render_report.py --print-example
Exit codes: 0 = ok, 2 = validation or usage error.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import VERSION, die, redact_text  # noqa: E402

STATUSES = ["confirmed", "potential", "not-reproducible", "false-positive", "not-verified", "not-applicable"]
SEVERITIES = ["critical", "high", "medium", "low", "informational"]
MODES = ["static", "dynamic", "controlled"]
MODULE_STATES = ["executed", "partial", "not-applicable", "skipped"]
TEST_STATES = ["performed", "pending", "blocked"]
NEEDS_SEVERITY = {"confirmed", "potential", "not-verified"}
TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "audit-report.md"

EXAMPLE = {
    "project": {"name": "example-shop", "path": "/path/to/example-shop", "commit": "abc1234"},
    "audit": {"date": "2026-01-15", "mode": "static", "environment": "none (static analysis)",
              "scope": "Repository source code at commit abc1234"},
    "technologies": {"languages": ["TypeScript"], "frameworks": ["NestJS", "Angular"],
                     "databases": ["PostgreSQL"], "auth": ["@nestjs/jwt"], "payments": ["Stripe"]},
    "modules": [
        {"id": "access-control", "status": "executed", "reason": "Backend with object IDs in routes"},
        {"id": "payment-integrity", "status": "partial", "reason": "Static only; no sandbox provided"},
    ],
    "findings": [{
        "id": "SA-001",
        "title": "Orders can be read by any authenticated user",
        "module": "access-control",
        "status": "potential",
        "severity": "high",
        "severity_rationale": "Any logged-in user could read other customers' orders (personal data) by changing a numeric ID.",
        "locations": [{"file": "src/orders/orders.controller.ts", "line": 42}],
        "description": "findOne(id) loads the order by ID without filtering by the current user.",
        "evidence": ["orders.controller.ts:42 `return this.orders.findOne(+id)`; no ownership check in service or guard."],
        "verification": "",
        "reproduction": ["Log in as user A, create an order", "Log in as user B, GET /api/orders/<A's id>"],
        "impact": "Disclosure of other users' orders (names, addresses).",
        "recommendation": "Scope the query to the authenticated user or add a policy check; return 404 for foreign IDs.",
        "references": ["CWE-639", "OWASP API1:2023"],
    }],
    "tests": [
        {"id": "T-01", "module": "access-control", "type": "static", "state": "performed",
         "description": "Review of all routes with object IDs", "result": "1 potential issue"},
        {"id": "T-02", "module": "access-control", "type": "dynamic", "state": "pending",
         "description": "Two-user IDOR test on /api/orders/:id", "result": "", "notes": "Needs a test environment and two accounts"},
    ],
    "limitations": ["No running environment was provided; dynamic tests are pending."],
}


def validate(data: dict) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(data, dict):
        return ["top level must be a JSON object"], warnings
    project = data.get("project") or {}
    if not project.get("name"):
        errors.append("project.name is required")
    audit = data.get("audit") or {}
    mode = audit.get("mode")
    if mode not in MODES:
        errors.append(f"audit.mode must be one of {MODES}")
    if audit.get("date"):
        try:
            dt.date.fromisoformat(str(audit["date"]))
        except ValueError:
            errors.append("audit.date must be YYYY-MM-DD")
    for i, m in enumerate(data.get("modules") or []):
        if m.get("status") not in MODULE_STATES:
            errors.append(f"modules[{i}].status must be one of {MODULE_STATES}")
        if m.get("status") in ("not-applicable", "skipped", "partial") and not m.get("reason"):
            errors.append(f"modules[{i}] ({m.get('id')}): a reason is required for status {m.get('status')}")
    seen_ids = set()
    for i, f in enumerate(data.get("findings") or []):
        where = f"findings[{i}] ({f.get('id', '?')})"
        if not f.get("id"):
            errors.append(f"{where}: id is required")
        elif f["id"] in seen_ids:
            errors.append(f"{where}: duplicate id")
        seen_ids.add(f.get("id"))
        for field in ("title", "module", "status"):
            if not f.get(field):
                errors.append(f"{where}: {field} is required")
        status = f.get("status")
        if status and status not in STATUSES:
            errors.append(f"{where}: status must be one of {STATUSES}")
        sev = f.get("severity")
        if status in NEEDS_SEVERITY:
            if sev not in SEVERITIES:
                errors.append(f"{where}: severity must be one of {SEVERITIES} for status {status}")
            if not f.get("severity_rationale"):
                errors.append(f"{where}: severity_rationale is required (explain why this severity)")
            if not f.get("recommendation"):
                errors.append(f"{where}: recommendation is required")
        elif sev and sev not in SEVERITIES:
            errors.append(f"{where}: unknown severity '{sev}'")
        if status == "confirmed":
            if not f.get("evidence"):
                errors.append(f"{where}: a confirmed finding needs evidence")
            if not f.get("verification"):
                errors.append(f"{where}: a confirmed finding needs 'verification' (how it was confirmed)")
            if not f.get("reproduction"):
                errors.append(f"{where}: a confirmed finding needs reproduction steps")
            if mode == "static" and f.get("module") in ("access-control", "payment-integrity", "injection-testing"):
                warnings.append(f"{where}: confirmed during a static audit; make sure 'verification' shows a real proof, "
                                "not only a suspicious pattern")
        if status in ("false-positive", "not-reproducible", "not-verified", "not-applicable") and not (
                f.get("notes") or f.get("description") or f.get("verification")):
            errors.append(f"{where}: explain the status in notes or description")
        if status in ("confirmed", "potential") and not f.get("locations") and not f.get("endpoint"):
            warnings.append(f"{where}: no locations (file/line) or endpoint given")
        for j, loc in enumerate(f.get("locations") or []):
            if not isinstance(loc, dict) or not loc.get("file"):
                errors.append(f"{where}: locations[{j}] needs a file")
    for i, t in enumerate(data.get("tests") or []):
        if t.get("state") not in TEST_STATES:
            errors.append(f"tests[{i}].state must be one of {TEST_STATES}")
        if t.get("type") not in MODES:
            errors.append(f"tests[{i}].type must be one of {MODES}")
    if not data.get("limitations"):
        errors.append("limitations must list at least one limitation (every audit has some)")
    return errors, warnings


def redact_all(obj):
    total = 0

    def walk(o):
        nonlocal total
        if isinstance(o, str):
            new, n = redact_text(o)
            total += n
            return new
        if isinstance(o, list):
            return [walk(x) for x in o]
        if isinstance(o, dict):
            return {k: walk(v) for k, v in o.items()}
        return o

    return walk(obj), total


def md_escape_cell(text) -> str:
    return str(text if text not in (None, "") else "-").replace("|", "\\|").replace("\n", " ")


def as_list(value) -> list:
    if value in (None, ""):
        return []
    return value if isinstance(value, list) else [value]


def render(data: dict) -> str:
    project = data.get("project", {})
    audit = data.get("audit", {})
    findings = data.get("findings") or []
    sev_order = {s: i for i, s in enumerate(SEVERITIES)}
    stat_order = {s: i for i, s in enumerate(STATUSES)}
    findings = sorted(findings, key=lambda f: (stat_order.get(f.get("status"), 99),
                                               sev_order.get(f.get("severity"), 99), f.get("id", "")))

    # Summary
    table = ["| Severity | " + " | ".join(s.replace("-", " ").capitalize() for s in STATUSES[:5]) + " |",
             "|---|" + "---|" * 5]
    for sev in SEVERITIES:
        counts = [sum(1 for f in findings if f.get("severity") == sev and f.get("status") == st) for st in STATUSES[:5]]
        table.append(f"| {sev.capitalize()} | " + " | ".join(str(c) for c in counts) + " |")
    confirmed = [f for f in findings if f.get("status") == "confirmed"]
    potential = [f for f in findings if f.get("status") == "potential"]
    tests = data.get("tests") or []
    performed = sum(1 for t in tests if t.get("state") == "performed")
    pending = sum(1 for t in tests if t.get("state") != "performed")
    headline = (f"{len(confirmed)} confirmed and {len(potential)} potential finding(s). "
                f"{performed} test(s) performed, {pending} pending or blocked.")
    top = [f for f in confirmed + potential if f.get("severity") in ("critical", "high")]
    summary = [headline, ""]
    if data.get("summary"):
        summary += [str(data["summary"]), ""]
    summary += table
    if top:
        summary += ["", "**Most important:**", ""]
        summary += [f"- **{f['id']}** ({f.get('severity', '').capitalize()}, {f['status']}): {f['title']}" for f in top]

    # Technologies
    tech = data.get("technologies") or {}
    tech_lines = []
    for key, label in (("languages", "Languages"), ("frameworks", "Frameworks"), ("databases", "Databases"),
                       ("auth", "Authentication"), ("payments", "Payments"), ("other", "Other")):
        if tech.get(key):
            tech_lines.append(f"- **{label}:** {', '.join(map(str, as_list(tech[key])))}")
    if not tech_lines:
        tech_lines = ["- Not recorded."]

    # Modules
    mods = data.get("modules") or []
    mod_lines = ["| Module | Status | Notes |", "|---|---|---|"]
    mod_lines += [f"| {md_escape_cell(m.get('id'))} | {md_escape_cell(m.get('status'))} | {md_escape_cell(m.get('reason'))} |"
                  for m in mods] or ["| - | - | - |"]

    # Findings
    fl = []
    if findings:
        fl += ["| ID | Title | Module | Severity | Status |", "|---|---|---|---|---|"]
        fl += [f"| {md_escape_cell(f.get('id'))} | {md_escape_cell(f.get('title'))} | {md_escape_cell(f.get('module'))} | "
               f"{md_escape_cell((f.get('severity') or 'n/a').capitalize())} | {md_escape_cell(f.get('status'))} |"
               for f in findings]
        for f in findings:
            fl += ["", f"### {f.get('id')}: {f.get('title')}", ""]
            fl.append(f"- **Module:** {f.get('module')}")
            fl.append(f"- **Status:** {f.get('status')}")
            fl.append(f"- **Severity:** {(f.get('severity') or 'n/a').capitalize()}")
            if f.get("severity_rationale"):
                fl.append(f"- **Why this severity:** {f['severity_rationale']}")
            locs = as_list(f.get("locations"))
            if locs:
                fl.append("- **Affected:** " + ", ".join(
                    f"`{l.get('file')}{':' + str(l['line']) if l.get('line') else ''}`" for l in locs if isinstance(l, dict)))
            if f.get("endpoint"):
                fl.append(f"- **Endpoint:** `{f['endpoint']}`")
            if f.get("references"):
                fl.append(f"- **References:** {', '.join(map(str, as_list(f['references'])))}")
            for key, label in (("description", "Description"), ("impact", "Impact"), ("verification", "How it was verified"),
                               ("recommendation", "Recommendation"), ("notes", "Notes")):
                if f.get(key):
                    fl += ["", f"**{label}.** {f[key]}"]
            if f.get("evidence"):
                fl += ["", "**Evidence.**", ""] + [f"- {e}" for e in as_list(f["evidence"])]
            if f.get("reproduction"):
                fl += ["", "**Reproduction.**", ""] + [f"{n}. {s}" for n, s in enumerate(as_list(f["reproduction"]), 1)]
    else:
        fl.append("No findings recorded.")

    # Tests
    tl = []
    for state, label in (("performed", "Performed"), ("pending", "Pending"), ("blocked", "Blocked")):
        rows = [t for t in tests if t.get("state") == state]
        if not rows:
            continue
        tl += [f"**{label}**", "", "| ID | Module | Type | Description | Result / notes |", "|---|---|---|---|---|"]
        tl += [f"| {md_escape_cell(t.get('id'))} | {md_escape_cell(t.get('module'))} | {md_escape_cell(t.get('type'))} | "
               f"{md_escape_cell(t.get('description'))} | {md_escape_cell(' '.join(filter(None, [t.get('result'), t.get('notes')])))} |"
               for t in rows]
        tl.append("")
    if not tl:
        tl = ["No tests recorded."]

    limits = [f"- {x}" for x in as_list(data.get("limitations"))]

    values = {
        "project_name": project.get("name", ""),
        "project_path": project.get("path", ""),
        "project_commit": project.get("commit") or "not recorded",
        "audit_date": audit.get("date") or dt.date.today().isoformat(),
        "auditor": audit.get("auditor") or "SecurityAuditX skill for Claude Code (AI-assisted); review before acting",
        "audit_mode": audit.get("mode", ""),
        "environment": audit.get("environment") or "none",
        "scope": audit.get("scope") or "not recorded",
        "tool_version": VERSION,
        "summary": "\n".join(summary),
        "technologies": "\n".join(tech_lines),
        "modules": "\n".join(mod_lines),
        "findings": "\n".join(fl),
        "tests": "\n".join(tl).rstrip(),
        "limitations": "\n".join(limits),
    }
    text = TEMPLATE.read_text(encoding="utf-8")
    for key, value in values.items():
        text = text.replace("{{" + key + "}}", str(value))
    return text


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate findings and render SECURITY-AUDIT.md.")
    parser.add_argument("findings", nargs="?", help="Findings JSON file")
    parser.add_argument("--out", help="Output path (default: <project.path>/SECURITY-AUDIT.md)")
    parser.add_argument("--overwrite", action="store_true", help="Replace an existing report")
    parser.add_argument("--validate-only", action="store_true")
    parser.add_argument("--stdout", action="store_true", help="Print the report instead of writing it")
    parser.add_argument("--print-example", action="store_true", help="Print an example findings file")
    args = parser.parse_args()

    if args.print_example:
        print(json.dumps(EXAMPLE, indent=2))
        return
    if not args.findings:
        parser.error("findings file is required")
    try:
        data = json.loads(Path(args.findings).read_text(encoding="utf-8"))
    except FileNotFoundError:
        die(f"findings file not found: {args.findings}")
    except json.JSONDecodeError as exc:
        die(f"findings file is not valid JSON: {exc}")

    errors, warnings = validate(data)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    if errors:
        for e in errors:
            print(f"invalid: {e}", file=sys.stderr)
        die(f"{len(errors)} validation error(s); report not written")
    data, redactions = redact_all(data)
    if redactions:
        print(f"note: redacted {redactions} secret-like value(s) in the findings", file=sys.stderr)
    if args.validate_only:
        print("valid")
        return
    report = render(data)
    if args.stdout:
        print(report)
        return
    if args.out:
        out = Path(args.out).expanduser()
    else:
        project_path = (data.get("project") or {}).get("path")
        if not project_path or not Path(project_path).is_dir():
            die("project.path is missing or not a directory; pass --out")
        out = Path(project_path) / "SECURITY-AUDIT.md"
    if out.exists() and not args.overwrite:
        die(f"{out} already exists. Ask the user, then rerun with --overwrite (or choose --out).")
    out.write_text(report, encoding="utf-8")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
