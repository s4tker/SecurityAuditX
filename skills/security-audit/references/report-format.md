# Findings File Format

`render_report.py` reads a JSON file and writes `SECURITY-AUDIT.md`.
Print a complete example with:

```
python3 "${CLAUDE_SKILL_DIR}/scripts/render_report.py" --print-example
```

## Top level

| Key | Required | Content |
|---|---|---|
| `project` | yes | `name` (required), `path` (where the report is written), `commit` |
| `audit` | yes | `date` (YYYY-MM-DD), `mode` (`static`/`dynamic`/`controlled`), `environment`, `scope`, `auditor` |
| `summary` | no | One paragraph in plain language |
| `technologies` | no | `languages`, `frameworks`, `databases`, `auth`, `payments`, `other` (lists) |
| `modules` | yes | `[{id, status: executed/partial/not-applicable/skipped, reason}]`; reason required unless executed |
| `findings` | yes (may be empty) | see below |
| `tests` | yes | `[{id, module, type: static/dynamic/controlled, state: performed/pending/blocked, description, result, notes}]` |
| `limitations` | yes | at least one item |

## Finding

```json
{
  "id": "SA-003",
  "title": "Any user can read any order",
  "module": "access-control",
  "status": "confirmed",
  "severity": "high",
  "severity_rationale": "Exposes other customers' addresses; needs only a normal account.",
  "locations": [{"file": "src/orders/orders.controller.ts", "line": 42}],
  "endpoint": "GET /api/orders/:id",
  "description": "...",
  "evidence": ["http_probe: user_b GET /api/orders/101 (owned by user_a) → 200, body sha256 9f2c… identical to owner's"],
  "verification": "Dynamic test T-07 with two test accounts on the local environment, 2026-01-15.",
  "reproduction": ["Log in as test user A ...", "..."],
  "impact": "...",
  "recommendation": "...",
  "references": ["CWE-639", "OWASP API1:2023"],
  "notes": ""
}
```

Validation rules:

- `status` ∈ confirmed, potential, not-reproducible, false-positive,
  not-verified, not-applicable.
- `severity` ∈ critical, high, medium, low, informational; required with
  `severity_rationale` and `recommendation` for confirmed, potential and
  not-verified.
- `confirmed` requires `evidence`, `verification` and `reproduction`.
- false-positive / not-reproducible / not-verified / not-applicable require
  an explanation (`notes`, `description` or `verification`).
- Every string is passed through secret redaction before rendering.
