# Usage

Open Claude Code in the root of the project you want to audit.

## Commands

If you installed SecurityAuditX as a plugin, the command is
`/securityauditx:security-audit`. If you copied the folder manually, it is
`/security-audit`. The examples below use the plugin form; the arguments
are the same in both.

The command accepts optional words in any order. Claude Code passes them to
the skill as `$ARGUMENTS`; they are not separate commands.

| You type | Result |
|---|---|
| `/securityauditx:security-audit` | Static audit with every applicable module |
| `/securityauditx:security-audit access-control` | Only access control |
| `/securityauditx:security-audit secrets-exposure` | Only secrets |
| `/securityauditx:security-audit payment-integrity` | Only payment integrity |
| `/securityauditx:security-audit authentication` | Only authentication |
| `/securityauditx:security-audit injection-testing` (or `injection`) | Only injection |
| `/securityauditx:security-audit configuration` | Only security configuration |
| `/securityauditx:security-audit authentication configuration` | Two modules |
| `/securityauditx:security-audit dynamic http://localhost:3000` | Static audit, then a dynamic test plan for that target (asks for authorization) |
| `/securityauditx:security-audit payment-integrity controlled` | Payment checks including concurrency tests (asks for authorization and a sandbox) |

## Natural-language requests

The skill is also loaded automatically when your request matches its
description, for example:

- "Do a security review of this repo before release."
- "Can a normal user call the admin endpoints?"
- "Check for hard-coded secrets and whether any were committed in the past."
- "Is our Stripe webhook verified? Can an order be paid twice?"
- "Look for SQL injection and XSS in the Flask app."
- "Test the access control of my local API at http://127.0.0.1:8000 with these two test users."

## What happens in a static audit

1. Stack detection (`detect_stack.py`) and module selection.
2. Route mapping (`list_routes.py`).
3. Secret scan (`scan_secrets.py --git-history`) and pattern scan
   (`scan_patterns.py`).
4. Claude reads the code behind each lead and classifies it.
5. Claude writes the findings JSON in `/tmp/security-audit-<project>/` and
   runs `render_report.py`, which writes `SECURITY-AUDIT.md` in the project.

Nothing else is written to your project. Intermediate files stay in the
temporary directory; delete it when you are done.

## Dynamic and controlled tests

Claude will ask you for:

1. confirmation that you own the app or are allowed to test it, and who
   authorized it,
2. the environment (local, development, test or staging) and base URL,
3. the path prefixes in scope,
4. test accounts (at least two for access control) and test data,
5. for payment tests: confirmation that the provider is in sandbox mode.

Give tokens through environment variables in your own terminal, e.g.
`! export SA_TOKEN_USER_A=...`, rather than pasting them into the chat.

Claude writes a scope file and runs `check_target.py`. If the scope is
refused (production, public host not listed, missing authorization...)
the test does not run and Claude tells you why.

Example scope (`check_target.py --print-template` prints one):

```json
{
  "environment": "local",
  "base_url": "http://127.0.0.1:3000",
  "allowed_path_prefixes": ["/api/"],
  "authorized_by": "Jane Doe (project owner)",
  "modes": ["dynamic"],
  "max_requests": 200,
  "max_concurrency": 10,
  "payment_sandbox": false,
  "test_identities": {
    "user_a": {"token_env": "SA_TOKEN_USER_A"},
    "user_b": {"token_env": "SA_TOKEN_USER_B"}
  }
}
```

## Try it on the lab

The repository includes a small vulnerable API you can run locally:

```bash
python3 tests/fixtures/labs/live-lab/server.py --port 8765
```

Then, in Claude Code inside this repository:

> Run a dynamic access-control test with security-audit against
> http://127.0.0.1:8765. It is a local lab I own. Test users: alice
> (token in SA_LAB_ALICE) and bob (SA_LAB_BOB). Orders 1 and 3 belong to
> alice, 2 and 4 to bob.

The lab tokens are `lab-token-alice` and `lab-token-bob` (fictional).
`/api/v1/...` endpoints are vulnerable; `/api/v2/...` are fixed.

## Running the scripts by hand

All scripts print JSON and have `--help`:

```bash
S=skills/security-audit/scripts
python3 $S/detect_stack.py  /path/to/project
python3 $S/list_routes.py   /path/to/project
python3 $S/scan_secrets.py  /path/to/project --git-history
python3 $S/scan_patterns.py /path/to/project --module access-control
python3 $S/scan_patterns.py --list-rules
python3 $S/check_target.py  --print-template
python3 $S/render_report.py --print-example
```

## Reading the report

- **Status** tells you how much is known: `confirmed`, `potential`,
  `not-reproducible`, `false-positive`, `not-verified`, `not-applicable`.
- **Severity** tells you how bad it is if real: Critical, High, Medium,
  Low, Informational, always with a reason.
- **Tests performed and pending** shows what still needs to be done.
- **Limitations** says what the audit did not cover.

Start with confirmed Critical/High findings, then decide which potential
ones to confirm with a dynamic test.
