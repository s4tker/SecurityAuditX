# Contributing to SecurityAuditX

Thanks for helping. SecurityAuditX is a security-only project: contributions
should help find vulnerabilities more accurately or more safely.

## Ground rules

- **Safety first.** No feature may let the skill modify the audited project,
  send data to third parties, test production by default, run destructive
  payloads, load tests or brute force. Changes to `check_target.py`, the
  probes or the hard rules in `SKILL.md` need a clear justification and tests.
- **No real secrets or personal data**, anywhere, including tests. Values in
  real provider formats (AWS, Stripe, GitHub...) must be built at runtime in
  tests (see `tests/validation/helpers.py`), not stored in files.
- **No overstated claims** in docs. Do not document features that do not exist.
- Standard library only for the scripts, so users never install anything.

## Development setup

```bash
git clone https://github.com/s4tker/SecurityAuditX.git
cd SecurityAuditX
python3 -m unittest discover -s tests/validation -t tests/validation -v
./install.sh --global --link   # use your working copy in Claude Code
```

## Adding a detection rule

1. Add the rule to `RULES` in `skills/security-audit/scripts/scan_patterns.py`
   with id, module, title, file types, regex, severity hint, confidence, CWE
   and advice. Use `file_absent`/`file_present`/`context_before` to reduce
   false positives.
2. Add a vulnerable example to a lab in `tests/fixtures/labs/` (marked as
   deliberately vulnerable, fictional data).
3. Add the rule id to `EXPECTED_PATTERNS` in `tests/validation/test_detection.py`.
4. Make sure `clean-express` still produces no findings.
5. Mention the rule in the module's reference file.

## Adding a technology

Detection in `detect_stack.py`, routes in `list_routes.py`, notes in
`references/technologies.md`, a lab, tests, and a row in
`docs/supported-technologies.md`.

## Changing SKILL.md

- Keep it under 500 lines; move detail to `references/`.
- Every file in `references/` must be linked from `SKILL.md` (tested).
- Keep the `description` under 1,536 characters (tested).

## Releasing a new version

Claude Code caches plugins by version: users only receive changes when the
version number changes. For every release, bump the version in
`.claude-plugin/plugin.json` and `VERSION` in `skills/security-audit/scripts/_common.py`
(a test checks they match) and add a section to `CHANGELOG.md`.

## Pull requests

- One topic per pull request, with tests.
- Run the full test suite and include the result.
- Update `CHANGELOG.md` under "Unreleased".

## Reporting security issues

Please use a private GitHub security advisory, not a public issue.
