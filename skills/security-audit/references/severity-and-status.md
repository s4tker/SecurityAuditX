# Severity and Status

## Status (what we know)

| Status | Use when | Needs |
|---|---|---|
| `confirmed` | Reproduced with a test, or the full input→sink path proven by reading the code with no mitigations | evidence, `verification` (how), reproduction steps |
| `potential` | Suspicious code/config, not reproduced; plausible path | location, why it is suspicious, what would confirm it |
| `not-reproducible` | A test was run and the issue did not appear | the test and its conditions |
| `false-positive` | Reviewed: not a problem (mitigation found, constant input, test file) | the reason |
| `not-verified` | Could not be checked (no environment, no access, out of scope) | what is missing |
| `not-applicable` | Check does not apply (no payments, no auth) | the reason |

A scanner match alone is never `confirmed`. "The code looks vulnerable" is
`potential`. "I sent B's token and received A's order" is `confirmed`.

## Severity (how bad if real)

Assess **impact** and **exploitability**, then pick the level. Always
write one or two sentences in `severity_rationale`.

| Level | Impact | Exploitability |
|---|---|---|
| **Critical** | Full compromise, remote code execution, mass data exposure, direct financial loss, any user → admin | Remote, no or any account, simple and reliable |
| **High** | Serious data exposure or modification, account takeover, duplicate payments | Needs an account, a known ID or a timing window |
| **Medium** | Limited data, single user, or significant precondition (user interaction for XSS, specific config) | Moderate |
| **Low** | Small impact; defence-in-depth weakness (missing header, verbose error) | Hard or unlikely |
| **Informational** | No direct impact; hygiene, context, good practice | n/a |

Adjustments (say so in the rationale):

- Raise one level if the data is especially sensitive (health, payment,
  credentials) or the issue is unauthenticated.
- Lower one level if strong compensating controls exist (verified WAF
  rule, network isolation) or exploitation requires admin access.
- For `potential` findings, give the severity the issue would have if
  confirmed and state that it is unconfirmed.

Optional: add a CVSS v3.1/v4.0 vector in `references` if the user wants it;
the five-level scale above remains the report's classification.
