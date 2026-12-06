# Testing Safety

Read this before any Dynamic Audit or Controlled Testing.

## Authorization checklist

Ask the user for each item. Do not assume; do not infer from the code.

1. **Authorization**: are you the owner of this application, or do you have
   written permission to test it? Who authorized it (name/role)?
2. **Environment**: which environment is this (local, development, test,
   staging)? Production is refused by default.
3. **Target**: exact base URL. It is validated by `check_target.py`
   (refuses public hosts not explicitly listed, hostnames containing
   `prod`/`production`/`live`, unresolvable hosts).
4. **Scope**: which path prefixes may be requested; anything excluded.
5. **Test data**: test accounts (at least two for access control) and
   fictional resources. Tokens are provided via environment variables
   (`export SA_TOKEN_USER_A=...` typed by the user), never pasted into
   the scope file or the chat if avoidable.
6. **Modes**: dynamic only (read) or controlled (writes test data).
7. **Limits**: max requests and max concurrency.
8. **Payments**: is the payment provider in sandbox/test mode?
9. **Isolation** (controlled): is the environment isolated, so no real
   users, emails, SMS, webhooks to third parties or real payments are
   triggered? Are there backups or can data be reset?

Write the answers into `scope.json` in the temp directory
(`check_target.py --print-template`), then run
`check_target.py --scope scope.json --mode <mode>`. Proceed only on
`"allowed": true`.

## Stop conditions

Stop testing immediately, and tell the user, if:

- `check_target.py` refuses, or the target redirects to another host.
- Responses suggest real data (real names, emails, card data) instead of
  test data.
- Payment responses show live mode (`livemode: true`, `sk_live_`).
- Error rate rises sharply, the service slows down or becomes unavailable.
- Emails/SMS/notifications seem to go to real recipients.
- Anything happens that was not in the agreed plan.

Record stopped tests as **blocked** with the reason.

## Never

- Test production unless the user explicitly asks, names it, confirms the
  risk, **and** the scope passes validation (it will not by default:
  the user would have to change the environment field, which you must
  not suggest as a workaround).
- Attack third-party services or domains (payment providers, OAuth
  providers, CDNs, APIs the app calls).
- Scan ports or networks (nmap, masscan), crawl outside the scope.
- Brute force or use password lists; credential stuffing.
- Use credentials found in the code or history.
- Run destructive payloads, DELETE requests, or write to the DB directly.
- Run denial-of-service, load or stress tests, or fuzzing at high rate.
  Load testing is outside the scope of SecurityAuditX.
- Install tools or dependencies in the project, or change its
  configuration.
- Send project data, secrets or findings to external services.

## Evidence handling

- Store tool outputs only in the temp directory outside the project.
- Response bodies are hashed by the probes; previews are redacted.
- In the report, show only what proves the issue: status codes, which
  identity accessed which test object, hashes, counts. No tokens, cookies,
  passwords or personal data.
- Tell the user at the end where the temp directory is so they can delete it.
