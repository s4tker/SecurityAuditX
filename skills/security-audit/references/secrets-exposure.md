# Module B: Secrets Exposure

Goal: find credentials and sensitive data that are, or could become,
readable by people who should not have them.

Covers: API keys, tokens, passwords, JWT secrets, database credentials,
environment variables, `.env` files, config files, source maps, compiled
JavaScript, Git history, sensitive data in HTTP responses.

## Rules for this module

- **Never print a full secret.** `scan_secrets.py` already redacts values
  and gives a fingerprint (`sha256:` prefix) so the same secret can be
  tracked across files. In the report, cite `file:line`, the type and the
  fingerprint only.
- **Never use a credential you find** (no login, no API call to "check if
  it works"). Validity is "not verified" unless the user confirms it.
- **Never send a secret anywhere**: no online validators, no web search.
- Opening a file that contains secrets to understand context is fine;
  copying the value into output is not.

## Static analysis

```
python3 "${CLAUDE_SKILL_DIR}/scripts/scan_secrets.py" <project> --git-history
```

It reports:

- `findings`: matches in the working tree, with `classification`:
  - `likely-real`: no placeholder markers. Needs your review.
  - `test-credential`: test-mode keys (e.g. `sk_test_`). Lower severity,
    still should not be in the repository.
  - `placeholder` / `reference` (hidden unless `--include-placeholders`):
    `changeme`, `your-key-here`, `process.env.X`, version strings.
- `context: test-or-example` for paths like `tests/`, `fixtures/`, `docs/`.
- `build_artifact: true` for matches in `dist/`, `build/`, `.next/`, `*.min.js`:
  these are shipped to browsers, so anything there is public.
- `git_tracked`: whether the file is committed.
- `sensitive_files`: `.env`, keys, keystores, DB files, dumps; with
  `git_tracked` and `gitignored`.
- `sourcemaps`: `.map` files and `sourceMappingURL` comments.
- `history`: secrets found in past commits, with `still_in_working_tree`.

Then review manually:

1. For each `likely-real` match, open the file and decide:
   real secret, sample value, or false positive. Signs of a sample: in
   docs/tests, obviously fake text, matches a published example key.
2. **Frontend bundles**: any secret in Angular `environment*.ts`, React
   `REACT_APP_*` / `VITE_*` / `NEXT_PUBLIC_*` variables ends up in the
   browser. Publishable keys (Stripe `pk_`, Firebase web config, Google Maps
   keys restricted by referrer) are meant to be public: informational,
   unless they are secret-type keys.
3. **`.env` handling**: is `.env` in `.gitignore`? Was it ever committed
   (`history`)? Is there a safe `.env.example`?
4. **Configuration files**: `config/*.php`, `settings.py`, `application.yml`,
   `docker-compose.yml`, CI files (`.github/workflows`, `.gitlab-ci.yml`)
   with inline credentials.
5. **Source maps in production**: `angular.json` production
   `"sourceMap": true`, `GENERATE_SOURCEMAP`, Vite `build.sourcemap`,
   webpack `devtool`. Report as Low unless they expose secrets or
   sensitive server code (then Medium+).
6. **Logs and responses**: code that logs request bodies, headers or tokens;
   API responses that serialize whole user objects (password hashes,
   reset tokens, internal IDs). Check serializers/DTOs/`$hidden`/`toJSON`.
7. **Error output**: stack traces with paths and config (see configuration module).

## Dynamic checks (Mode 2, read-only)

- Request `/.env`, `/.git/config`, `/config.json`, `/*.map` only on the
  approved target, with GET, and record only status code and size.
- Inspect API responses of the test account for over-exposed fields.

## Secret found in history but removed

Removing a secret in a later commit does not revoke it. If
`history[].still_in_working_tree` is false, the finding is still valid:
recommend rotation and, if the repository is or will be public,
history rewriting (`git filter-repo`), performed by the owner.

## Severity guide

| Situation | Typical severity |
|---|---|
| Live cloud/payment/DB credentials in a tracked file, build output or history of a public repo | Critical |
| Same, in a private repository | High |
| JWT signing secret or session secret committed | High (anyone with it can forge sessions) |
| Test-mode keys, credentials for local-only services | Low |
| Source maps in production without secrets | Low |
| `.env` not in `.gitignore` but never committed | Low |
| Publishable keys (`pk_live_`), example values | Informational / false positive |

## Recommendations to give

Rotate first (assume the secret is compromised), then move it to environment
variables or a secret manager, add the file to `.gitignore`, clean history if
needed, and add a pre-commit secret scanner (e.g. gitleaks) in CI.
