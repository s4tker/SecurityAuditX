# Module F: Security Configuration

Goal: find insecure settings that weaken the application as a whole.

Covers: CORS, security headers, rate limiting, production configuration,
file permissions, insecure settings, vulnerable dependencies, excessive
error information.

## CORS

Look for `cors()`, `app.enableCors()`, `CORS(app)`, `config/cors.php`,
manual `Access-Control-Allow-Origin` headers (rule CFG-CORS-PERMISSIVE).

| Configuration | Risk |
|---|---|
| `*` without credentials, public API | Informational (often intended) |
| `*` on a private API with token auth in headers | Low |
| Origin reflected (`origin: true`, echoing `Origin`) **with credentials** | High: any site can make authenticated requests and read responses |
| `null` origin allowed with credentials | High |
| Regex/suffix checks like `endsWith('example.com')` | Medium (`evilexample.com`) |

Dynamic check: `check_headers.py` sends a foreign `Origin` and reports
`reflects-any-origin-with-credentials`, etc.

## Security headers

Expected on HTML responses: `Content-Security-Policy`,
`Strict-Transport-Security` (HTTPS), `X-Content-Type-Options: nosniff`,
`X-Frame-Options` or CSP `frame-ancestors`, `Referrer-Policy`. APIs need
fewer (nosniff, no caching of sensitive responses). Static: helmet /
Flask-Talisman / middleware present? Dynamic: `check_headers.py` reports
what the server actually sends; prefer that over static guesses. Missing
headers are usually Low; missing CSP where XSS sinks exist raises priority.

Remove banners: `X-Powered-By`, detailed `Server` versions (Informational).

## Rate limiting

Required on login, registration, password reset, OTP, payment and
expensive endpoints. Check libraries and proxy configs (nginx
`limit_req`, API gateway). If none is visible, status is "potential" and
ask the user whether a gateway handles it.

## Production configuration

- Debug off: Flask `debug=True`/`FLASK_DEBUG`, Django `DEBUG`, Laravel
  `APP_DEBUG=true`, Express `NODE_ENV` not `production` (rule
  CFG-DEBUG-ENABLED). Werkzeug debugger in production = Critical (remote
  code execution); Laravel debug page with env vars = High.
- Error handling returns generic messages (rule CFG-ERROR-DETAILS-LEAK).
- TLS verification not disabled for outbound calls (rule
  CFG-TLS-VERIFY-DISABLED).
- Source maps off in production builds (rule CFG-SOURCEMAP-PRODUCTION).
- Binding: `0.0.0.0` in dev scripts is normal; note it if combined with
  debug mode.
- Admin tools exposed: `/telescope`, `/horizon`, `/_debugbar`, `/admin`
  without auth, GraphQL introspection/playground in production, Swagger UI
  with live credentials.
- Docker: running as root, secrets in `ENV`/build args, `latest` tags.

## File permissions

Only relevant when auditing a deployment directory the user points to.
Read-only check: `ls -l` / `stat` on `.env`, keys, `storage/`, uploads.
World-readable secrets (`-rw-r--r--` on `.env` on a shared host) are
Medium. Upload directories must not execute scripts.

## Vulnerable dependencies

Use the project's lockfile and **local** tools only, and only if already
installed and offline-safe or the user agrees to the network call they make:

| Ecosystem | Command (read-only on the project) |
|---|---|
| npm | `npm audit --json` (contacts the npm registry: ask first) |
| Composer | `composer audit --format=json` (contacts Packagist: ask first) |
| Python | `pip-audit -r requirements.txt` (contacts PyPI/OSV: ask first) |

These send dependency names and versions (not code) to the registry; still
ask. Never run `npm audit fix` or any install/update command. If not run,
mark the check "not verified" and list the lockfile as a pending check.
Also look for packages known to be dangerous (`node-serialize`) and
abandoned major versions (AngularJS 1.x, Laravel < 10, Flask < 2,
Express 3).

## Excessive error information

Static: handlers returning `err.stack`, `str(e)`, `traceback.format_exc()`,
`getTraceAsString()`. Dynamic (Mode 2): request a non-existent route and a
malformed JSON body on the test target; record whether stack traces,
framework versions, SQL or file paths appear.
