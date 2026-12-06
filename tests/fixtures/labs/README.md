# Vulnerable labs

Deliberately vulnerable code used to test SecurityAuditX's detection.
Everything here is fictional: no real services, no real credentials.

- Do not deploy any of these projects.
- Secret-like values are fake and were generated for these tests. Values for
  real provider formats (AWS, Stripe, GitHub) are not stored in the repository:
  the tests build them at runtime in a temporary directory, so that secret
  scanners and push protection are not triggered by this repository.
- `.env` files are also created at runtime by the tests, never committed.

| Lab | Stack | Purpose |
|---|---|---|
| `express-shop` | Node.js, Express, MySQL, Stripe, JWT | IDOR, SQLi, command injection, path traversal, payment issues, CORS |
| `flask-notes` | Python, Flask, SQLite | debug mode, SQLi, SSTI/XSS, pickle, path traversal, cookies |
| `laravel-orders` | PHP, Laravel | IDOR, mass assignment, raw SQL, Blade XSS, unserialize, CORS |
| `nest-angular` | NestJS + Angular | missing guards, JWT decode, bypassSecurityTrust, source maps |
| `react-spa` | React | dangerouslySetInnerHTML, token in localStorage, client-only guard |
| `clean-express` | Express | Control project written safely; used to measure false positives |
| `live-lab` | Python standard library HTTP server | Runnable target for dynamic tests (IDOR, race condition, idempotency). Binds to 127.0.0.1 only |
