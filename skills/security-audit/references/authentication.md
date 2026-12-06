# Module D: Authentication

Goal: check that identity is established and maintained safely.

Covers: login protection, session management, token validation, session
expiry, password recovery, brute-force protection, cookie flags, MFA,
session invalidation.

## Static analysis checklist

**Passwords**
- Hashed with bcrypt/argon2/scrypt (`password_hash` in PHP, Werkzeug
  `generate_password_hash` with a modern method). MD5/SHA1/unsalted SHA-256
  is High (rule AUTH-WEAK-HASH). Plain text storage/comparison is Critical/High
  (rule AUTH-PLAINTEXT-PASSWORD-COMPARE).
- Comparison uses the library's verify function (constant time).
- Login errors do not reveal whether the account exists (Low).

**Brute force**
- Rate limiting or lockout on login, password reset, OTP/MFA verification
  and registration (express-rate-limit, `@nestjs/throttler`, Laravel
  `throttle:` middleware / `RateLimiter`, Flask-Limiter). It may live in a
  proxy/WAF: ask before reporting it missing.

**Tokens (JWT)**
- Verified with `jwt.verify` / `jwtService.verify` / `JWT::decode` with key,
  not `jwt.decode` (rule AUTH-JWT-NO-VERIFY).
- Algorithm list fixed (`algorithms: ['HS256']`); `none` never accepted.
- Secret is strong and not committed (rule AUTH-HARDCODED-JWT-SECRET).
- `exp` set and reasonably short; refresh tokens rotated and revocable.
- Tokens not stored in `localStorage` when avoidable (rule
  AUTH-TOKEN-IN-LOCALSTORAGE: Low, depends on XSS exposure).

**Sessions and cookies**
- Session cookies: `HttpOnly`, `Secure`, `SameSite=Lax/Strict` (rule
  AUTH-INSECURE-COOKIE). Laravel `config/session.php`, Flask
  `SESSION_COOKIE_*`, express-session `cookie: {...}`.
- Session ID regenerated after login (fixation). express-session
  `req.session.regenerate`, Laravel does it by default, Flask-Login with
  `session_protection`.
- Logout destroys the server-side session / revokes the token.
- Password change and reset invalidate other sessions.
- Idle and absolute timeouts exist.
- CSRF protection for cookie-based auth on state-changing requests.

**Password recovery**
- Reset tokens random from a CSPRNG (rule AUTH-INSECURE-RANDOM-TOKEN),
  single use, expire (≤ 1 h), stored hashed, bound to the user.
- Reset link host is not built from the request `Host` header (host
  header poisoning).
- The response does not reveal whether the email exists.

**MFA (when present)**
- Cannot be skipped by calling the post-MFA endpoint directly.
- OTP attempts are rate-limited; codes expire; backup codes single-use.

## Dynamic tests (Mode 2, test accounts only)

| Test | How | Safe result |
|---|---|---|
| Cookie flags | `check_headers.py` on the login response path | HttpOnly, Secure (HTTPS), SameSite |
| Tampered JWT | Change one character of the signature of a **test** token, GET `/me` | 401 |
| Expired session | Use a test token after its `exp` (if short) | 401 |
| Logout invalidation | Log out, reuse the old token/cookie | 401 |
| Brute-force protection | **Max 10** wrong logins on a **test** account, slow pace, with the user's approval | Throttling or lockout appears; stop at first block |
| Reset token reuse | Use a test reset link twice | Second use rejected |

Never run password lists or credential stuffing. Never test against real
user accounts.

## Severity guide

| Situation | Typical severity |
|---|---|
| Token signature not verified / `none` algorithm accepted | Critical |
| Plain-text passwords; predictable reset tokens | Critical/High |
| JWT secret committed | High |
| No brute-force protection on login (confirmed) | Medium |
| Missing HttpOnly/Secure on session cookie | Medium |
| Session not invalidated on logout | Medium |
| Token in localStorage, user enumeration | Low |
