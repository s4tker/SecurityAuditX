#!/usr/bin/env python3
"""Check security headers, cookie flags and CORS behaviour (Dynamic Audit).

Sends a few read-only GET/OPTIONS requests to paths in the approved scope:
one normal request and one with a foreign Origin header to see whether the
server reflects it. No payloads, no writes.

Usage:
    python3 check_headers.py --scope scope.json [--path /] [--path /api/me]
                             [--identity user_a] [--output FILE]
"""
from __future__ import annotations

import argparse
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import VERSION, die, emit  # noqa: E402
import check_target  # noqa: E402
import _http  # noqa: E402

FOREIGN_ORIGIN = "https://securityaudit-origin-check.invalid"
EXPECTED = {
    "content-security-policy": "Restricts script sources; main defence-in-depth against XSS.",
    "strict-transport-security": "Forces HTTPS (only meaningful over HTTPS).",
    "x-content-type-options": "Should be 'nosniff'.",
    "referrer-policy": "Limits URL leakage in the Referer header.",
}
FRAME = ("x-frame-options", "content-security-policy")
DISCLOSURE = ("server", "x-powered-by", "x-aspnet-version", "x-generator")


def raw_headers(method: str, url: str, headers: dict) -> tuple[int | None, list[tuple[str, str]]]:
    req = urllib.request.Request(url, method=method, headers={"User-Agent": _http.USER_AGENT, **headers})
    try:
        with _http._OPENER.open(req, timeout=_http.TIMEOUT) as resp:
            return resp.status, list(resp.headers.items())
    except urllib.error.HTTPError as exc:
        return exc.code, list((exc.headers or {}).items())
    except (urllib.error.URLError, OSError) as exc:
        die(f"cannot reach {url}: {getattr(exc, 'reason', exc)}")


def analyse(url: str, status, headers: list[tuple[str, str]], https: bool) -> dict:
    lower = {}
    cookies = []
    for k, v in headers:
        if k.lower() == "set-cookie":
            cookies.append(v)
        lower[k.lower()] = v
    issues = []
    for name, why in EXPECTED.items():
        if name == "strict-transport-security" and not https:
            continue
        if name not in lower:
            issues.append({"header": name, "problem": "missing", "why": why})
    if lower.get("x-content-type-options", "nosniff").lower() != "nosniff":
        issues.append({"header": "x-content-type-options", "problem": "not 'nosniff'", "why": EXPECTED["x-content-type-options"]})
    csp = lower.get("content-security-policy", "")
    if "x-frame-options" not in lower and "frame-ancestors" not in csp:
        issues.append({"header": "x-frame-options / frame-ancestors", "problem": "missing",
                       "why": "Without either, pages can be framed (clickjacking)."})
    if "unsafe-inline" in csp or "unsafe-eval" in csp:
        issues.append({"header": "content-security-policy", "problem": "allows unsafe-inline/unsafe-eval",
                       "why": "Weakens XSS protection."})
    disclosure = {h: lower[h] for h in DISCLOSURE if h in lower}
    cookie_report = []
    for c in cookies:
        name = c.split("=", 1)[0].strip()
        attrs = c.lower()
        cookie_report.append({
            "name": name,
            "httponly": "httponly" in attrs,
            "secure": "secure" in attrs,
            "samesite": next((p.split("=", 1)[1].strip() for p in attrs.split(";") if p.strip().startswith("samesite=")), None),
        })
    return {"url": url, "status": status, "missing_or_weak": issues,
            "disclosure_headers": disclosure, "cookies": cookie_report}


def main() -> None:
    parser = argparse.ArgumentParser(description="Security header / CORS check (read-only, requires approved scope).")
    parser.add_argument("--scope", required=True)
    parser.add_argument("--path", action="append", help="Path to check (repeatable). Default: first allowed prefix")
    parser.add_argument("--identity", default=None)
    parser.add_argument("--output")
    args = parser.parse_args()
    scope = check_target.require_allowed(args.scope, "dynamic")
    paths = args.path or [scope["allowed_path_prefixes"][0]]
    if len(paths) * 3 > scope.get("max_requests", 200):
        die("too many paths for scope.max_requests")
    headers = _http.identity_headers(scope, args.identity)
    https = scope["base_url"].lower().startswith("https://")
    results = []
    for path in paths:
        try:
            url = check_target.check_url_in_scope(scope, path)
        except check_target.ScopeError as exc:
            die(str(exc))
        status, hdrs = raw_headers("GET", url, headers)
        entry = analyse(url, status, hdrs, https)
        _, cors_hdrs = raw_headers("GET", url, {**headers, "Origin": FOREIGN_ORIGIN})
        cors = {k.lower(): v for k, v in cors_hdrs}
        acao = cors.get("access-control-allow-origin")
        acac = cors.get("access-control-allow-credentials", "").lower() == "true"
        if acao == FOREIGN_ORIGIN and acac:
            cors_state = "reflects-any-origin-with-credentials"
        elif acao == FOREIGN_ORIGIN:
            cors_state = "reflects-any-origin"
        elif acao == "*":
            cors_state = "wildcard" + ("-with-credentials (browsers block this combination)" if acac else "")
        elif acao:
            cors_state = "fixed-origin"
        else:
            cors_state = "no-cors-headers"
        entry["cors"] = {"origin_sent": FOREIGN_ORIGIN, "allow_origin": acao,
                         "allow_credentials": acac, "state": cors_state}
        results.append(entry)
    emit({"tool": "security-audit/check_headers", "version": VERSION,
          "environment": scope["environment"], "results": results}, args.output, None)


if __name__ == "__main__":
    main()
