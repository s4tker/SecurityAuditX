#!/usr/bin/env python3
"""Validate a dynamic-testing scope file before any request is sent.

This is the safety gate for Dynamic Audit and Controlled Testing. It refuses:
  - production environments and hostnames that look like production,
  - public hosts that the user has not listed explicitly in allowed_hosts,
  - hosts that cannot be resolved (environment cannot be verified),
  - scopes without a named person who authorized the test,
  - non-HTTP schemes, credentials embedded in URLs, out-of-scope paths.

It performs DNS resolution only; it never connects to the target.

Usage:
    python3 check_target.py --scope scope.json [--mode dynamic|controlled]
    python3 check_target.py --print-template
Exit codes: 0 = allowed, 3 = refused, 2 = usage error.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import sys
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import VERSION, die  # noqa: E402

ALLOWED_ENVIRONMENTS = {"local", "development", "test", "staging"}
LOCAL_SUFFIXES = (".localhost", ".test", ".local", ".internal", ".lan", ".home.arpa")
PROD_HOST_RE = re.compile(r"(?i)(^|[.\-_])(prod|production|live)([.\-_0-9]|$)")
MAX_REQUESTS_CAP = 1000
MAX_CONCURRENCY_CAP = 25

TEMPLATE = {
    "environment": "local",
    "base_url": "http://127.0.0.1:3000",
    "allowed_hosts": [],
    "allowed_path_prefixes": ["/api/"],
    "authorized_by": "Name of the person who authorized the test",
    "authorized_at": "YYYY-MM-DD",
    "modes": ["dynamic"],
    "max_requests": 200,
    "max_concurrency": 10,
    "payment_sandbox": False,
    "test_identities": {
        "user_a": {"token_env": "SA_TOKEN_USER_A", "header": "Authorization", "prefix": "Bearer "},
        "user_b": {"token_env": "SA_TOKEN_USER_B", "header": "Authorization", "prefix": "Bearer "},
    },
    "notes": "Test data only. Tokens are read from environment variables, never stored here.",
}


class ScopeError(Exception):
    pass


def classify_ip(ip: ipaddress._BaseAddress) -> str:
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return "invalid"
    return "public"


def resolve_host(host: str) -> list[str]:
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, None)})
    except (socket.gaierror, UnicodeError, OSError):
        return []


def load_scope(path: str) -> dict:
    try:
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ScopeError(f"scope file not found: {path}")
    except json.JSONDecodeError as exc:
        raise ScopeError(f"scope file is not valid JSON: {exc}")
    if not isinstance(data, dict):
        raise ScopeError("scope file must contain a JSON object")
    return data


def validate_scope(scope: dict, mode: str = "dynamic") -> dict:
    """Return a verdict dict. verdict['allowed'] is True only if every check passes."""
    reasons: list[str] = []
    checks: list[str] = []

    env = str(scope.get("environment", "")).strip().lower()
    if env not in ALLOWED_ENVIRONMENTS:
        reasons.append(f"environment must be one of {sorted(ALLOWED_ENVIRONMENTS)}; got '{env or 'missing'}'. "
                       "Production is never tested by default.")
    else:
        checks.append(f"environment '{env}' is a non-production environment")

    who = str(scope.get("authorized_by", "")).strip()
    if not who or who.lower().startswith("name of"):
        reasons.append("authorized_by is missing: record who authorized this test.")
    else:
        checks.append(f"authorized by: {who}")

    modes = scope.get("modes") or []
    if mode not in modes:
        reasons.append(f"mode '{mode}' is not authorized in scope.modes ({modes}).")
    else:
        checks.append(f"mode '{mode}' authorized")

    base_url = str(scope.get("base_url", ""))
    parts = urlsplit(base_url)
    host = (parts.hostname or "").lower()
    allowed_hosts = [h.lower() for h in scope.get("allowed_hosts") or []]
    if parts.scheme not in ("http", "https"):
        reasons.append(f"base_url must use http or https; got '{base_url}'.")
    if parts.username or parts.password:
        reasons.append("base_url must not contain credentials.")
    if not host:
        reasons.append("base_url has no host.")

    host_class = None
    addresses: list[str] = []
    if host:
        if PROD_HOST_RE.search(host):
            reasons.append(f"host '{host}' looks like production (prod/production/live). "
                           "Refusing; allowed_hosts cannot override this.")
        try:
            ip = ipaddress.ip_address(host)
            addresses = [str(ip)]
        except ValueError:
            ip = None
            if host == "localhost" or host.endswith(".localhost"):
                addresses = ["127.0.0.1"]
            else:
                addresses = resolve_host(host)
        classes = {classify_ip(ipaddress.ip_address(a.split("%")[0])) for a in addresses}
        if not addresses:
            reasons.append(f"host '{host}' does not resolve; the environment cannot be verified.")
        elif "invalid" in classes:
            reasons.append(f"host '{host}' resolves to an invalid address {addresses}.")
        elif classes <= {"loopback"}:
            host_class = "loopback"
        elif classes <= {"loopback", "private"}:
            host_class = "private"
        else:
            host_class = "public"
        if host_class == "loopback":
            checks.append(f"host '{host}' is loopback {addresses}")
        elif host_class == "private":
            if host in allowed_hosts or host.endswith(LOCAL_SUFFIXES) or ip is not None:
                checks.append(f"host '{host}' is on a private network {addresses}")
            else:
                reasons.append(f"host '{host}' is private {addresses} but not listed in allowed_hosts.")
        elif host_class == "public":
            if host not in allowed_hosts:
                reasons.append(f"host '{host}' is public {addresses}. Public hosts require an explicit "
                               "allowed_hosts entry and written authorization from the owner.")
            elif env not in ("staging", "test"):
                reasons.append("a public host is only accepted for environment 'staging' or 'test'.")
            else:
                checks.append(f"public host '{host}' explicitly allowed for {env}")

    max_requests = scope.get("max_requests", 200)
    if not isinstance(max_requests, int) or not 1 <= max_requests <= MAX_REQUESTS_CAP:
        reasons.append(f"max_requests must be an integer between 1 and {MAX_REQUESTS_CAP}.")
    max_conc = scope.get("max_concurrency", 10)
    if not isinstance(max_conc, int) or not 1 <= max_conc <= MAX_CONCURRENCY_CAP:
        reasons.append(f"max_concurrency must be an integer between 1 and {MAX_CONCURRENCY_CAP}.")
    prefixes = scope.get("allowed_path_prefixes") or []
    if not prefixes or not all(isinstance(p, str) and p.startswith("/") for p in prefixes):
        reasons.append("allowed_path_prefixes must be a non-empty list of paths starting with '/'.")
    identities = scope.get("test_identities") or {}
    for name, ident in identities.items():
        if not isinstance(ident, dict) or not ident.get("token_env"):
            reasons.append(f"identity '{name}' needs token_env (the name of an environment variable).")
        if isinstance(ident, dict) and any(k in ident for k in ("token", "password", "cookie_value")):
            reasons.append(f"identity '{name}' stores a credential in the scope file; use token_env instead.")
    if mode == "controlled" and env not in ("local", "development", "test"):
        reasons.append("controlled testing changes data: only local, development or test environments are accepted.")

    return {
        "tool": "security-audit/check_target",
        "version": VERSION,
        "allowed": not reasons,
        "mode": mode,
        "environment": env,
        "host": host,
        "addresses": addresses,
        "host_class": host_class,
        "checks_passed": checks,
        "refusal_reasons": reasons,
    }


def check_url_in_scope(scope: dict, path: str) -> str:
    """Return the absolute URL for path, or raise ScopeError if out of scope."""
    if re.match(r"^[a-z][a-z0-9+.\-]*://", path, re.I) or path.startswith("//"):
        raise ScopeError(f"absolute URLs are not accepted ({path}); give a path under base_url.")
    if not path.startswith("/"):
        raise ScopeError(f"path must start with '/': {path}")
    clean = path.split("?", 1)[0]
    if ".." in clean.split("/") and not scope.get("allow_dotdot_paths"):
        # Path traversal probes must be explicit in the scope.
        raise ScopeError(f"path contains '..' ({path}); set allow_dotdot_paths in scope for traversal tests.")
    prefixes = scope.get("allowed_path_prefixes") or []
    if not any(clean.startswith(p) for p in prefixes):
        raise ScopeError(f"path {path} is outside allowed_path_prefixes {prefixes}")
    return str(scope["base_url"]).rstrip("/") + path


def require_allowed(scope_path: str, mode: str) -> dict:
    """Load and validate; exit 3 with reasons if refused. Used by probe scripts."""
    try:
        scope = load_scope(scope_path)
    except ScopeError as exc:
        die(str(exc))
    verdict = validate_scope(scope, mode)
    if not verdict["allowed"]:
        print(json.dumps(verdict, indent=2), file=sys.stderr)
        die("scope refused: no request was sent. Fix the reasons above with the user.", code=3)
    return scope


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate a dynamic-testing scope (safety gate).")
    parser.add_argument("--scope", help="Path to scope JSON file")
    parser.add_argument("--mode", choices=["dynamic", "controlled"], default="dynamic")
    parser.add_argument("--print-template", action="store_true", help="Print a scope template and exit")
    args = parser.parse_args()
    if args.print_template:
        print(json.dumps(TEMPLATE, indent=2))
        return
    if not args.scope:
        parser.error("--scope is required")
    try:
        scope = load_scope(args.scope)
    except ScopeError as exc:
        die(str(exc))
    verdict = validate_scope(scope, args.mode)
    print(json.dumps(verdict, indent=2))
    sys.exit(0 if verdict["allowed"] else 3)


if __name__ == "__main__":
    main()
