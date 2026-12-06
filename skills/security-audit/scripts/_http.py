"""Minimal HTTP client for the probe scripts (standard library only).

Only called after check_target.require_allowed() accepted the scope.
Redirects are not followed and system proxies are ignored, so a request
cannot leave the approved host or pass through a third party.
Response bodies are hashed; only a short redacted preview is kept.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import die, redact_snippet  # noqa: E402

USER_AGENT = "SecurityAuditX-probe/0.1 (authorized testing)"
TIMEOUT = 15


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


# ProxyHandler({}) ignores HTTP(S)_PROXY variables: test traffic must go
# straight to the approved target, never through a third-party proxy.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def identity_headers(scope: dict, identity: str | None) -> dict:
    """Build auth headers for an identity. Tokens come from environment variables."""
    if identity in (None, "", "anonymous"):
        return {}
    ident = (scope.get("test_identities") or {}).get(identity)
    if not ident:
        die(f"identity '{identity}' is not defined in scope.test_identities")
    token = os.environ.get(ident["token_env"])
    if not token:
        die(f"environment variable {ident['token_env']} (token for '{identity}') is not set")
    header = ident.get("header", "Authorization")
    prefix = ident.get("prefix", "Bearer " if header.lower() == "authorization" else "")
    return {header: prefix + token}


def send(method: str, url: str, headers: dict | None = None, body: bytes | None = None) -> dict:
    headers = {"User-Agent": USER_AGENT, **(headers or {})}
    if body is not None and "Content-Type" not in headers:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, method=method.upper(), headers=headers)
    started = time.monotonic()
    try:
        with _OPENER.open(req, timeout=TIMEOUT) as resp:
            status, raw, resp_headers = resp.status, resp.read(1_000_000), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        status, raw, resp_headers = exc.code, exc.read(1_000_000) if exc.fp else b"", dict(exc.headers or {})
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
        return {"status": None, "error": str(getattr(exc, "reason", exc)),
                "elapsed_ms": round((time.monotonic() - started) * 1000)}
    text = raw.decode("utf-8", errors="replace")
    return {
        "status": status,
        "length": len(raw),
        "body_sha256": hashlib.sha256(raw).hexdigest()[:16],
        "preview": redact_snippet(text.replace("\n", " "), 160),
        "content_type": resp_headers.get("Content-Type"),
        "elapsed_ms": round((time.monotonic() - started) * 1000),
        "_json": _try_json(text),
    }


def _try_json(text: str):
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def public(result: dict) -> dict:
    return {k: v for k, v in result.items() if not k.startswith("_")}
