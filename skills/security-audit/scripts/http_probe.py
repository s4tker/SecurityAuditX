#!/usr/bin/env python3
"""Access-control matrix test (Dynamic Audit).

Requests each listed resource as its owner, as every other test identity and
anonymously, then compares the responses. Used to confirm or rule out IDOR /
BOLA, horizontal and vertical privilege escalation and unauthenticated access.

Safety:
  - The scope is validated by check_target first; nothing is sent if refused.
  - GET/HEAD/OPTIONS only, unless --allow-write AND the scope authorizes
    "controlled" mode. DELETE is never sent.
  - Requests are sequential, with a delay, and capped by scope.max_requests.
  - Tokens are read from environment variables named in the scope.
  - Bodies are not stored: only status, length, hash and a redacted preview.

Plan file format:
  {"requests": [
     {"name": "order 1 of user_a", "method": "GET", "path": "/api/orders/1",
      "owner": "user_a", "expect_denied_for": ["user_b", "anonymous"]}
  ]}

Usage:
    python3 http_probe.py --scope scope.json --plan plan.json [--delay 0.2]
                          [--allow-write] [--output FILE]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import VERSION, die, emit  # noqa: E402
import check_target  # noqa: E402
import _http  # noqa: E402

READ_METHODS = {"GET", "HEAD", "OPTIONS"}
WRITE_METHODS = {"POST", "PUT", "PATCH"}
NEVER = {"DELETE", "TRACE", "CONNECT"}


def verdict_for(entry: dict, results: dict) -> dict:
    owner = entry.get("owner")
    owner_res = results.get(owner) if owner else None
    owner_ok = bool(owner_res and owner_res.get("status") and 200 <= owner_res["status"] < 300)
    expected_denied = entry.get("expect_denied_for") or [i for i in results if i != owner]
    issues = []
    for ident in expected_denied:
        res = results.get(ident)
        if not res or res.get("status") is None:
            continue
        if 200 <= res["status"] < 300:
            same = owner_res is not None and res.get("body_sha256") == owner_res.get("body_sha256")
            issues.append({
                "identity": ident,
                "status": res["status"],
                "same_body_as_owner": same,
                "meaning": ("unauthenticated access" if ident == "anonymous" else "cross-user access")
                           + (" (identical response to the owner's)" if same else " (2xx, response differs: review manually)"),
            })
    if not owner_ok and owner:
        state = "inconclusive"
        note = "The owner did not get a 2xx response; the test data or path may be wrong."
    elif issues and any(i["same_body_as_owner"] for i in issues):
        state = "vulnerable"
        note = "Another identity received the owner's resource. Confirm the data really belongs to the owner."
    elif issues:
        state = "review"
        note = "Another identity got 2xx with a different body (could be a generic page or filtered data)."
    else:
        state = "denied-as-expected"
        note = "Non-owners were denied."
    return {"state": state, "note": note, "issues": issues}


def main() -> None:
    parser = argparse.ArgumentParser(description="Access-control matrix probe (requires an approved scope).")
    parser.add_argument("--scope", required=True)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--delay", type=float, default=0.2, help="Seconds between requests (min 0.05)")
    parser.add_argument("--allow-write", action="store_true",
                        help="Allow POST/PUT/PATCH (requires 'controlled' in scope.modes)")
    parser.add_argument("--output", help="Write JSON here")
    args = parser.parse_args()

    scope = check_target.require_allowed(args.scope, "controlled" if args.allow_write else "dynamic")
    try:
        plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        die(f"cannot read plan: {exc}")
    entries = plan.get("requests") if isinstance(plan, dict) else None
    if not entries:
        die("plan must contain a non-empty 'requests' list")

    identities = list((scope.get("test_identities") or {}).keys()) + ["anonymous"]
    prepared = []
    for entry in entries:
        method = str(entry.get("method", "GET")).upper()
        if method in NEVER:
            die(f"method {method} is never sent by SecurityAuditX ({entry.get('name')})")
        if method in WRITE_METHODS and not args.allow_write:
            die(f"{method} changes data: rerun with --allow-write and a scope that authorizes 'controlled'")
        if method not in READ_METHODS | WRITE_METHODS:
            die(f"unsupported method {method}")
        try:
            url = check_target.check_url_in_scope(scope, entry["path"])
        except (check_target.ScopeError, KeyError) as exc:
            die(f"request '{entry.get('name')}': {exc}")
        prepared.append((entry, method, url))

    total = len(prepared) * len(identities)
    if total > scope.get("max_requests", 200):
        die(f"plan needs {total} requests, above scope.max_requests={scope.get('max_requests', 200)}")
    headers_by_ident = {i: _http.identity_headers(scope, i) for i in identities}
    delay = max(args.delay, 0.05)

    out = []
    for entry, method, url in prepared:
        body = json.dumps(entry["body"]).encode() if "body" in entry else None
        results = {}
        for ident in identities:
            results[ident] = _http.send(method, url, headers_by_ident[ident], body)
            time.sleep(delay)
        out.append({
            "name": entry.get("name", entry["path"]),
            "method": method,
            "path": entry["path"],
            "owner": entry.get("owner"),
            "responses": {i: _http.public(r) for i, r in results.items()},
            "verdict": verdict_for(entry, results),
        })
    summary = {}
    for item in out:
        summary[item["verdict"]["state"]] = summary.get(item["verdict"]["state"], 0) + 1
    emit({
        "tool": "security-audit/http_probe",
        "version": VERSION,
        "base_url": scope["base_url"],
        "environment": scope["environment"],
        "requests_sent": total,
        "summary": summary,
        "results": out,
    }, args.output, None)


if __name__ == "__main__":
    main()
