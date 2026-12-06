#!/usr/bin/env python3
"""Concurrency / idempotency test (Controlled Testing).

Sends the same request N times at the same moment (a thread barrier releases
them together), simulating a double click, a retried request or a replayed
webhook. Then optionally reads a verification endpoint so the result can be
compared with the expected state (for example: exactly one charge).

Safety:
  - Requires --confirm-controlled AND a scope that authorizes "controlled"
    mode in a local/development/test environment (checked by check_target).
  - N is capped by scope.max_concurrency (hard cap 25). This is not a load
    test.
  - DELETE is never sent. Payment tests require scope.payment_sandbox = true.

Usage:
    python3 race_probe.py --scope scope.json --confirm-controlled \
        --method POST --path /api/orders/42/pay --identity user_a \
        --body '{"orderId": 42}' --count 10 \
        [--idempotency same|unique|none] [--idempotency-header Idempotency-Key] \
        [--payment] [--verify-path /api/orders/42/charges] [--output FILE]
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import VERSION, die, emit, redact_text  # noqa: E402
import check_target  # noqa: E402
import _http  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Concurrency/idempotency probe (Controlled Testing only).")
    parser.add_argument("--scope", required=True)
    parser.add_argument("--confirm-controlled", action="store_true",
                        help="Required. Confirms the user approved data-changing tests in an isolated environment")
    parser.add_argument("--method", default="POST", choices=["POST", "PUT", "PATCH", "GET"])
    parser.add_argument("--path", required=True)
    parser.add_argument("--identity", default=None, help="Identity from scope.test_identities (default: anonymous)")
    parser.add_argument("--body", help="JSON body as a string")
    parser.add_argument("--count", type=int, default=5, help="Simultaneous requests (2..scope.max_concurrency)")
    parser.add_argument("--idempotency", choices=["same", "unique", "none"], default="none")
    parser.add_argument("--idempotency-header", default="Idempotency-Key")
    parser.add_argument("--payment", action="store_true", help="This request creates a payment (requires payment_sandbox)")
    parser.add_argument("--verify-path", help="GET this path afterwards (as the same identity) to check the final state")
    parser.add_argument("--output", help="Write JSON here")
    args = parser.parse_args()

    if not args.confirm_controlled:
        die("Controlled Testing changes test data. Ask the user for explicit confirmation, "
            "then pass --confirm-controlled. Nothing was sent.")
    scope = check_target.require_allowed(args.scope, "controlled")
    cap = min(int(scope.get("max_concurrency", 10)), check_target.MAX_CONCURRENCY_CAP)
    if not 2 <= args.count <= cap:
        die(f"--count must be between 2 and {cap} (scope.max_concurrency). This is not a load test.")
    if args.payment and scope.get("payment_sandbox") is not True:
        die("payment tests require scope.payment_sandbox = true (sandbox/test keys only). Nothing was sent.")
    try:
        url = check_target.check_url_in_scope(scope, args.path)
        verify_url = check_target.check_url_in_scope(scope, args.verify_path) if args.verify_path else None
    except check_target.ScopeError as exc:
        die(str(exc))
    body = None
    if args.body is not None:
        try:
            body = json.dumps(json.loads(args.body)).encode()
        except json.JSONDecodeError as exc:
            die(f"--body is not valid JSON: {exc}")
    if args.count + (1 if verify_url else 0) > scope.get("max_requests", 200):
        die("request count exceeds scope.max_requests")

    base_headers = _http.identity_headers(scope, args.identity)
    shared_key = f"sa-{uuid.uuid4()}"
    barrier = threading.Barrier(args.count)
    results: list = [None] * args.count

    def worker(i: int) -> None:
        headers = dict(base_headers)
        if args.idempotency == "same":
            headers[args.idempotency_header] = shared_key
        elif args.idempotency == "unique":
            headers[args.idempotency_header] = f"sa-{uuid.uuid4()}"
        try:
            barrier.wait(timeout=10)
        except threading.BrokenBarrierError:
            pass
        results[i] = _http.send(args.method, url, headers, body)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(args.count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    statuses: dict = {}
    for r in results:
        key = str(r.get("status"))
        statuses[key] = statuses.get(key, 0) + 1
    successes = sum(1 for r in results if r.get("status") and 200 <= r["status"] < 300)
    distinct_bodies = len({r.get("body_sha256") for r in results if r.get("status") and 200 <= r["status"] < 300})

    verify = None
    if verify_url:
        res = _http.send("GET", verify_url, base_headers)
        data = res.get("_json")
        verify = {"path": args.verify_path, **_http.public(res)}
        if data is not None:
            text, _ = redact_text(json.dumps(data)[:4000])
            verify["json"] = text

    if successes <= 1:
        interpretation = "At most one request succeeded: no duplicate processing observed in this run."
    elif args.idempotency == "same" and distinct_bodies > 1:
        interpretation = ("Several requests with the SAME idempotency key succeeded with different responses: "
                          "likely duplicate processing. Check verify output / database.")
    else:
        interpretation = (f"{successes} requests succeeded. If the operation must happen once (payment, order, "
                          "coupon), check the verify output or the test database for duplicates.")

    emit({
        "tool": "security-audit/race_probe",
        "version": VERSION,
        "environment": scope["environment"],
        "base_url": scope["base_url"],
        "request": {"method": args.method, "path": args.path, "identity": args.identity or "anonymous",
                    "count": args.count, "idempotency": args.idempotency},
        "status_counts": statuses,
        "successes": successes,
        "distinct_success_bodies": distinct_bodies,
        "responses": [_http.public(r) for r in results],
        "verify": verify,
        "interpretation": interpretation,
        "note": "One run is one sample. Repeat 3 times before calling a race condition confirmed or not reproducible.",
    }, args.output, None)


if __name__ == "__main__":
    main()
