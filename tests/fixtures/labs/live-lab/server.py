#!/usr/bin/env python3
"""Live lab: a tiny, deliberately vulnerable HTTP API for dynamic tests.

DELIBERATELY VULNERABLE. Fictional in-memory data. Binds to 127.0.0.1 only.
Standard library only; nothing is written to disk.

Endpoints (Authorization: Bearer <token>):
  GET  /api/v1/orders/<id>        IDOR: returns any order to any logged-in user
  GET  /api/v2/orders/<id>        fixed: 404 unless the order belongs to the user
  POST /api/v1/orders/<id>/pay    race condition: check-then-act without a lock
  POST /api/v2/orders/<id>/pay    fixed: lock + Idempotency-Key + state check
  GET  /api/orders/<id>/charges   number of charges recorded for an order
  GET  /api/health                no auth

Run manually:
  python3 server.py --port 8765
Tokens: lab-token-alice, lab-token-bob (fictional).
"""
from __future__ import annotations

import argparse
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKENS = {"lab-token-alice": "alice", "lab-token-bob": "bob"}
RACE_WINDOW_SECONDS = 0.05


class LabState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.orders = {
            1: {"id": 1, "owner": "alice", "item": "Lab notebook", "total": 1200, "status": "pending"},
            2: {"id": 2, "owner": "bob", "item": "Lab pencil", "total": 300, "status": "pending"},
            3: {"id": 3, "owner": "alice", "item": "Lab ruler", "total": 450, "status": "pending"},
            4: {"id": 4, "owner": "bob", "item": "Lab eraser", "total": 150, "status": "pending"},
        }
        self.charges: list[dict] = []
        self.idempotency: dict[str, dict] = {}


def make_handler(state: LabState):
    class Handler(BaseHTTPRequestHandler):
        server_version = "LiveLab/0.1"

        def log_message(self, fmt, *args):  # keep test output quiet
            pass

        def _json(self, status: int, payload) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _user(self):
            auth = self.headers.get("Authorization", "")
            return TOKENS.get(auth[7:]) if auth.startswith("Bearer ") else None

        def do_GET(self):  # noqa: N802
            if self.path == "/api/health":
                return self._json(200, {"ok": True})
            user = self._user()
            if not user:
                return self._json(401, {"error": "unauthorized"})
            m = re.fullmatch(r"/api/v([12])/orders/(\d+)", self.path)
            if m:
                order = state.orders.get(int(m.group(2)))
                if not order or (m.group(1) == "2" and order["owner"] != user):
                    return self._json(404, {"error": "not found"})
                return self._json(200, order)
            m = re.fullmatch(r"/api/orders/(\d+)/charges", self.path)
            if m:
                oid = int(m.group(1))
                order = state.orders.get(oid)
                if not order or order["owner"] != user:
                    return self._json(404, {"error": "not found"})
                charges = [c for c in state.charges if c["order_id"] == oid]
                return self._json(200, {"order_id": oid, "charges": len(charges), "status": order["status"]})
            return self._json(404, {"error": "not found"})

        def do_POST(self):  # noqa: N802
            user = self._user()
            if not user:
                return self._json(401, {"error": "unauthorized"})
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            m = re.fullmatch(r"/api/v([12])/orders/(\d+)/pay", self.path)
            if not m:
                return self._json(404, {"error": "not found"})
            oid = int(m.group(2))
            order = state.orders.get(oid)
            if not order or order["owner"] != user:
                return self._json(404, {"error": "not found"})
            if m.group(1) == "1":
                # VULNERABLE: check, slow work, then act. No lock, no idempotency.
                if order["status"] != "pending":
                    return self._json(409, {"error": "already paid"})
                time.sleep(RACE_WINDOW_SECONDS)
                charge = {"id": len(state.charges) + 1, "order_id": oid, "amount": order["total"]}
                state.charges.append(charge)
                order["status"] = "paid"
                return self._json(201, charge)
            # FIXED: idempotency key + atomic check-and-set.
            key = self.headers.get("Idempotency-Key")
            if not key:
                return self._json(400, {"error": "Idempotency-Key header required"})
            with state.lock:
                if key in state.idempotency:
                    return self._json(200, state.idempotency[key])
                if order["status"] != "pending":
                    return self._json(409, {"error": "already paid"})
                order["status"] = "processing"
            time.sleep(RACE_WINDOW_SECONDS)
            with state.lock:
                charge = {"id": len(state.charges) + 1, "order_id": oid, "amount": order["total"]}
                state.charges.append(charge)
                order["status"] = "paid"
                state.idempotency[key] = charge
            return self._json(201, charge)

    return Handler


def start(port: int = 0) -> tuple[ThreadingHTTPServer, threading.Thread]:
    """Start the lab on 127.0.0.1 in a background thread (used by tests)."""
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(LabState()))
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def main() -> None:
    parser = argparse.ArgumentParser(description="Deliberately vulnerable lab API (127.0.0.1 only).")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(LabState()))
    print(f"live lab on http://127.0.0.1:{args.port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
