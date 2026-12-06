#!/usr/bin/env python3
"""List HTTP routes and client-side routes, with hints about authentication
guards and sensitive operations.

Read-only and heuristic: it reads source files with regular expressions and
does not execute the application. Routes registered dynamically, or guards
applied globally (app.use(auth), route groups, global guards), may be missed;
"auth_hint: none-seen" means "not seen near the route", not "unprotected".

Supported: Express, NestJS, Flask, Laravel, Angular router, React Router.

Usage:
    python3 list_routes.py <project-path> [--output FILE]
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import VERSION, emit, iter_files, read_text, rel, resolve_project  # noqa: E402

EXPRESS = re.compile(r"\b(?:app|router|server|api|\w+Router)\.(get|post|put|patch|delete|all)\(\s*['\"`]([^'\"`]+)['\"`]")
NEST_CONTROLLER = re.compile(r"@Controller\(\s*(?:['\"`]([^'\"`]*)['\"`])?")
NEST_ROUTE = re.compile(r"@(Get|Post|Put|Patch|Delete|All)\(\s*(?:['\"`]([^'\"`]*)['\"`])?\s*\)")
FLASK = re.compile(r"@(?:\w+)\.(route|get|post|put|patch|delete)\(\s*['\"]([^'\"]+)['\"](?:[^)]*methods\s*=\s*\[([^\]]*)\])?")
LARAVEL = re.compile(r"Route::(get|post|put|patch|delete|any|match|resource|apiResource)\(\s*(?:\[[^\]]*\]\s*,\s*)?['\"]([^'\"]+)['\"]")
ANGULAR = re.compile(r"\bpath\s*:\s*['\"`]([^'\"`]*)['\"`]")
REACT = re.compile(r"<Route\b[^>]*\bpath=[{]?['\"`]([^'\"`]+)['\"`]")

AUTH_HINTS = re.compile(
    r"(?i)(@UseGuards|AuthGuard|JwtAuthGuard|RolesGuard|@Roles\(|requireAuth|isAuthenticated|ensureAuth|"
    r"authenticate|passport\.authenticate|verifyToken|authMiddleware|\bauth\b\s*[,)]|requireLogin|"
    r"login_required|jwt_required|roles_required|permission_required|"
    r"middleware\(\s*\[?['\"]auth|auth:sanctum|auth:api|can:|->authorize\(|Gate::|canActivate|canMatch|"
    r"ProtectedRoute|RequireAuth|PrivateRoute)"
)
PUBLIC_HINTS = re.compile(r"(?i)(@Public\(\)|AllowAnonymous|skipAuth|withoutMiddleware\(\s*['\"]auth)")
SENSITIVE = [
    ("object-id", re.compile(r"(:\w*id\b|\{\w*id\}|<(?:int:|string:|uuid:)?\w*id>|:\w+Id\b)", re.I)),
    ("admin", re.compile(r"admin|manage|internal|staff|backoffice", re.I)),
    ("payment", re.compile(r"pay|checkout|charge|order|invoice|refund|billing|subscription|wallet|transfer", re.I)),
    ("webhook", re.compile(r"webhook|callback|ipn|notify", re.I)),
    ("auth", re.compile(r"login|logout|signin|signup|register|password|reset|forgot|token|session|otp|mfa|2fa|verify", re.I)),
    ("file", re.compile(r"upload|download|file|export|import|attachment|avatar|image", re.I)),
    ("user-data", re.compile(r"user|profile|account|me\b", re.I)),
]
CONTEXT_LINES = 6


def tags_for(path: str) -> list[str]:
    return [name for name, rx in SENSITIVE if rx.search(path)]


def auth_hint(lines: list[str], idx: int, extra_context: str = "") -> str:
    start = max(0, idx - CONTEXT_LINES)
    window = "\n".join(lines[start: idx + 2]) + "\n" + extra_context
    if PUBLIC_HINTS.search(window):
        return "explicitly-public"
    if AUTH_HINTS.search(lines[idx]):
        return "on-route"
    if AUTH_HINTS.search(window):
        return "nearby"
    return "none-seen"


def join_path(prefix: str, path: str) -> str:
    joined = "/" + "/".join(p.strip("/") for p in (prefix, path) if p and p.strip("/"))
    return joined if joined != "" else "/"


def scan_file(path: Path, root: Path) -> list[dict]:
    text = read_text(path)
    if text is None:
        return []
    suffix = path.suffix.lower()
    lines = text.splitlines()
    relpath = rel(path, root)
    routes = []

    def add(framework, method, route_path, idx, kind="http", extra=""):
        routes.append({
            "framework": framework, "kind": kind, "method": method.upper(), "path": route_path,
            "file": relpath, "line": idx + 1,
            "auth_hint": auth_hint(lines, idx, extra),
            "tags": tags_for(route_path + " " + lines[idx]),
        })

    if suffix in (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"):
        controller_prefix = None
        class_guard = ""
        client_router = None
        if re.search(r"@angular/router|RouterModule|provideRouter|:\s*Routes\b", text):
            client_router = "Angular"
        elif "createBrowserRouter" in text or "react-router" in text:
            client_router = "React Router"
        for idx, line in enumerate(lines):
            m = NEST_CONTROLLER.search(line)
            if m:
                controller_prefix = m.group(1) or ""
                window = "\n".join(lines[max(0, idx - 4): idx + 1])
                class_guard = window if re.search(r"@UseGuards|AuthGuard", window) else ""
                continue
            m = NEST_ROUTE.search(line)
            if m and controller_prefix is not None:
                add("NestJS", m.group(1), join_path(controller_prefix, m.group(2) or ""), idx, extra=class_guard)
                continue
            for m in EXPRESS.finditer(line):
                add("Express", m.group(1), m.group(2), idx)
            if client_router:
                m = ANGULAR.search(line)
                if m:
                    add(client_router, "VIEW", "/" + m.group(1).lstrip("/"), idx, kind="client")
            if suffix in (".jsx", ".tsx", ".js"):
                for m in REACT.finditer(line):
                    add("React Router", "VIEW", m.group(1), idx, kind="client")
    elif suffix == ".py":
        for idx, line in enumerate(lines):
            m = FLASK.search(line)
            if m:
                verb = m.group(1)
                if verb == "route":
                    methods = re.findall(r"['\"](\w+)['\"]", m.group(3) or "") or ["GET"]
                else:
                    methods = [verb]
                # Decorators below the route decorator (e.g. @login_required) count too.
                below = "\n".join(lines[idx + 1: idx + 4])
                for method in methods:
                    routes.append({
                        "framework": "Flask", "kind": "http", "method": method.upper(), "path": m.group(2),
                        "file": relpath, "line": idx + 1,
                        "auth_hint": "on-route" if AUTH_HINTS.search(below) else auth_hint(lines, idx),
                        "tags": tags_for(m.group(2) + " " + below),
                    })
    elif suffix == ".php":
        for idx, line in enumerate(lines):
            m = LARAVEL.search(line)
            if m:
                add("Laravel", m.group(1), "/" + m.group(2).lstrip("/"), idx)
    return routes


def main() -> None:
    parser = argparse.ArgumentParser(description="List routes and auth hints (read-only, heuristic).")
    parser.add_argument("project", help="Path to the project to audit")
    parser.add_argument("--output", help="Write JSON here (must be outside the project)")
    args = parser.parse_args()
    root = resolve_project(args.project)
    routes = []
    for path in iter_files(root, include_build=False):
        if path.suffix.lower() in (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".py", ".php"):
            if path.name.endswith((".spec.ts", ".test.ts", ".spec.js", ".test.js")):
                continue
            routes.extend(scan_file(path, root))
    http = [r for r in routes if r["kind"] == "http"]
    summary = {
        "http_routes": len(http),
        "client_routes": len(routes) - len(http),
        "http_without_auth_hint": sum(1 for r in http if r["auth_hint"] == "none-seen"),
        "with_object_id": sum(1 for r in http if "object-id" in r["tags"]),
        "payment_related": sum(1 for r in http if "payment" in r["tags"] or "webhook" in r["tags"]),
    }
    emit({
        "tool": "security-audit/list_routes",
        "version": VERSION,
        "project": str(root),
        "note": "Heuristic. auth_hint 'none-seen' is a lead to review (global middleware may protect it).",
        "summary": summary,
        "routes": routes,
    }, args.output, root)


if __name__ == "__main__":
    main()
