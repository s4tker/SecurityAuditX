#!/usr/bin/env python3
"""Detect languages, frameworks, databases, auth and payment libraries.

Read-only. Parses manifest files (package.json, composer.json,
requirements*.txt, pyproject.toml, Pipfile) and a few marker files, then
recommends which SecurityAuditX modules apply.

Usage:
    python3 detect_stack.py <project-path> [--output FILE]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import VERSION, emit, iter_files, read_text, rel, resolve_project  # noqa: E402

MAX_DEPTH = 4

# dependency name -> (category, label)
NODE_DEPS = {
    "@angular/core": ("framework", "Angular"),
    "@nestjs/core": ("framework", "NestJS"),
    "express": ("framework", "Express"),
    "fastify": ("framework", "Fastify"),
    "koa": ("framework", "Koa"),
    "react": ("framework", "React"),
    "next": ("framework", "Next.js"),
    "vue": ("framework", "Vue"),
    "svelte": ("framework", "Svelte"),
    "pg": ("database", "PostgreSQL"),
    "mysql": ("database", "MySQL"),
    "mysql2": ("database", "MySQL"),
    "sqlite3": ("database", "SQLite"),
    "better-sqlite3": ("database", "SQLite"),
    "mongoose": ("database", "MongoDB"),
    "mongodb": ("database", "MongoDB"),
    "redis": ("database", "Redis"),
    "ioredis": ("database", "Redis"),
    "prisma": ("orm", "Prisma"),
    "@prisma/client": ("orm", "Prisma"),
    "typeorm": ("orm", "TypeORM"),
    "sequelize": ("orm", "Sequelize"),
    "knex": ("orm", "Knex"),
    "drizzle-orm": ("orm", "Drizzle"),
    "jsonwebtoken": ("auth", "jsonwebtoken (JWT)"),
    "jose": ("auth", "jose (JWT)"),
    "@nestjs/jwt": ("auth", "@nestjs/jwt"),
    "@nestjs/passport": ("auth", "@nestjs/passport"),
    "passport": ("auth", "Passport"),
    "express-session": ("auth", "express-session"),
    "cookie-session": ("auth", "cookie-session"),
    "next-auth": ("auth", "NextAuth"),
    "bcrypt": ("auth", "bcrypt"),
    "bcryptjs": ("auth", "bcryptjs"),
    "argon2": ("auth", "argon2"),
    "stripe": ("payment", "Stripe"),
    "@stripe/stripe-js": ("payment", "Stripe (frontend)"),
    "@paypal/checkout-server-sdk": ("payment", "PayPal"),
    "@paypal/paypal-js": ("payment", "PayPal (frontend)"),
    "braintree": ("payment", "Braintree"),
    "mercadopago": ("payment", "Mercado Pago"),
    "@adyen/api-library": ("payment", "Adyen"),
    "helmet": ("security", "helmet"),
    "cors": ("security", "cors"),
    "express-rate-limit": ("security", "express-rate-limit"),
    "rate-limiter-flexible": ("security", "rate-limiter-flexible"),
    "@nestjs/throttler": ("security", "@nestjs/throttler"),
    "csurf": ("security", "csurf"),
    "node-serialize": ("risky", "node-serialize"),
}

PY_DEPS = {
    "flask": ("framework", "Flask"),
    "django": ("framework", "Django"),
    "fastapi": ("framework", "FastAPI"),
    "sqlalchemy": ("orm", "SQLAlchemy"),
    "flask-sqlalchemy": ("orm", "Flask-SQLAlchemy"),
    "psycopg2": ("database", "PostgreSQL"),
    "psycopg2-binary": ("database", "PostgreSQL"),
    "psycopg": ("database", "PostgreSQL"),
    "pymysql": ("database", "MySQL"),
    "mysqlclient": ("database", "MySQL"),
    "pymongo": ("database", "MongoDB"),
    "redis": ("database", "Redis"),
    "flask-login": ("auth", "Flask-Login"),
    "flask-jwt-extended": ("auth", "Flask-JWT-Extended"),
    "pyjwt": ("auth", "PyJWT"),
    "authlib": ("auth", "Authlib"),
    "bcrypt": ("auth", "bcrypt"),
    "argon2-cffi": ("auth", "argon2"),
    "passlib": ("auth", "passlib"),
    "stripe": ("payment", "Stripe"),
    "paypalrestsdk": ("payment", "PayPal"),
    "braintree": ("payment", "Braintree"),
    "mercadopago": ("payment", "Mercado Pago"),
    "flask-cors": ("security", "Flask-CORS"),
    "flask-limiter": ("security", "Flask-Limiter"),
    "flask-talisman": ("security", "Flask-Talisman"),
    "flask-wtf": ("security", "Flask-WTF (CSRF)"),
}

PHP_DEPS = {
    "laravel/framework": ("framework", "Laravel"),
    "symfony/framework-bundle": ("framework", "Symfony"),
    "slim/slim": ("framework", "Slim"),
    "laravel/sanctum": ("auth", "Laravel Sanctum"),
    "laravel/passport": ("auth", "Laravel Passport"),
    "laravel/fortify": ("auth", "Laravel Fortify"),
    "laravel/breeze": ("auth", "Laravel Breeze"),
    "tymon/jwt-auth": ("auth", "tymon/jwt-auth"),
    "firebase/php-jwt": ("auth", "firebase/php-jwt"),
    "stripe/stripe-php": ("payment", "Stripe"),
    "laravel/cashier": ("payment", "Laravel Cashier (Stripe)"),
    "paypal/rest-api-sdk-php": ("payment", "PayPal"),
    "braintree/braintree_php": ("payment", "Braintree"),
    "mercadopago/dx-php": ("payment", "Mercado Pago"),
    "fruitcake/laravel-cors": ("security", "laravel-cors"),
}

FRONTEND = {"Angular", "React", "Next.js", "Vue", "Svelte"}
BACKEND = {"NestJS", "Express", "Fastify", "Koa", "Next.js", "Flask", "Django",
           "FastAPI", "Laravel", "Symfony", "Slim"}

PAYMENT_KEYWORDS = re.compile(
    r"(?i)\b(checkout|payment[s_]?|paymentintent|charge[sd]?|refund|invoice|billing|webhook|wallet|payout)\b"
)
SOURCE_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".php", ".vue"}


def depth_ok(path: Path, root: Path) -> bool:
    return len(path.relative_to(root).parts) <= MAX_DEPTH + 1


def parse_requirements(text: str) -> list[str]:
    names = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        name = re.split(r"[\s<>=!~\[;@]", line, maxsplit=1)[0]
        if name:
            names.append(name.lower())
    return names


def parse_pyproject(text: str) -> list[str]:
    names = []
    # PEP 621 dependency arrays and Poetry tables, parsed loosely.
    for match in re.finditer(r'"([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;].*?)?"', text):
        names.append(match.group(1).lower())
    in_poetry = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_poetry = "dependencies" in stripped and "poetry" in stripped
            continue
        if in_poetry and "=" in stripped:
            names.append(stripped.split("=", 1)[0].strip().strip('"').lower())
    return names


def add(result: dict, component: dict, category: str, label: str) -> None:
    key = {"framework": "frameworks", "database": "databases", "orm": "orms",
           "auth": "auth", "payment": "payments", "security": "security_libraries",
           "risky": "risky_libraries"}[category]
    if label not in result[key]:
        result[key].append(label)
    if category == "framework" and label not in component["frameworks"]:
        component["frameworks"].append(label)
    if category != "framework":
        component["libraries"].append(label)


def detect(root: Path) -> dict:
    result = {
        "tool": "security-audit/detect_stack",
        "version": VERSION,
        "project": str(root),
        "languages": [],
        "frameworks": [],
        "databases": [],
        "orms": [],
        "auth": [],
        "payments": [],
        "security_libraries": [],
        "risky_libraries": [],
        "components": [],
        "markers": [],
        "has_git": (root / ".git").exists(),
        "payment_keyword_files": [],
        "warnings": [],
    }
    lang_counts: dict[str, int] = {}
    lang_by_suffix = {".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript",
                      ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
                      ".py": "Python", ".php": "PHP", ".rb": "Ruby", ".go": "Go",
                      ".java": "Java", ".cs": "C#"}
    components: dict[str, dict] = {}

    def component_for(path: Path) -> dict:
        key = rel(path.parent, root) or "."
        if key not in components:
            components[key] = {"path": key, "role": "unknown", "frameworks": [],
                               "libraries": [], "manifests": []}
        return components[key]

    for path in iter_files(root, include_build=False):
        if not depth_ok(path, root) and path.suffix not in SOURCE_SUFFIXES:
            continue
        name = path.name
        suffix = path.suffix.lower()
        if suffix in lang_by_suffix:
            lang = lang_by_suffix[suffix]
            lang_counts[lang] = lang_counts.get(lang, 0) + 1
        if suffix in SOURCE_SUFFIXES and len(result["payment_keyword_files"]) < 50:
            text = read_text(path)
            if text and PAYMENT_KEYWORDS.search(text):
                result["payment_keyword_files"].append(rel(path, root))
        if not depth_ok(path, root):
            continue

        if name == "package.json":
            comp = component_for(path)
            comp["manifests"].append(rel(path, root))
            try:
                data = json.loads(read_text(path) or "{}")
            except json.JSONDecodeError as exc:
                result["warnings"].append(f"{rel(path, root)}: invalid JSON ({exc.msg})")
                continue
            deps = {}
            for section in ("dependencies", "devDependencies", "peerDependencies"):
                if isinstance(data.get(section), dict):
                    deps.update(data[section])
            for dep in deps:
                if dep in NODE_DEPS:
                    add(result, comp, *NODE_DEPS[dep])
            if "Node.js" not in result["frameworks"] and deps:
                result["markers"].append(f"Node.js runtime ({rel(path, root)})")
        elif name == "composer.json":
            comp = component_for(path)
            comp["manifests"].append(rel(path, root))
            try:
                data = json.loads(read_text(path) or "{}")
            except json.JSONDecodeError as exc:
                result["warnings"].append(f"{rel(path, root)}: invalid JSON ({exc.msg})")
                continue
            deps = {}
            for section in ("require", "require-dev"):
                if isinstance(data.get(section), dict):
                    deps.update(data[section])
            for dep in deps:
                if dep.lower() in PHP_DEPS:
                    add(result, comp, *PHP_DEPS[dep.lower()])
        elif (name.startswith("requirements") and suffix == ".txt") or name in ("pyproject.toml", "Pipfile", "setup.py"):
            comp = component_for(path)
            comp["manifests"].append(rel(path, root))
            text = read_text(path) or ""
            names = parse_requirements(text) if suffix == ".txt" else parse_pyproject(text)
            if name in ("Pipfile", "setup.py"):
                names = [n.lower() for n in re.findall(r"['\"]?([A-Za-z0-9_.\-]+)['\"]?\s*=", text)] + \
                        [n.lower() for n in re.findall(r"['\"]([A-Za-z0-9_.\-]+)[<>=~!]", text)]
            for dep in names:
                if dep in PY_DEPS:
                    add(result, comp, *PY_DEPS[dep])
        elif name == "artisan":
            comp = component_for(path)
            add(result, comp, "framework", "Laravel")
            result["markers"].append(f"Laravel artisan ({rel(path, root)})")
        elif name == "angular.json":
            comp = component_for(path)
            add(result, comp, "framework", "Angular")
        elif name == "nest-cli.json":
            comp = component_for(path)
            add(result, comp, "framework", "NestJS")
        elif name == "manage.py":
            comp = component_for(path)
            add(result, comp, "framework", "Django")
        elif name in ("Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yaml"):
            result["markers"].append(f"Container definition ({rel(path, root)})")

    # Express implied by NestJS default adapter.
    if lang_counts.get("JavaScript") or lang_counts.get("TypeScript") or any(
        c["manifests"] and any(m.endswith("package.json") for m in c["manifests"]) for c in components.values()
    ):
        if "Node.js" not in result["languages"]:
            result["languages"].append("Node.js")
    for lang, _ in sorted(lang_counts.items(), key=lambda kv: -kv[1]):
        result["languages"].append(lang)
    if "Laravel" in result["frameworks"] and not result["databases"]:
        result["databases"].append("Unknown (Laravel/Eloquent, check config/database.php)")

    for comp in components.values():
        fw = set(comp["frameworks"])
        is_front = bool(fw & FRONTEND)
        is_back = bool(fw & BACKEND)
        comp["role"] = "fullstack" if is_front and is_back else "frontend" if is_front else "backend" if is_back else "unknown"
    result["components"] = sorted(components.values(), key=lambda c: c["path"])
    result["frontend"] = sorted({f for c in result["components"] for f in c["frameworks"] if f in FRONTEND})
    result["backend"] = sorted({f for c in result["components"] for f in c["frameworks"] if f in BACKEND})
    result["modules"] = recommend_modules(result)
    return result


def recommend_modules(info: dict) -> list[dict]:
    has_backend = bool(info["backend"])
    has_frontend = bool(info["frontend"])
    has_code = bool(info["languages"])
    modules = []

    def mod(mid, applicable, reason):
        modules.append({"id": mid, "applicable": applicable, "reason": reason})

    mod("secrets-exposure", True, "Always applicable: any repository can contain secrets.")
    mod("configuration", has_code,
        "Applicable to any application code." if has_code else "No application code detected.")
    if has_backend:
        mod("access-control", True, f"Backend detected ({', '.join(info['backend'])}).")
    elif has_frontend:
        mod("access-control", True,
            "Frontend only: check that it does not rely on client-side guards; the backend is out of the repository.")
    else:
        mod("access-control", False, "No backend or frontend framework detected.")
    if info["auth"] or has_backend:
        reason = f"Auth libraries: {', '.join(info['auth'])}." if info["auth"] else "Backend detected; look for custom authentication."
        mod("authentication", True, reason)
    else:
        mod("authentication", has_frontend,
            "Frontend only: review token storage and session handling." if has_frontend else "No authentication code detected.")
    mod("injection-testing", has_code,
        "Applicable to any code that handles input." if has_code else "No application code detected.")
    if info["payments"]:
        mod("payment-integrity", True, f"Payment libraries: {', '.join(info['payments'])}.")
    elif info["payment_keyword_files"]:
        mod("payment-integrity", True,
            f"No payment SDK, but payment-related code in {len(info['payment_keyword_files'])} file(s); confirm manually.")
    else:
        mod("payment-integrity", False, "No payment SDK or payment-related code found.")
    return modules


def main() -> None:
    parser = argparse.ArgumentParser(description="Detect the technology stack of a project (read-only).")
    parser.add_argument("project", help="Path to the project to audit")
    parser.add_argument("--output", help="Write JSON here (must be outside the project)")
    args = parser.parse_args()
    root = resolve_project(args.project)
    emit(detect(root), args.output, root)


if __name__ == "__main__":
    main()
