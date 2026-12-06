"""Shared helpers for the SecurityAuditX scripts.

Standard library only. Nothing in this module writes to the audited project,
opens network connections or runs external programs.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sys
from pathlib import Path
from typing import Iterator, Optional

VERSION = "0.1.1"

# Always emit UTF-8, so non-ASCII text in audited code cannot crash the
# scripts on consoles with a legacy encoding (e.g. cp1252 on Windows).
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

# Directories that are never walked: dependencies, VCS data, caches.
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor",
    "__pycache__", ".venv", "venv", ".tox", ".nox", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".idea", ".vscode", "coverage",
    ".nyc_output", ".angular", ".cache", ".gradle", ".terraform",
    "site-packages",
}

# Build output. Scanned for secrets (they ship to users), skipped by the
# code-pattern scanner unless asked (minified code produces noise).
BUILD_DIRS = {"dist", "build", "out", ".next", ".nuxt", ".output", "www"}

MAX_FILE_BYTES = 2_000_000
MAX_LINE_CHARS = 2_000


def die(message: str, code: int = 2) -> "NoReturn":  # type: ignore[name-defined]
    """Print an error to stderr and exit. Exit code 2 = usage/safety error."""
    print(f"error: {message}", file=sys.stderr)
    sys.exit(code)


def resolve_project(path_str: str) -> Path:
    path = Path(path_str).expanduser()
    if not path.exists():
        die(f"path does not exist: {path}")
    if not path.is_dir():
        die(f"path is not a directory: {path}")
    return path.resolve()


def is_within(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def iter_files(root: Path, include_build: bool = True) -> Iterator[Path]:
    """Yield regular files under root, pruning dependency and cache dirs.

    Symlinks are not followed, so the walk cannot leave the project.
    """
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and (include_build or d not in BUILD_DIRS)
        )
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_symlink() or not path.is_file():
                continue
            yield path


def in_build_dir(rel: Path) -> bool:
    return any(part in BUILD_DIRS for part in rel.parts[:-1])


def read_text(path: Path) -> Optional[str]:
    """Return file text, or None for binary/oversized/unreadable files."""
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


# --------------------------------------------------------------------------
# Secret rules (shared by scan_secrets.py and the report redaction pass)
# --------------------------------------------------------------------------

SECRET_KEY_NAME = (
    r"[A-Za-z0-9_.\-]*(?:password|passwd|pwd|secret|token|api[_\-]?key|apikey|"
    r"private[_\-]?key|access[_\-]?key|client[_\-]?secret|app[_\-]?key|"
    r"credential|auth[_\-]?key)[A-Za-z0-9_.\-]*"
)

# Each rule: id, title, regex, group holding the secret, severity hint,
# known public prefix that may be shown in redacted output.
SECRET_RULES = [
    {
        "id": "SEC-PRIVATE-KEY",
        "title": "Private key block",
        "regex": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
        "group": 0, "severity": "high", "prefix": "-----BEGIN",
    },
    {
        "id": "SEC-AWS-ACCESS-KEY-ID",
        "title": "AWS access key ID",
        "regex": re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        "group": 1, "severity": "high", "prefix": "AKIA",
    },
    {
        "id": "SEC-AWS-SECRET-KEY",
        "title": "AWS secret access key",
        "regex": re.compile(r"(?i)aws_?secret_?(?:access_?)?key['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})\b"),
        "group": 1, "severity": "critical", "prefix": "",
    },
    {
        "id": "SEC-GITHUB-TOKEN",
        "title": "GitHub token",
        "regex": re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
        "group": 1, "severity": "high", "prefix": "gh",
    },
    {
        "id": "SEC-STRIPE-SECRET-KEY",
        "title": "Stripe secret or restricted key",
        "regex": re.compile(r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,247})\b"),
        "group": 1, "severity": "critical", "prefix": "sk_",
    },
    {
        "id": "SEC-STRIPE-WEBHOOK-SECRET",
        "title": "Stripe webhook signing secret",
        "regex": re.compile(r"\b(whsec_[A-Za-z0-9]{24,})\b"),
        "group": 1, "severity": "high", "prefix": "whsec_",
    },
    {
        "id": "SEC-SLACK-TOKEN",
        "title": "Slack token",
        "regex": re.compile(r"\b(xox[abposr]-[A-Za-z0-9-]{10,})\b"),
        "group": 1, "severity": "high", "prefix": "xox",
    },
    {
        "id": "SEC-GOOGLE-API-KEY",
        "title": "Google API key",
        "regex": re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
        "group": 1, "severity": "medium", "prefix": "AIza",
    },
    {
        "id": "SEC-JWT",
        "title": "JSON Web Token",
        "regex": re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"),
        "group": 1, "severity": "medium", "prefix": "eyJ",
    },
    {
        "id": "SEC-DB-URL-CREDENTIALS",
        "title": "Connection string with embedded password",
        "regex": re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)://[^:@\s/'\"]+:([^@\s'\"]{3,})@"),
        "group": 1, "severity": "high", "prefix": "",
    },
    {
        "id": "SEC-LARAVEL-APP-KEY",
        "title": "Laravel APP_KEY",
        "regex": re.compile(r"\bAPP_KEY\s*=\s*['\"]?(base64:[A-Za-z0-9+/=]{20,})"),
        "group": 1, "severity": "high", "prefix": "base64:",
    },
    {
        "id": "SEC-GENERIC-ASSIGNMENT",
        "title": "Hard-coded credential in string literal",
        "regex": re.compile(r"(?i)\b(" + SECRET_KEY_NAME + r")['\"]?\s*(?:=>|[:=])\s*(['\"])([^'\"\s]{6,200})\2"),
        "group": 3, "severity": "medium", "prefix": "",
    },
]

# Unquoted KEY=value lines (.env, .ini, .properties, YAML).
CONFIG_ASSIGNMENT = re.compile(
    r"(?i)^\s*(?:export\s+)?(" + SECRET_KEY_NAME + r")\s*[:=]\s*['\"]?([^'\"\s#]{6,200})"
)

CONFIG_FILE_SUFFIXES = {".env", ".ini", ".cfg", ".conf", ".properties", ".yml", ".yaml", ".toml"}

PLACEHOLDER_RE = re.compile(
    r"(?i)(example|sample|changeme|change[_\-]?me|your[_\-]|placeholder|dummy|"
    r"x{4,}|\*{3,}|^<.*>$|\{\{.*\}\}|^\$\{.*\}$|todo|replace[_\-]?me|"
    r"insert[_\-]|redacted|^null$|^none$|^undefined$|^password$|^secret$|"
    r"^passwd$|^token$|^string$|^required$|^\.\.\.$|lorem|"
    r"^[\^~<>=v]*\d+(?:\.[\dx*]+){1,3}(?:[-+][\w.]+)?$)"
)

REFERENCE_RE = re.compile(
    r"(?i)(process\.env|import\.meta\.env|os\.environ|os\.getenv|getenv\(|"
    r"\benv\(|\bconfig\(|\$_ENV|\$_SERVER|ENV\[|^\$\{|^%\(|^\$[A-Z_]+$|settings\.)"
)


# A value that is itself an environment variable name (e.g. token_env: "API_TOKEN").
ENV_VAR_NAME_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")


def classify_secret(value: str, rule_id: str, key_name: str = "") -> str:
    """Return one of: placeholder, reference, test-credential, likely-real."""
    if REFERENCE_RE.search(value) or ENV_VAR_NAME_RE.match(value):
        return "reference"
    if PLACEHOLDER_RE.search(value):
        return "placeholder"
    if rule_id == "SEC-AWS-ACCESS-KEY-ID" and value.endswith("EXAMPLE"):
        return "placeholder"
    if value.startswith(("sk_test_", "rk_test_", "pk_test_")):
        return "test-credential"
    if rule_id in ("SEC-GENERIC-ASSIGNMENT", "SEC-CONFIG-ASSIGNMENT"):
        # Repetitive low-entropy strings are almost never real secrets.
        if len(set(value)) <= 3:
            return "placeholder"
    return "likely-real"


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:12]


def redact(value: str, prefix: str = "") -> str:
    """Redact a secret. Only a known public prefix (e.g. 'sk_') is kept.

    The fingerprint lets two findings be matched without exposing the value.
    """
    if not value:
        return "[REDACTED]"
    shown = prefix if prefix and value.startswith(prefix) else ""
    return f"{shown}[REDACTED len={len(value)} sha256:{fingerprint(value)}]"


def redact_text(text: str) -> tuple[str, int]:
    """Redact every secret-rule match inside free text. Returns (text, count)."""
    count = 0

    def _sub(rule):
        def inner(match: re.Match) -> str:
            nonlocal count
            group = rule["group"]
            secret = match.group(group)
            if rule["id"] == "SEC-PRIVATE-KEY":
                count += 1
                return "[REDACTED PRIVATE KEY]"
            if not secret or classify_secret(secret, rule["id"]) in ("placeholder", "reference"):
                return match.group(0)
            if secret.startswith("[REDACTED"):
                return match.group(0)
            count += 1
            whole = match.group(0)
            start = match.start(group) - match.start(0)
            end = match.end(group) - match.start(0)
            return whole[:start] + redact(secret, rule["prefix"]) + whole[end:]
        return inner

    for rule in SECRET_RULES:
        text = rule["regex"].sub(_sub(rule), text)
    return text, count


def redact_snippet(line: str, limit: int = 200) -> str:
    line = line.strip()
    redacted, _ = redact_text(line)
    if len(redacted) > limit:
        redacted = redacted[:limit] + "..."
    return redacted


def emit(data, output: Optional[str], project: Optional[Path]) -> None:
    """Write JSON to stdout or to a file outside the audited project."""
    text = json.dumps(data, indent=2, ensure_ascii=False, sort_keys=False)
    if not output:
        print(text)
        return
    out = Path(output).expanduser()
    if project is not None and is_within(out.parent if not out.exists() else out, project):
        die(
            "refusing to write intermediate output inside the audited project "
            f"({out}). Use a temporary directory instead."
        )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text + "\n", encoding="utf-8")
    print(f"wrote {out}", file=sys.stderr)
