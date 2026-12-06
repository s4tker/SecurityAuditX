#!/usr/bin/env python3
"""Find exposed secrets: credentials in code and config, sensitive files,
source maps, compiled bundles and (optionally) Git history.

Read-only. Values are never printed: every match is redacted and identified
by a short SHA-256 fingerprint. Nothing is sent over the network.

Usage:
    python3 scan_secrets.py <project-path> [--git-history] [--max-commits N]
                            [--include-placeholders] [--output FILE]
"""
from __future__ import annotations

import argparse
import fnmatch
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (  # noqa: E402
    CONFIG_ASSIGNMENT, CONFIG_FILE_SUFFIXES, MAX_LINE_CHARS, SECRET_RULES, VERSION,
    classify_secret, emit, fingerprint, in_build_dir, iter_files, read_text, redact,
    redact_snippet, rel, resolve_project, shannon_entropy,
)

SENSITIVE_FILE_PATTERNS = [
    (".env", "Environment file"),
    (".env.*", "Environment file"),
    ("*.pem", "PEM key or certificate"),
    ("*.key", "Private key file"),
    ("id_rsa*", "SSH private key"),
    ("id_ed25519*", "SSH private key"),
    ("id_ecdsa*", "SSH private key"),
    ("*.p12", "PKCS#12 keystore"),
    ("*.pfx", "PKCS#12 keystore"),
    ("*.jks", "Java keystore"),
    ("*.keystore", "Keystore"),
    ("credentials.json", "Credentials file"),
    ("service-account*.json", "Cloud service account key"),
    (".npmrc", "npm config (may hold auth tokens)"),
    (".pypirc", "PyPI config (may hold tokens)"),
    (".htpasswd", "HTTP basic auth password file"),
    ("auth.json", "Composer auth file"),
    ("*.sqlite", "SQLite database"),
    ("*.sqlite3", "SQLite database"),
    ("*.db", "Database file"),
    ("*.sql", "SQL dump"),
    ("wp-config.php", "WordPress config"),
]
SAFE_ENV_TEMPLATES = (".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults")
TEST_PATH_RE = re.compile(r"(?i)(^|/)(tests?|__tests__|spec|specs|fixtures?|examples?|docs?|mocks?)(/|$)|\.(spec|test)\.[a-z]+$")
SOURCEMAP_COMMENT = re.compile(r"[#@]\s*sourceMappingURL=(?!data:)(\S+\.map)")
ALLOWED_GIT_SUBCOMMANDS = {"ls-files", "check-ignore", "log", "rev-parse"}


def git_run(root: Path, *args: str, timeout: int = 120):
    """Run a read-only git command. Returns (returncode, stdout) or (None, None)."""
    if not args or args[0] not in ALLOWED_GIT_SUBCOMMANDS:
        raise ValueError(f"git subcommand not allowed: {args[:1]}")
    try:
        proc = subprocess.run(
            ["git", "--no-pager", "-C", str(root), *args],
            capture_output=True, text=True, timeout=timeout, check=False,
            errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, None
    return proc.returncode, proc.stdout


def git(root: Path, *args: str, timeout: int = 120) -> str | None:
    code, out = git_run(root, *args, timeout=timeout)
    return out if code == 0 else None


def scan_line(line: str, relpath: str, lineno: int, is_config: bool) -> list[dict]:
    hits = []
    seen_spans = []
    for rule in SECRET_RULES:
        for match in rule["regex"].finditer(line):
            value = match.group(rule["group"])
            span = match.span(rule["group"])
            if any(s[0] <= span[0] < s[1] for s in seen_spans):
                continue
            seen_spans.append(span)
            key = match.group(1) if rule["id"] == "SEC-GENERIC-ASSIGNMENT" else ""
            hits.append(make_hit(rule["id"], rule["title"], rule["severity"], value, key,
                                 rule["prefix"], relpath, lineno, line))
    if is_config:
        match = CONFIG_ASSIGNMENT.match(line)
        if match:
            span = match.span(2)
            if not any(s[0] <= span[0] < s[1] for s in seen_spans):
                hits.append(make_hit("SEC-CONFIG-ASSIGNMENT", "Credential in configuration file",
                                     "medium", match.group(2), match.group(1), "",
                                     relpath, lineno, line))
    return hits


def make_hit(rule_id, title, severity, value, key, prefix, relpath, lineno, line) -> dict:
    classification = classify_secret(value, rule_id, key)
    if rule_id == "SEC-PRIVATE-KEY":
        classification = "likely-real"
        value_desc = "[REDACTED PRIVATE KEY]"
    else:
        value_desc = redact(value, prefix)
    context = "test-or-example" if TEST_PATH_RE.search(relpath) else "application"
    return {
        "rule_id": rule_id,
        "title": title,
        "file": relpath,
        "line": lineno,
        "key": key or None,
        "value": value_desc,
        "fingerprint": fingerprint(value) if rule_id != "SEC-PRIVATE-KEY" else None,
        "length": len(value),
        "entropy": round(shannon_entropy(value), 2),
        "classification": classification,
        "context": context,
        "severity_hint": severity if classification == "likely-real" else
                         ("low" if classification == "test-credential" else "informational"),
        "snippet": redact_snippet(line[:600]),
    }


def is_config_file(path: Path) -> bool:
    name = path.name.lower()
    return name.startswith(".env") or path.suffix.lower() in CONFIG_FILE_SUFFIXES


def scan_tree(root: Path) -> tuple[list[dict], list[dict], list[dict]]:
    findings: list[dict] = []
    sensitive: list[dict] = []
    sourcemaps: list[dict] = []
    for path in iter_files(root, include_build=True):
        relpath = rel(path, root)
        name = path.name
        for pattern, label in SENSITIVE_FILE_PATTERNS:
            if fnmatch.fnmatch(name, pattern) and name not in SAFE_ENV_TEMPLATES:
                sensitive.append({"file": relpath, "type": label})
                break
        if name.endswith(".map") and (name.endswith(".js.map") or name.endswith(".css.map")):
            sourcemaps.append({"file": relpath, "kind": "map-file",
                               "in_build_output": in_build_dir(Path(relpath))})
        text = read_text(path)
        if text is None:
            continue
        config = is_config_file(path)
        is_bundle = in_build_dir(Path(relpath)) or name.endswith(".min.js")
        for lineno, line in enumerate(text.splitlines(), 1):
            for hit in scan_line(line, relpath, lineno, config):
                hit["build_artifact"] = is_bundle
                findings.append(hit)
            if path.suffix in (".js", ".css") and "sourceMappingURL" in line:
                m = SOURCEMAP_COMMENT.search(line)
                if m:
                    sourcemaps.append({"file": relpath, "line": lineno, "kind": "sourceMappingURL",
                                       "target": m.group(1), "in_build_output": is_bundle})
    return findings, sensitive, sourcemaps


def annotate_git(root: Path, sensitive: list[dict], findings: list[dict]) -> dict:
    info = {"available": False}
    if not (root / ".git").exists():
        return info
    tracked = git(root, "ls-files", "-z")
    if tracked is None:
        return info
    info["available"] = True
    tracked_set = set(filter(None, tracked.split("\0")))
    for item in sensitive:
        item["git_tracked"] = item["file"] in tracked_set
        code, _ = git_run(root, "check-ignore", "-q", item["file"], timeout=30)
        item["gitignored"] = code == 0
    for hit in findings:
        hit["git_tracked"] = hit["file"] in tracked_set
    return info


def scan_history(root: Path, max_commits: int, head_fps: set[str]) -> list[dict]:
    out = git(root, "log", "--all", "-p", "--no-color", "--no-ext-diff", "-U0",
              f"--max-count={max_commits}", "--format=commit %H", timeout=300)
    if out is None:
        return []
    results: dict[tuple, dict] = {}
    commit = None
    current_file = None
    for line in out.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1][:10]
        elif line.startswith("+++ "):
            current_file = line[6:] if line.startswith("+++ b/") else None
        elif line.startswith("+") and current_file and len(line) < MAX_LINE_CHARS:
            is_config = is_config_file(Path(current_file))
            for hit in scan_line(line[1:], current_file, 0, is_config):
                if hit["classification"] in ("placeholder", "reference"):
                    continue
                key = (hit["fingerprint"], hit["file"], hit["rule_id"])
                if key in results:
                    continue
                hit.pop("line")
                hit["commit"] = commit
                hit["still_in_working_tree"] = hit["fingerprint"] in head_fps
                results[key] = hit
    return list(results.values())


def main() -> None:
    parser = argparse.ArgumentParser(description="Scan a project for exposed secrets (read-only, redacted output).")
    parser.add_argument("project", help="Path to the project to audit")
    parser.add_argument("--git-history", action="store_true", help="Also scan Git history (read-only git log)")
    parser.add_argument("--max-commits", type=int, default=500, help="History depth (default 500)")
    parser.add_argument("--include-placeholders", action="store_true",
                        help="Keep placeholder and environment-reference matches in the output")
    parser.add_argument("--output", help="Write JSON here (must be outside the project)")
    args = parser.parse_args()
    if args.max_commits < 1 or args.max_commits > 100_000:
        parser.error("--max-commits must be between 1 and 100000")
    root = resolve_project(args.project)

    findings, sensitive, sourcemaps = scan_tree(root)
    git_info = annotate_git(root, sensitive, findings)
    all_count = len(findings)
    if not args.include_placeholders:
        findings = [f for f in findings if f["classification"] not in ("placeholder", "reference")]
    history = []
    if args.git_history:
        if git_info.get("available"):
            history = scan_history(root, args.max_commits, {f["fingerprint"] for f in findings if f["fingerprint"]})
        else:
            git_info["history_note"] = "No Git repository: history not scanned."

    summary = {}
    for f in findings:
        summary[f["classification"]] = summary.get(f["classification"], 0) + 1
    emit({
        "tool": "security-audit/scan_secrets",
        "version": VERSION,
        "project": str(root),
        "note": "All values are redacted. Use file:line to review in place; do not copy values into reports.",
        "summary": {
            "matches_total": all_count,
            "matches_reported": len(findings),
            "by_classification": summary,
            "sensitive_files": len(sensitive),
            "sourcemaps": len(sourcemaps),
            "history_matches": len(history),
        },
        "git": git_info,
        "findings": findings,
        "sensitive_files": sensitive,
        "sourcemaps": sourcemaps,
        "history": history,
    }, args.output, root)


if __name__ == "__main__":
    main()
