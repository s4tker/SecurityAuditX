"""Shared helpers for the validation tests."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SKILL = REPO / "skills" / "security-audit"
SCRIPTS = SKILL / "scripts"
LABS = REPO / "tests" / "fixtures" / "labs"

sys.path.insert(0, str(SCRIPTS))


def run_script(name: str, *args: str, env: dict | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
    full_env = {**os.environ, **(env or {}), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run(
        [sys.executable, str(SCRIPTS / name), *args],
        capture_output=True, text=True, encoding="utf-8", timeout=timeout, env=full_env,
    )


def run_json(name: str, *args: str, env: dict | None = None) -> dict:
    proc = run_script(name, *args, env=env)
    if proc.returncode != 0:
        raise AssertionError(f"{name} failed ({proc.returncode}): {proc.stderr}")
    return json.loads(proc.stdout)


def tree_digest(root: Path) -> dict:
    """Map of relative path -> sha256 for every file (used to prove read-only behaviour)."""
    digest = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            digest[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digest


# Fake secrets in real provider formats are assembled at runtime so that this
# repository never contains strings that secret scanners would flag.
def fake_secrets() -> dict:
    return {
        "aws_id": "AKIA" + "Q7XK2M4N8P1R5T3V",
        "aws_secret": "wJ8rT2xY5zA1bC4dE7fG0hI3jK6lM9nO2pQ5rS8t",
        "stripe_live": "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dcFAKE0LAB",
        "stripe_test": "sk_" + "test_" + "51Hx2LabOnlyFakeValue0000ZZ",
        "github": "ghp_" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2",
        "jwt_secret": "Zq8Rw3Tx6Yv9Bn2Mk5Lp7Jh4Gf1Ds0Ae",
        "db_password": "Pg7sLabPw93kQ",
    }


def build_secrets_lab(root: Path) -> dict:
    """Create a throw-away project with secrets, placeholders and a git history."""
    s = fake_secrets()
    (root / "src").mkdir(parents=True)
    (root / "dist").mkdir()
    (root / "config").mkdir()
    (root / "package.json").write_text(json.dumps({
        "name": "secrets-lab", "dependencies": {"express": "^4.19.2", "jsonwebtoken": "^9.0.2"}}))
    (root / ".env").write_text(
        f"AWS_ACCESS_KEY_ID={s['aws_id']}\n"
        f"AWS_SECRET_ACCESS_KEY={s['aws_secret']}\n"
        f"STRIPE_SECRET_KEY={s['stripe_live']}\n"
        f"DATABASE_URL=postgres://app:{s['db_password']}@db.lab.test:5432/app\n")
    (root / ".env.example").write_text(
        "STRIPE_SECRET_KEY=sk_test_your_key_here\nJWT_SECRET=changeme\nDB_PASSWORD=your-password\n")
    (root / "src" / "auth.js").write_text(
        f'const jwtSecret = "{s["jwt_secret"]}";\n'
        'const apiKey = process.env.API_KEY;\n'
        'const password = "changeme";\n')
    (root / "src" / "billing.js").write_text(f'const stripe = require("stripe")("{s["stripe_test"]}");\n')
    (root / "dist" / "main.js").write_text(
        f'var cfg={{token:"{s["github"]}"}};\n//# sourceMappingURL=main.js.map\n')
    (root / "dist" / "main.js.map").write_text('{"version":3,"sources":["src/app.ts"]}')
    (root / "config" / "deploy.key").write_text("-----BEGIN " + "RSA PRIVATE KEY-----\nMIIBfakefakefake\n-----END RSA PRIVATE KEY-----\n")
    return s


def git(root: Path, *args: str) -> None:
    env = {**os.environ, "GIT_AUTHOR_NAME": "lab", "GIT_AUTHOR_EMAIL": "lab@example.invalid",
           "GIT_COMMITTER_NAME": "lab", "GIT_COMMITTER_EMAIL": "lab@example.invalid",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, env=env)
