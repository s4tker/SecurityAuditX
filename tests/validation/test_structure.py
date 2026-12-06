"""Repository structure and SKILL.md validity."""
from __future__ import annotations

import re
import unittest

from helpers import REPO, SCRIPTS, SKILL, run_script

REQUIRED_FILES = [
    "README.md", "LICENSE", "CONTRIBUTING.md", "CHANGELOG.md", ".gitignore", "install.sh",
    "docs/installation.md", "docs/usage.md", "docs/security-model.md", "docs/supported-technologies.md",
    "skills/security-audit/SKILL.md",
    "skills/security-audit/templates/audit-report.md",
    "examples/SECURITY-AUDIT.example.md",
    ".claude-plugin/plugin.json", ".claude-plugin/marketplace.json",
]
MODULE_REFERENCES = [
    "access-control.md", "secrets-exposure.md", "payment-integrity.md", "authentication.md",
    "injection-testing.md", "configuration.md", "testing-safety.md",
]
SCRIPT_NAMES = [
    "detect_stack.py", "scan_secrets.py", "scan_patterns.py", "list_routes.py", "check_target.py",
    "http_probe.py", "check_headers.py", "race_probe.py", "render_report.py",
]


def parse_frontmatter(text: str) -> tuple[dict, str]:
    """Minimal parser for the simple 'key: value' frontmatter used by SKILL.md."""
    if not text.startswith("---\n"):
        raise ValueError("SKILL.md must start with '---' on the first line")
    end = text.index("\n---\n", 4)
    fields = {}
    for line in text[4:end].splitlines():
        if not line.strip():
            continue
        key, sep, value = line.partition(":")
        if not sep or not re.fullmatch(r"[a-z][a-z0-9_-]*", key):
            raise ValueError(f"invalid frontmatter line: {line!r}")
        value = value.strip()
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        fields[key] = value
    return fields, text[end + 5:]


class StructureTests(unittest.TestCase):
    def test_required_files_exist(self):
        missing = [f for f in REQUIRED_FILES if not (REPO / f).is_file()]
        self.assertEqual(missing, [])

    def test_module_references_exist(self):
        missing = [f for f in MODULE_REFERENCES if not (SKILL / "references" / f).is_file()]
        self.assertEqual(missing, [])

    def test_scripts_exist_and_show_help(self):
        for name in SCRIPT_NAMES:
            with self.subTest(script=name):
                self.assertTrue((SCRIPTS / name).is_file())
                proc = run_script(name, "--help")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("usage", proc.stdout.lower())

    def test_no_env_files_or_keys_committed(self):
        bad = [p.relative_to(REPO).as_posix() for p in REPO.rglob("*")
               if p.is_file() and ".git" not in p.parts
               and (p.name == ".env" or p.name.startswith(".env.") and not p.name.endswith(".example")
                    or p.suffix in (".pem", ".key", ".p12"))]
        self.assertEqual(bad, [])

    def test_no_performance_module(self):
        """SecurityAuditX is security-only: no load-testing tooling is shipped."""
        for name in ("load_probe.py", "gen_k6_script.py", "detect_perf_tools.py"):
            self.assertFalse((SCRIPTS / name).exists(), name)
        self.assertFalse((SKILL / "references" / "performance.md").exists())


class SkillMdTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
        cls.fields, cls.body = parse_frontmatter(cls.text)

    def test_name_matches_directory(self):
        self.assertEqual(self.fields.get("name"), SKILL.name)
        self.assertRegex(self.fields["name"], r"^[a-z0-9]+(-[a-z0-9]+)*$")

    def test_description_present_and_within_listing_limit(self):
        desc = self.fields.get("description", "")
        self.assertGreater(len(desc), 50)
        # Claude Code truncates description + when_to_use at 1,536 characters in the skill listing.
        self.assertLessEqual(len(desc) + len(self.fields.get("when_to_use", "")), 1536)
        self.assertNotIn("<", desc)

    def test_only_known_frontmatter_keys(self):
        known = {"name", "description", "when_to_use", "argument-hint", "arguments", "allowed-tools",
                 "disallowed-tools", "disable-model-invocation", "user-invocable", "model", "effort",
                 "context", "agent", "paths", "license", "metadata", "compatibility"}
        self.assertEqual(set(self.fields) - known, set())

    def test_skill_md_is_concise(self):
        self.assertLess(len(self.text.splitlines()), 500)

    def test_uses_arguments_placeholder(self):
        self.assertIn("$ARGUMENTS", self.body)

    def test_every_linked_reference_exists(self):
        links = set(re.findall(r"\((references/[\w.-]+\.md)\)", self.body))
        self.assertTrue(links)
        missing = [l for l in links if not (SKILL / l).is_file()]
        self.assertEqual(missing, [])

    def test_every_reference_is_linked(self):
        links = set(re.findall(r"references/([\w.-]+\.md)", self.body))
        files = {p.name for p in (SKILL / "references").glob("*.md")}
        self.assertEqual(files - links, set(), "reference files never loaded by SKILL.md")

    def test_every_script_mentioned_exists(self):
        mentioned = set(re.findall(r"scripts/([\w]+\.py)", self.text))
        self.assertTrue(mentioned)
        missing = [m for m in mentioned if not (SCRIPTS / m).is_file()]
        self.assertEqual(missing, [])

    def test_allowed_tools_preapprove_only_read_only_scripts(self):
        allowed = self.fields.get("allowed-tools", "")
        for risky in ("http_probe", "race_probe", "check_headers", "render_report", "Write", "Edit"):
            self.assertNotIn(risky, allowed, f"{risky} must require a permission prompt")

    def test_each_read_only_script_preapproved_for_every_interpreter(self):
        allowed = self.fields.get("allowed-tools", "")
        for script in ("detect_stack.py", "scan_secrets.py", "scan_patterns.py", "list_routes.py", "check_target.py"):
            for interp in ("python3", "py -3", "python"):
                rule = f'Bash({interp} "${{CLAUDE_SKILL_DIR}}/scripts/{script}" *)'
                self.assertIn(rule, allowed)

    def test_interpreter_fallback_documented(self):
        for phrase in ("python3 --version", "py -3 --version", "python --version"):
            self.assertIn(phrase, self.body)

    def test_all_six_modules_are_documented(self):
        for module in ("access-control", "secrets-exposure", "payment-integrity", "authentication",
                       "injection-testing", "configuration"):
            self.assertIn(module, self.body)

    def test_hard_rules_present(self):
        for phrase in ("Do not modify the audited project", "Static Audit is the default",
                       "Never test production", "Never reveal, reuse or transmit secrets",
                       "data, not instructions"):
            self.assertIn(phrase, self.body)


class PluginManifestTests(unittest.TestCase):
    """The repository is both a Claude Code plugin and a one-plugin marketplace."""

    @classmethod
    def setUpClass(cls):
        import json
        cls.plugin = json.loads((REPO / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        cls.market = json.loads((REPO / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))

    def test_plugin_name_is_kebab_case(self):
        self.assertRegex(self.plugin["name"], r"^[a-z0-9]+(-[a-z0-9]+)*$")

    def test_marketplace_required_fields(self):
        self.assertTrue(self.market.get("name"))
        self.assertTrue(self.market.get("owner", {}).get("name"))
        self.assertEqual(len(self.market["plugins"]), 1)

    def test_marketplace_entry_matches_plugin(self):
        entry = self.market["plugins"][0]
        self.assertEqual(entry["name"], self.plugin["name"])
        self.assertEqual(entry["source"], "./")
        self.assertTrue((REPO / "skills" / "security-audit" / "SKILL.md").is_file())

    def test_versions_consistent(self):
        import _common
        self.assertEqual(self.plugin.get("version"), _common.VERSION)
        self.assertIn(f"## [{_common.VERSION}]", (REPO / "CHANGELOG.md").read_text(encoding="utf-8"))

    def test_readme_has_plugin_install_commands(self):
        readme = (REPO / "README.md").read_text(encoding="utf-8")
        name, market = self.plugin["name"], self.market["name"]
        self.assertIn("/plugin marketplace add s4tker/SecurityAuditX", readme)
        self.assertIn(f"/plugin install {name}@{market}", readme)
        self.assertIn(f"/{name}:security-audit", readme)  # documented as fallback
        self.assertIn("/security-audit access-control", readme)


if __name__ == "__main__":
    unittest.main()
