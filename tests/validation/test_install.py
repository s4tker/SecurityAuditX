"""install.sh: global and project installs, no silent overwrite."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import REPO


def install(*args, home: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(REPO / "install.sh"), *args], capture_output=True, text=True,
                          env={**os.environ, "HOME": str(home)}, timeout=60)


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.home.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_global_install_and_no_overwrite(self):
        proc = install("--global", home=self.home)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        dest = self.home / ".claude" / "skills" / "security-audit"
        self.assertTrue((dest / "SKILL.md").is_file())
        self.assertTrue((dest / "scripts" / "scan_secrets.py").is_file())
        self.assertTrue((dest / "templates" / "audit-report.md").is_file())
        (dest / "marker.txt").write_text("keep me")
        proc = install("--global", home=self.home)
        self.assertEqual(proc.returncode, 3)
        self.assertTrue((dest / "marker.txt").exists())

    def test_update_keeps_backup(self):
        install("--global", home=self.home)
        dest = self.home / ".claude" / "skills" / "security-audit"
        (dest / "marker.txt").write_text("old")
        proc = install("--global", "--update", home=self.home)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        backups = list(dest.parent.glob("security-audit.bak-*"))
        self.assertEqual(len(backups), 1)
        self.assertTrue((backups[0] / "marker.txt").exists())
        self.assertFalse((dest / "marker.txt").exists())

    def test_project_install_with_link(self):
        project = Path(self.tmp.name) / "proj"
        project.mkdir()
        proc = install("--project", str(project), "--link", home=self.home)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        dest = project / ".claude" / "skills" / "security-audit"
        self.assertTrue(dest.is_symlink())
        self.assertTrue((dest / "SKILL.md").is_file())

    def test_bad_arguments(self):
        self.assertNotEqual(install(home=self.home).returncode, 0)
        self.assertNotEqual(install("--project", "/nonexistent/dir", home=self.home).returncode, 0)


if __name__ == "__main__":
    unittest.main()
