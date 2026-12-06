# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Removed

- Manual installation and `install.sh`. SecurityAuditX is now installed
  only as a Claude Code plugin. Users of a manual copy should remove
  `~/.claude/skills/security-audit` to avoid loading the skill twice.

### Changed

- README installation now shows both options step by step: plugin
  (recommended) and cloning the repository (Linux/macOS and Windows),
  including how to start Claude Code, check, update and uninstall.

- Documentation uses the short command `/security-audit` for plugin
  installs too (verified: Claude Code resolves it to
  `securityauditx:security-audit`). The full name is documented for the
  case of a name conflict.

## [0.1.1] - 2026-12-06

### Fixed

- Probe scripts ignore `HTTP_PROXY`/`HTTPS_PROXY`, so dynamic test traffic
  never goes through a system or corporate proxy.
- Scripts always write UTF-8 output, so non-ASCII text in audited code
  cannot crash them on Windows consoles.
- Temporary directory instructions now cover Windows.

### Added

- The repository is now a Claude Code plugin and marketplace
  (`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`).
  Install with `/plugin marketplace add s4tker/SecurityAuditX` and
  `/plugin install securityauditx@securityauditx`; the command is
  `/securityauditx:security-audit`. Manual installation still works and
  keeps `/security-audit`.
- The skill uses `py -3` or `python` when `python3` is not available
  (common on Windows), and pre-approves the read-only scanners for all
  three interpreter commands.

- Step-by-step Windows installation guide in the README for users new to
  the command line (Python setup, download, install, check, update, remove).

### Changed

- Minimum Python version is now 3.10: Python 3.9 is end-of-life and no
  longer available on GitHub's `ubuntu-latest` runner (Ubuntu 26.04).
- CI tests Python 3.10, 3.12 and 3.14 with `fail-fast: false`, and uses
  `actions/checkout@v7` and `actions/setup-python@v7` (Node.js 24).

## [0.1.0] - 2026-12-06

First version. Not yet published.

### Added

- `security-audit` skill for Claude Code (`skills/security-audit/SKILL.md`)
  with a 14-step audit workflow, three modes (static, dynamic, controlled)
  and hard safety rules.
- Six module references: access control, secrets exposure, payment
  integrity, authentication, injection testing, security configuration;
  plus testing safety, severity/status rules, report format and
  technology notes.
- Scripts (Python standard library only): `detect_stack.py`,
  `list_routes.py`, `scan_secrets.py`, `scan_patterns.py`,
  `check_target.py`, `http_probe.py`, `check_headers.py`, `race_probe.py`,
  `render_report.py`.
- Report template and example report generated from the `express-shop` lab.
- Deliberately vulnerable labs (Express, Flask, Laravel, NestJS + Angular,
  React), a clean control project and a runnable local lab API.
- Validation test suite (unittest) and GitHub Actions workflow.
- `install.sh` for global and per-project installation.

### Notes

- The report template is in `skills/security-audit/templates/` instead of a
  top-level `templates/` folder, so it is installed together with the skill.
- A Performance & Scalability module was prototyped and removed before this
  release to keep the project focused on security.
