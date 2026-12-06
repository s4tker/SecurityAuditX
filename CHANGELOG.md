# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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
