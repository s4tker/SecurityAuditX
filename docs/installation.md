# Installation

SecurityAuditX is one skill folder: `skills/security-audit/`. Claude Code
discovers skills in these locations (see the official
[skills documentation](https://code.claude.com/docs/en/skills)):

| Scope | Location | Use it when |
|---|---|---|
| Personal (global) | `~/.claude/skills/security-audit/SKILL.md` | You want the skill in every project on your machine |
| Project (local) | `<project>/.claude/skills/security-audit/SKILL.md` | You want the skill versioned with one repository and shared with its team |

The folder name (`security-audit`) and the `name` field in `SKILL.md` give
the command `/security-audit`. Do not rename the folder unless you want a
different command.

## Requirements

- Claude Code with skills support.
- `python3` (3.10+) on `PATH`. The scripts use only the standard library.
- Optional: `git` for history scanning.

> **Windows:** follow the beginner-friendly
> [Windows step by step](../README.md#windows-step-by-step) guide in the
> README. The commands below are for Linux and macOS.

## A. Global installation

```bash
git clone https://github.com/s4tker/SecurityAuditX.git
cd SecurityAuditX
./install.sh --global
```

Or manually:

```bash
mkdir -p ~/.claude/skills
cp -R skills/security-audit ~/.claude/skills/
```

## B. Project installation

In the commands below, replace `/path/to/your/project` with the real folder
of your project (for example `~/Projects/my-shop`). Tip: type the command up
to the path, then drag the project folder into the terminal to paste its
path, or run `pwd` inside the project folder to print it.

```bash
./install.sh --project /path/to/your/project
```

Or manually:

```bash
mkdir -p /path/to/your/project/.claude/skills
cp -R skills/security-audit /path/to/your/project/.claude/skills/
```

Commit `.claude/skills/security-audit` in that project if you want your team
to have it. Note that this adds files to the project; the skill itself never
does this on its own.

## Options of install.sh

| Option | Effect |
|---|---|
| `--global` | Install to `~/.claude/skills/security-audit` |
| `--project PATH` | Install to `PATH/.claude/skills/security-audit` |
| `--link` | Symlink to this clone instead of copying (follows `git pull`) |
| `--update` | Replace an existing installation; the old one is moved to `security-audit.bak-<timestamp>` |

Without `--update`, the script stops if the skill is already installed.

## Check the installation

1. Start a new Claude Code session (or run `/reload-skills` if available
   in your version) in any project.
2. Type `/security-audit` and check that it appears in the command menu.
3. Ask: "What modules does the security-audit skill have?"

## Pre-approved commands

`SKILL.md` declares `allowed-tools` for the read-only scanners
(`detect_stack.py`, `scan_secrets.py`, `scan_patterns.py`, `list_routes.py`,
`check_target.py`) so they run without a permission prompt while the skill is
active. Scripts that send requests (`http_probe.py`, `check_headers.py`,
`race_probe.py`) and the report writer are **not** pre-approved: you will
see and approve each of those commands. If your Claude Code version does not
match the pre-approval patterns, you will simply get prompts for the
scanners too.

## Uninstall

```bash
rm -r ~/.claude/skills/security-audit                       # global
rm -r /path/to/your/project/.claude/skills/security-audit   # project
```
